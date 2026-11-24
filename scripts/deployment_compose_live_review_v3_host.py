"""Live protected review bridge. All plaintext credentials remain in memory."""
from dataclasses import asdict
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from functools import partial
import io
import http.client
from http.client import HTTPSConnection
import json
import math
import os
from pathlib import Path
import re
import stat
import ssl
import subprocess
import time
import threading
import zipfile

from deployment_compose_full_body_review_contract import (
    REPOSITORY, REPOSITORY_ID, REF, WORKFLOW, canonical, parse_stamp,
    verify_prepared_review)
from deployment_compose_bundle_v3 import ExecutionBundleV3
from deployment_contract_v2 import RequestV2
from deployment_compose_approval_v3_host import (
    PROFILE, GitHubFullBodyApprovalV3, GitHubSceneRecoveryApprovalV3, SceneRecoveryApprovalPolicyV3)
from release_github import GitHubClient, GitHubMutationUnavailable, GitHubUnavailable, MAX_RESPONSE
from release_host import timestamp, verify_oidc

CONFIG = dict(DW_AUTH_LEDGER_REPOSITORY='luohao0308/dev-workflow-authority-ledger',
              DW_AUTH_LEDGER_ID='1436718662',
              DW_AUTH_LEDGER_SHA='9792b607154fb9a7ed331dc2b9c06c7dacbd7d12',
              DW_AUTH_REVIEWER_ID='84822776')
REPO_ROOT = Path(__file__).resolve().parents[1]
ISSUER_IDLE_LIMIT = 10
ISSUER_REUSED_SOCKET_TIMEOUT = 4


class LiveReviewBlocked(ValueError):
    """No authority was returned; ambiguous dispatch/consumption must not retry."""


def _check_execution_reserve(request, approval, grant, *, now=None):
    """Reject too-late new consumption; never extend any existing validity."""
    current = time.time() if now is None else now
    if type(current) not in (int, float) or not math.isfinite(current):
        raise LiveReviewBlocked('Invalid execution reserve clock')
    request_expiry = parse_stamp(request.expires_at).timestamp()
    authority_expiry = approval._expires
    if type(authority_expiry) not in (int, float) or not math.isfinite(authority_expiry):
        raise LiveReviewBlocked('Invalid execution reserve authority')
    effective = min(request_expiry, authority_expiry,
                    timestamp(approval.policy.expires_at).timestamp(), timestamp(grant.expires_at).timestamp())
    if request_expiry-current < 360 or effective-current < 240:
        raise LiveReviewBlocked('Insufficient execution reserve before consumption')


class _ReadRetryGitHubClient(GitHubClient):
    """Live-host reads only; mutation outcomes are never retried or cached."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._network_lock = threading.RLock()
        self._connection = None
        self._issuer_connection = None
        self._issuer_last_read = None
        self._owner_pid = os.getpid()
        self._batch_lock = threading.RLock()
        self._workers_lock = threading.Lock()
        self._worker_local = threading.local()
        self._workers = []
        self._executor = None
        self._closed = False

    def _check_owner(self):
        if os.getpid() != self._owner_pid:
            raise GitHubUnavailable('Inherited live GitHub client is unavailable')

    def close(self):
        self._check_owner()
        with self._batch_lock:
            self._closed = True
            self._close_workers()
        self._drop_connection()
        with self._network_lock:
            self._drop_issuer_connection()

    def _drop_issuer_connection(self):
        connection, self._issuer_connection = self._issuer_connection, None
        self._issuer_last_read = None
        if connection is not None:
            try:
                connection.close()
            except OSError:
                pass

    def fetch_oidc_keys(self):
        """Read fresh public issuer keys without an API credential or redirects."""
        self._check_owner()
        with self._network_lock:
            if self._closed:
                raise GitHubUnavailable('Live GitHub client is closed')
            if (self._issuer_last_read is not None
                    and time.monotonic() - self._issuer_last_read >= ISSUER_IDLE_LIMIT):
                self._drop_issuer_connection()
            try:
                for attempt in range(2):
                    reused = self._issuer_connection is not None
                    if not reused:
                        context = ssl.create_default_context()
                        if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
                            raise GitHubUnavailable('OIDC issuer TLS verification required')
                        self._issuer_connection = HTTPSConnection('token.actions.githubusercontent.com', 443,
                            timeout=15, context=context)
                    try:
                        if reused and self._issuer_connection.sock is not None:
                            self._issuer_connection.sock.settimeout(ISSUER_REUSED_SOCKET_TIMEOUT)
                        self._issuer_connection.request('GET', '/.well-known/jwks',
                            headers={'Accept': 'application/json', 'Cache-Control': 'no-cache',
                                     'User-Agent': 'dev-workflow-release'})
                        response = self._issuer_connection.getresponse()
                    except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError, TimeoutError):
                        if not reused or attempt != 0:
                            raise
                        self._drop_issuer_connection()
                    else:
                        break
                with response:
                    if response.status != 200:
                        raise GitHubUnavailable('OIDC issuer response unavailable')
                    lengths = response.headers.get_all('Content-Length', [])
                    encodings = response.headers.get_all('Transfer-Encoding', [])
                    if (len(lengths) > 1 or len(encodings) > 1 or lengths and encodings
                            or lengths and re.fullmatch(r'[0-9]+', lengths[0].strip()) is None
                            or encodings and encodings[0].strip().lower() != 'chunked'):
                        raise GitHubUnavailable('OIDC issuer response framing invalid')
                    raw = response.read(262145)
                    if (len(raw) > 262144 or response.length not in (None, 0)
                            or not response.isclosed()):
                        raise GitHubUnavailable('OIDC issuer response invalid')
                    if response.will_close:
                        self._drop_issuer_connection()
                    else:
                        self._issuer_last_read = time.monotonic()
                    return raw
            except (OSError, http.client.HTTPException, GitHubUnavailable):
                self._drop_issuer_connection()
                raise

    def _close_workers(self):
        executor, self._executor = self._executor, None
        if executor is not None:
            executor.shutdown(wait=True)
        for client in self._workers:
            client.close()
        self._workers = []
        self._worker_local = threading.local()

    def _drop_connection(self):
        with self._network_lock:
            connection, self._connection = self._connection, None
            if connection is not None:
                try: connection.close()
                except OSError: pass

    def fetch_authority_reads(self, queries):
        """Fetch fresh authority roles and, for a consumed intent, its ledger ref."""
        self._check_owner()
        repository = r'/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+'
        roles = {'host-repository': repository, 'target-repository': repository,
                 'ledger-repository': repository, 'oidc-subject': repository+r'/actions/oidc/customization/sub',
                 'workflow-run': repository+r'/actions/runs/[1-9][0-9]*',
                 'protected-environment': repository+r'/environments/[A-Za-z0-9_-]+',
                 'approvals': repository+r'/actions/runs/[1-9][0-9]*/approvals'}
        if type(queries) is tuple and len(queries) == 8:
            roles['consumed-ledger'] = (repository+r'/git/ref/tags/workflow-compose-full-body-authorization-v3/'
                                       r'[1-9][0-9]*/[a-f0-9]{64}/(?:deploy|rollback|recovery)')
        if (type(queries) is not tuple or len(queries) != len(roles)
                or any(type(q) is not tuple or len(q) != 2 or type(q[0]) is not str
                       or q[0] not in roles or type(q[1]) is not str
                       or re.fullmatch(roles[q[0]], q[1]) is None
                       or any(p in ('.', '..') for p in q[1].split('/')) for q in queries)
                or {q[0] for q in queries} != set(roles)):
            raise GitHubUnavailable('Invalid live authority read batch')
        paths = tuple(dict.fromkeys(path for _, path in queries))

        def fetch(path):
            client = getattr(self._worker_local, 'client', None)
            if client is None:
                client = _ReadRetryGitHubClient(self._token, timeout=self.timeout, transport=self._transport)
                self._worker_local.client = client
                with self._workers_lock: self._workers.append(client)
            return path, client.request('GET', path)[0]
        with self._batch_lock:
            if self._closed:
                raise GitHubUnavailable('Live GitHub client is closed')
            if self._executor is None:
                self._executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix='live-authority-get')
            futures = []
            try:
                for path in paths:
                    futures.append(self._executor.submit(fetch, path))
                wait(futures)
                responses = dict(f.result() for f in futures)
                return {role: responses[path] for role, path in queries}
            except BaseException:
                wait(futures)  # Never leave a late read running into another batch.
                self._close_workers()
                raise

    def _network(self, method, path, payload, before_send):
        self._check_owner()
        data = None if payload is None else json.dumps(payload, ensure_ascii=True, allow_nan=False).encode('ascii')
        headers = {'Accept': 'application/vnd.github+json', 'Authorization': 'Bearer ' + self._token,
                   'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'dev-workflow-release',
                   'Content-Type': 'application/json', 'Cache-Control': 'no-cache'}
        with self._network_lock:
            if self._closed:
                raise GitHubUnavailable('Live GitHub client is closed')
            # A mutation guard can make nested GETs. Its denial must propagate
            # intact. After it succeeds, use a fresh socket for the single POST.
            before_send()
            if method == 'POST':
                self._drop_connection()
            response = None
            stage = 'connect'
            try:
                if self._connection is None:
                    context = ssl.create_default_context()
                    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
                        raise GitHubUnavailable('GitHub TLS verification required')
                    self._connection = HTTPSConnection('api.github.com', 443,
                        timeout=self.timeout, context=context)
                connection = self._connection
                if method == 'POST':
                    connection.connect()
                if connection.sock is not None:
                    connection.sock.settimeout(self.timeout)
                stage = 'send-or-response'
                connection.request(method, path, body=data, headers=headers)
                response = connection.getresponse()
                status, reply_headers = response.status, dict(response.headers.items())
                if status >= 300:
                    # Do not follow redirects or retain unread error bodies.
                    self._drop_connection()
                    return status, {}, None
                lengths = response.headers.get_all('Content-Length', [])
                encodings = response.headers.get_all('Transfer-Encoding', [])
                if (len(lengths) > 1 or len(encodings) > 1 or lengths and encodings
                        or lengths and re.fullmatch(r'[0-9]+', lengths[0].strip()) is None
                        or encodings and encodings[0].strip().lower() != 'chunked'):
                    raise GitHubUnavailable('GitHub response framing invalid')
                raw = response.read(MAX_RESPONSE + 1)
                if len(raw) > MAX_RESPONSE:
                    raise GitHubUnavailable('GitHub response exceeds the bounded limit')
                if response.length not in (None, 0) or (not response.will_close and not response.isclosed()):
                    raise GitHubUnavailable('GitHub response incomplete')
                result = json.loads(raw.decode('utf-8'))
                if response.will_close:
                    self._drop_connection()
                return status, reply_headers, result
            except (OSError, http.client.HTTPException, ValueError, UnicodeError):
                self._drop_connection()
                if method == 'POST':
                    raise GitHubMutationUnavailable(stage) from None
                raise GitHubUnavailable('GitHub response unavailable or invalid') from None
            except BaseException:
                self._drop_connection()
                raise
            finally:
                if response is not None:
                    try: response.close()
                    except OSError: self._drop_connection()

    def request(self, method, path, payload=None, *, allow_missing=False, before_send=lambda: None):
        self._check_owner()
        attempts = 3 if method == 'GET' else 1
        for attempt in range(attempts):
            if self._closed:
                raise GitHubUnavailable('Live GitHub client is closed')
            guard_passed = False
            def guard():
                nonlocal guard_passed
                before_send()
                guard_passed = True
            try:
                return super().request(method, path, payload, allow_missing=allow_missing,
                                       before_send=guard)
            except GitHubUnavailable:
                if not guard_passed or attempt == attempts-1:
                    raise
                time.sleep(attempt+1)


def _private(path, mode, directory=False):
    path = Path(path).absolute()
    if path.is_relative_to(REPO_ROOT) or path.resolve() != path:
        raise LiveReviewBlocked('Private path must be outside repository without symlinks')
    info = path.lstat()
    if (stat.S_IMODE(info.st_mode) != mode or info.st_uid != os.getuid()
            or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))):
        raise LiveReviewBlocked('Invalid private path permissions or type')
    return path


class GitHubLiveReviewV3:
    def close(self):
        self.client.close()

    def __init__(self, private_root, *, source_sha, recipient_private_key):
        self.root = _private(private_root, 0o700, True)
        self.key = _private(recipient_private_key, 0o600)
        if not isinstance(source_sha, str) or not re.fullmatch('[0-9a-f]{40}', source_sha):
            raise LiveReviewBlocked('Invalid frozen workflow SHA')
        self.source_sha = source_sha
        self.client = self._client()

    def _command(self, args, *, timeout=30):
        try:
            return subprocess.run(args, capture_output=True, timeout=timeout, check=False)
        except Exception:
            raise LiveReviewBlocked('Private subprocess failed; do not retry mutations') from None

    def _client(self):
        result = self._command(['gh', 'auth', 'token', '--hostname', 'github.com'])
        if result.returncode:
            raise LiveReviewBlocked('GitHub credential unavailable')
        return _ReadRetryGitHubClient(result.stdout.decode('ascii').strip())

    def _approval(self, token, request, policy):
        # Keep the fixed verifier, with a dedicated TLS transport for the live client.
        approval_type = (GitHubSceneRecoveryApprovalV3 if type(policy) is SceneRecoveryApprovalPolicyV3
                         else GitHubFullBodyApprovalV3)
        if type(self.client) is _ReadRetryGitHubClient:
            verifier = partial(verify_oidc, read_keys=self.client.fetch_oidc_keys)
            return approval_type(self.client, token, [request], policy, verifier=verifier)
        return approval_type(self.client, token, [request], policy)

    def _get(self, suffix):
        return self.client.request('GET', '/repos/' + REPOSITORY + suffix)[0]

    def _environment(self):
        repo = self._get('')
        if repo.get('id') != REPOSITORY_ID or repo.get('full_name') != REPOSITORY:
            raise LiveReviewBlocked('Repository identity changed')
        for name, expected in CONFIG.items():
            if self._get('/actions/variables/' + name).get('value') != expected:
                raise LiveReviewBlocked('Authority configuration changed')
        env = self._get('/environments/compose-review')
        rules = [r for r in env.get('protection_rules', []) if r.get('type') == 'required_reviewers']
        if (env.get('name') != 'compose-review' or env.get('can_admins_bypass') is not False
                or len(rules) != 1 or rules[0].get('prevent_self_review') is not True
                or type(rules[0].get('reviewers')) is not list):
            raise LiveReviewBlocked('Protected reviewer policy changed')
        reviewers = rules[0]['reviewers']
        if (len(reviewers) != 1 or reviewers[0].get('type') != 'User'
                or reviewers[0].get('reviewer', {}).get('id') != 84822776):
            raise LiveReviewBlocked('Protected reviewer identity changed')
        return env

    def _env(self, run):
        return dict(CONFIG, GITHUB_REPOSITORY=REPOSITORY, GITHUB_REPOSITORY_ID=str(REPOSITORY_ID),
                    GITHUB_REF=REF, GITHUB_RUN_ATTEMPT='1', GITHUB_EVENT_NAME='workflow_dispatch',
                    GITHUB_WORKFLOW_REF=REPOSITORY + '/' + WORKFLOW + '@' + REF,
                    GITHUB_WORKFLOW_SHA=run['head_sha'], GITHUB_SHA=run['head_sha'],
                    GITHUB_RUN_ID=str(run['id']))

    def _artifact(self, run, name, filename, limit, directory):
        artifacts = self._get('/actions/runs/' + str(run['id']) + '/artifacts?per_page=100')
        if artifacts.get('total_count', 0) > 100:
            raise LiveReviewBlocked('Unexpected artifact count')
        found = [a for a in artifacts.get('artifacts', []) if a.get('name') == name]
        if not found:
            return None
        if len(found) != 1 or found[0].get('expired') or found[0].get('size_in_bytes', limit*2+1) > limit*2:
            raise LiveReviewBlocked('Invalid artifact metadata')
        # gh handles authenticated API redirects; ZIP members are read without extraction.
        result = self._command(['gh', 'api', '--hostname', 'github.com',
            '/repos/' + REPOSITORY + '/actions/artifacts/' + str(found[0]['id']) + '/zip'])
        if result.returncode:
            return None
        if len(result.stdout) > limit*2:
            raise LiveReviewBlocked('Oversized artifact archive')
        try:
            with zipfile.ZipFile(io.BytesIO(result.stdout)) as archive:
                entries = archive.infolist()
                if (len(entries) != 1 or entries[0].filename != filename
                        or entries[0].file_size > limit or entries[0].flag_bits & 1
                        or stat.S_ISLNK(entries[0].external_attr >> 16)):
                    raise ValueError()
                raw = archive.read(entries[0])
        except Exception:
            raise LiveReviewBlocked('Unsafe artifact archive') from None
        directory.mkdir(mode=0o700, exist_ok=True)
        _private(directory, 0o700, True)
        path = directory / filename
        if not path.exists():
            with path.open('xb') as output:
                os.chmod(path, 0o600)
                output.write(raw)
        elif _private(path, 0o600).read_bytes() != raw:
            raise LiveReviewBlocked('Artifact changed')
        return raw

    def consume_prepared(self, bundle, request, on_review):
        if type(request) is not RequestV2 or request.profile_id != PROFILE:
            raise LiveReviewBlocked('Explicit full-body profile required')
        return self._consume_prepared(bundle, request, on_review)

    def consume_scene_recovery(self, reader, *, snapshot, expected_draft_digest, handle,
                               expected_request_digest, request, context_bytes, on_review):
        from deployment_compose_scene_checkpoint_v3_host import SceneCheckpointReaderV3
        from deployment_compose_scene_recovery_intent_v3_host import (
            scene_recovery_public_review, verify_scene_recovery_intent)

        if (type(reader) is not SceneCheckpointReaderV3 or type(request) is not RequestV2
                or request.source.source_sha != self.source_sha or not callable(on_review)):
            raise LiveReviewBlocked('Exact scene recovery preparation required')

        def current_projection():
            review = verify_scene_recovery_intent(reader, snapshot=snapshot,
                expected_draft_digest=expected_draft_digest, handle=handle,
                expected_request_digest=expected_request_digest, request=request, context_bytes=context_bytes)
            return scene_recovery_public_review(review)

        projection = current_projection()
        bundle = reader.context.history._bundle

        def before_consume():
            if current_projection() != projection:
                raise LiveReviewBlocked('Scene recovery review changed before consumption')

        return self._consume_prepared(bundle, request, on_review,
                                      scene_recovery=projection, before_consume=before_consume)

    def _consume_prepared(self, bundle, request, on_review, *, scene_recovery=None, before_consume=None):
        if type(bundle) is not ExecutionBundleV3 or type(request) is not RequestV2 or not callable(on_review):
            raise LiveReviewBlocked('Exact prepared types required')
        if request.plan_hash != bundle.digest:
            raise LiveReviewBlocked('Prepared request mismatch')
        self._environment()
        branch = self._get('/git/ref/heads/' + REF.removeprefix('refs/heads/'))
        if branch.get('object', {}).get('sha') != self.source_sha:
            raise LiveReviewBlocked('Published workflow ref differs from frozen SHA')
        deadline = min(time.time() + 900, parse_stamp(request.expires_at).timestamp())
        if deadline <= time.time():
            raise LiveReviewBlocked('Request expired')
        session = self.root / ('review-' + request.digest())
        session.mkdir(mode=0o700)  # Exclusive: never replay an ambiguous launch.
        public = dict(request=asdict(request), review=bundle.public_review())
        if scene_recovery is not None:
            public['sceneRecovery'] = scene_recovery
        payload = canonical(dict(ref=REF.removeprefix('refs/heads/'), inputs=dict(mode='launch',
            public_payload=canonical(public))))
        payload_path = session / 'dispatch.json'
        with payload_path.open('x') as output:
            os.chmod(payload_path, 0o600)
            output.write(payload)
        dispatched = datetime.now(timezone.utc).replace(microsecond=0)
        result = self._command(['gh', 'api', '--hostname', 'github.com', '--method', 'POST',
            '/repos/' + REPOSITORY + '/actions/workflows/compose-full-body-review.yml/dispatches',
            '--input', str(payload_path)])
        if result.returncode:
            raise LiveReviewBlocked('Dispatch outcome unknown; do not retry')
        selected = None
        raw = None
        while time.time() < deadline:
            if selected is None:
                listing = self._get('/actions/workflows/compose-full-body-review.yml/runs?event=workflow_dispatch&per_page=100')
                matches = []
                for run in listing.get('workflow_runs', []):
                    if (run.get('head_sha') == self.source_sha and run.get('path') == WORKFLOW
                            and run.get('run_attempt') == 1 and run.get('event') == 'workflow_dispatch'
                            and run.get('actor', {}).get('login') == 'github-actions[bot]'
                            and parse_stamp(run['created_at']) >= dispatched):
                        candidate = self._artifact(run, 'compose-full-body-public-review', 'bundle.json', 65536,
                                                   session / ('public-' + str(run['id'])))
                        if candidate is None:
                            continue
                        try:
                            verified = verify_prepared_review(candidate.decode('ascii'), self._env(run), bundle, request,
                                                              expected_scene_recovery=scene_recovery)
                        except ValueError:
                            continue
                        matches.append((run, candidate, verified))
                if len(matches) > 1:
                    raise LiveReviewBlocked('Multiple matching review runs')
                if matches:
                    selected, raw, (_, policy, approval_hash) = matches[0]
                    notice = dict(url=selected['html_url'], comment='dev-workflow approve ' + approval_hash,
                        operation=request.operation, requestHash=request.digest(), expiresAt=request.expires_at,
                        host=request.host_id, daemon=request.daemon_id, project=request.target.namespace,
                        components=list(request.components), imagechanges=bundle.public_review()['services'],
                        runId=selected['id'])
                    if scene_recovery is not None:
                        notice['sceneRecovery'] = dict(scene_recovery)
                    on_review(notice)
            if selected is not None:
                run = self._get('/actions/runs/' + str(selected['id']))
                if any(run.get(k) != selected.get(k) for k in ('id', 'head_sha', 'run_attempt', 'event', 'path', 'actor')):
                    raise LiveReviewBlocked('Review run identity changed')
                if run.get('status') == 'completed':
                    raise LiveReviewBlocked('Review run ended before consumption')
                approvals = self._get('/actions/runs/' + str(run['id']) + '/approvals')
                if any(a.get('state') == 'rejected' for a in approvals):
                    raise LiveReviewBlocked('Review rejected')
                cipher = self._artifact(run, 'compose-full-body-sealed-oidc', 'oidc.cms.der', 1048576,
                                        session / 'sealed')
                if cipher is not None:
                    self._environment()
                    _, policy, _ = verify_prepared_review(raw.decode('ascii'), self._env(run), bundle, request,
                                                           expected_scene_recovery=scene_recovery)
                    _private(self.key, 0o600)
                    result = self._command(['/usr/bin/openssl', 'cms', '-decrypt', '-inform', 'DER',
                        '-in', str(session / 'sealed/oidc.cms.der'), '-inkey', str(self.key)])
                    token = result.stdout
                    if result.returncode or len(token) > 32768 or not token.isascii() or token.count(b'.') != 2:
                        raise LiveReviewBlocked('Invalid sealed OIDC evidence')
                    approval = self._approval(token.decode('ascii'), request, policy)
                    grant = approval.validate(request)
                    _check_execution_reserve(request, approval, grant)
                    with (session / 'consumption-started').open('x') as marker:
                        os.chmod(marker.name, 0o600)
                    def guard():
                        stage = 'initial-reserve'
                        try:
                            _check_execution_reserve(request, approval, grant)
                            if before_consume is not None:
                                stage = 'scene-recheck'
                                before_consume()
                                stage = 'consent-recheck'
                                if approval.validate(request) != grant:
                                    raise LiveReviewBlocked('Scene recovery consent changed before consumption')
                                stage = 'final-reserve'
                                _check_execution_reserve(request, approval, grant)
                        except Exception:
                            if scene_recovery is not None:
                                try:
                                    fd = os.open(session/'consumption-preflight-failed.json',
                                                 os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
                                    with os.fdopen(fd, 'w') as diagnostic:
                                        diagnostic.write(canonical(dict(stage=stage, observedAt=int(time.time()))))
                                except OSError:
                                    pass
                            raise
                    receipt = approval.consume(grant, request, before_consume=guard)
                    return approval, receipt, dict(runId=run['id'], url=selected['html_url'],
                        requestHash=request.digest(), privateSession=str(session), expiresAt=request.expires_at)
            time.sleep(min(5, max(0, deadline - time.time())))
        raise LiveReviewBlocked('Review expired; private evidence preserved')
