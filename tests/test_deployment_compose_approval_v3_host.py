from __future__ import annotations

import copy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(1, str(ROOT / 'packs/deployment/scripts'))
import deployment_compose_approval_v3_host as host
from deployment_contract_v2 import RequestV2, SourceIdentity, TargetIdentity
from release_execute import AuthorizationUnavailable, Grant
from tests.test_release_host import Client, SHA, claims, policy as release_policy


def deadline(minutes=20):
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime('%Y-%m-%dT%H:%M:%SZ')


def policy(**changes):
    values = dict(vars(release_policy()), environment='observer', approval_environment='compose-review',
                  operation='deploy', profile_version='3', source_sha=SHA,
                  target=TargetIdentity('compose', 'dw-blog', 'stack'), deployment_environment='staging',
                  production=False, daemon_id='daemon-1', host_id='host-one',
                  components=('api', 'web'), protected_components=('db', 'redis'), policy_hash='f' * 64, bundle_hash='e' * 64)
    return host.FullBodyApprovalPolicyV3(**dict(values, **changes))


def request(**changes):
    values = dict(schema_version=2, operation='deploy', profile_id=host.PROFILE, profile_version='3',
                  source=SourceIdentity('github.com', 'https://github.com/sample/target.git', 2, 'sample/target', SHA),
                  target=TargetIdentity('compose', 'dw-blog', 'stack'), environment='staging', production=False,
                  daemon_id='daemon-1', components=('api', 'web'), protected_components=('db', 'redis'),
                  before_hash='a' * 64, after_hash='b' * 64, artifact_digest='c' * 64,
                  observation_hash='d' * 64, history_hash=None, host_id='host-one',
                  plan_hash='e' * 64, policy_hash='f' * 64, expires_at=deadline(), max_uses=1)
    return RequestV2(**dict(values, **changes))


class SceneRecoveryLedgerTests(unittest.TestCase):
    def test_second_approved_run_cannot_consume_same_request(self):
        recovery=request(operation='recovery',profile_id=host.SCENE_RECOVERY_PROFILE,
                         history_hash='1'*64,components=('web',))
        first_policy=host.SceneRecoveryApprovalPolicyV3(
            **vars(policy(operation='recovery',expected_history_hash=recovery.history_hash,components=('web',))),
            expected_observation_hash=recovery.observation_hash,expected_scene_review_hash='2'*64)

        def approved(config):
            client=Client(config,[recovery])
            env=client.data.pop('/repos/sample/host/environments/release')
            env['name']='compose-review'
            client.data['/repos/sample/host/environments/compose-review']=env
            run='/repos/sample/host/actions/runs/123'
            review=client.data.pop(run+'/approvals')
            review[0]['environments'][0]['name']='compose-review'
            new_run=run.removesuffix('123')+str(config.run_id)
            client.data[new_run]=dict(client.data.pop(run),id=config.run_id)
            client.data[new_run+'/approvals']=review
            token=dict(claims(config),aud=host.AUDIENCE)
            return host.GitHubSceneRecoveryApprovalV3(client,'signed',[recovery],config,verifier=lambda _: token)

        first=approved(first_policy)
        second=approved(replace(first_policy,run_id=456))
        self.assertNotEqual(first.bundle_hash,second.bundle_hash)
        second.client.markers=first.client.markers
        grant=first.validate(recovery)
        first.consume(grant,recovery)
        first.check_consumed_intent(recovery)
        self.assertEqual(list(first.client.markers),['tags/workflow-compose-scene-recovery-v3/'+recovery.digest()])
        with self.assertRaises(AuthorizationUnavailable):
            second.consume(second.validate(recovery),recovery)
        with self.assertRaises(AuthorizationUnavailable):
            second.check_consumed_intent(recovery)
        self.assertEqual(len(first.client.markers),1)


class ComposeApprovalTests(unittest.TestCase):
    def setUp(self):
        self.req = request()
        self.policy = policy()
        self.claims = dict(claims(self.policy), aud=host.AUDIENCE)
        self.client = self.client_for([self.req])

    def client_for(self, requests):
        client = Client(self.policy, requests)
        env = client.data.pop('/repos/sample/host/environments/release')
        env['name'] = self.policy.approval_environment
        client.data['/repos/sample/host/environments/' + self.policy.approval_environment] = env
        client.data['/repos/sample/host/actions/runs/123/approvals'][0]['environments'][0]['name'] = self.policy.approval_environment
        return client

    def approval(self, requests=None, client=None):
        return host.GitHubFullBodyApprovalV3(client or self.client, 'signed', requests or [self.req],
                                          self.policy, verifier=lambda _: copy.deepcopy(self.claims))

    def test_exact_review_consumes_independent_evidence_only(self):
        approval = self.approval()
        grant = approval.validate(self.req)
        self.assertIs(type(grant), host.FullBodyAuthorizationEvidenceV3)
        self.assertNotIsInstance(grant, Grant)
        receipt = approval.consume(grant, self.req)
        self.assertIs(type(receipt), host.FullBodyConsumptionEvidenceV3)
        self.assertEqual(receipt.request_hash, self.req.digest())
        self.assertTrue(next(iter(self.client.markers)).startswith('tags/workflow-compose-full-body-authorization-v3/'))
        with self.assertRaises(AuthorizationUnavailable):
            approval.guard(self.req)
        with self.assertRaises(AuthorizationUnavailable):
            approval.consume(grant, self.req)

    def test_deploy_and_rollback_require_fresh_operation_policy_and_review(self):
        rollback = replace(self.req, operation='rollback', history_hash='1' * 64)
        with self.assertRaises(AuthorizationUnavailable):
            self.approval([rollback], mock.Mock())
        self.policy = replace(self.policy, operation='rollback', approval_environment='compose-rollback-review',
                              expected_history_hash=rollback.history_hash)
        self.claims = dict(claims(self.policy), aud=host.AUDIENCE)
        self.client = self.client_for([rollback])
        self.assertEqual(self.approval([rollback]).consume(self.approval([rollback]).validate(rollback), rollback).request_hash, rollback.digest())

    def test_scope_and_profile_rejected_before_network(self):
        cases = [replace(self.req, profile_version='1'), replace(self.req, profile_version='2'),
                 replace(self.req, plan_hash='0' * 64), replace(self.req, host_id='other'),
                 replace(self.req, profile_id='docker-container-replace-v1'),
                 replace(self.req, production=True),
                 replace(self.req, components=('api',)),
                 replace(self.req, protected_components=('db',)),
                 replace(self.req, daemon_id='other'),
                 replace(self.req, target=TargetIdentity('compose', 'elsewhere', 'stack')),
                 replace(self.req, source=replace(self.req.source, project_id=99)),
                 replace(self.req, source=replace(self.req.source, source_sha='b' * 40)),
                 replace(self.req, policy_hash='0' * 64)]
        for req in cases:
            with self.subTest(req=req.digest()):
                client = mock.Mock()
                with self.assertRaises(AuthorizationUnavailable):
                    self.approval([req], client)
                client.request.assert_not_called()

    def test_v1_grant_replay_and_wrong_review_denied(self):
        approval = self.approval()
        with self.assertRaises(AuthorizationUnavailable):
            approval.consume(Grant('x', self.req.digest(), deadline(), 1), self.req)
        self.client.data['/repos/sample/host/actions/runs/123/approvals'][0]['comment'] = 'dev-workflow approve ' + '0' * 64
        with self.assertRaises(AuthorizationUnavailable):
            self.approval()

    def test_oidc_audience_must_be_compose_specific(self):
        self.claims['aud'] = 'dev-workflow-deployment-host'
        with self.assertRaises(AuthorizationUnavailable):
            self.approval()


class FullBodyBoundaryTests(ComposeApprovalTests):
    def test_consumed_intent_is_not_runtime_admission(self):
        approval = self.approval()
        with self.assertRaises(AuthorizationUnavailable):
            approval.check_consumed_intent(self.req)
        approval.consume(approval.validate(self.req), self.req)
        self.assertIsNone(approval.check_consumed_intent(self.req))
        with self.assertRaisesRegex(AuthorizationUnavailable, 'runtimePermit'):
            approval.guard(self.req)
        self.client.data['/repos/sample/host/actions/runs/123/approvals'][0]['comment'] = 'changed'
        with self.assertRaises(AuthorizationUnavailable):
            approval.check_consumed_intent(self.req)

    def test_unsafe_policy_rejected(self):
        for changes in (dict(production=True), dict(production=0), dict(bundle_hash=True),
                        dict(target=TargetIdentity('compose', 'production', 'stack')),
                        dict(profile_version='1'), dict(profile_version='2'),
                        dict(components=('web', 'api')), dict(protected_components=('api',))):
            with self.subTest(changes=changes), self.assertRaises(AuthorizationUnavailable):
                policy(**changes)

    def test_recovery_and_pinned_history(self):
        for operation in ('rollback', 'recovery'):
            with self.subTest(operation=operation), self.assertRaises(AuthorizationUnavailable):
                policy(operation=operation)
            self.req = request(operation=operation, history_hash='1' * 64)
            self.policy = policy(operation=operation, expected_history_hash='1' * 64)
            self.claims = dict(claims(self.policy), aud=host.AUDIENCE)
            self.client = self.client_for([self.req])
            approval = self.approval()
            approval.consume(approval.validate(self.req), self.req)
            self.assertIsNone(approval.check_consumed_intent(self.req))
            with self.assertRaises(AuthorizationUnavailable):
                self.approval([replace(self.req, history_hash='2' * 64)], mock.Mock())
        with self.assertRaises(ValueError):
            request(operation='recovery')

    def test_exact_human_digest_and_environment_rules(self):
        for change in ('image', 'host', 'bundle', 'bypass', 'environment'):
            self.setUp()
            if change == 'image':
                self.req = replace(self.req, artifact_digest='0' * 64)
            elif change == 'host':
                self.policy = replace(self.policy, host_id='other')
                self.req = replace(self.req, host_id='other')
            elif change == 'bundle':
                self.policy = replace(self.policy, bundle_hash='0' * 64)
                self.req = replace(self.req, plan_hash='0' * 64)
            elif change == 'bypass':
                self.client.data['/repos/sample/host/environments/compose-review']['can_admins_bypass'] = True
            else:
                self.client.data['/repos/sample/host/actions/runs/123/approvals'][0]['environments'][0]['name'] = 'other'
            with self.subTest(change=change), self.assertRaises(AuthorizationUnavailable):
                self.approval()

    def test_ledger_replay_tampering_and_expiry(self):
        approval = self.approval()
        approval.consume(approval.validate(self.req), self.req)
        replay = self.approval()
        with self.assertRaises(AuthorizationUnavailable):
            replay.consume(replay.validate(self.req), self.req)
        marker = next(iter(self.client.markers))
        self.client.markers[marker]['object']['sha'] = '0' * 40
        with self.assertRaises(AuthorizationUnavailable):
            approval.check_consumed_intent(self.req)
        with mock.patch.object(host.time, 'time', return_value=datetime.now(timezone.utc).timestamp() + 7200):
            with self.assertRaises(AuthorizationUnavailable):
                approval.check_consumed_intent(self.req)
        with self.assertRaises(AuthorizationUnavailable):
            self.approval([replace(self.req, expires_at=deadline(61))], mock.Mock())

    def test_default_real_verifier_and_isolated_types(self):
        import release_host
        with mock.patch.object(release_host, 'verify_oidc', side_effect=AuthorizationUnavailable('no token')) as verifier:
            with self.assertRaises(AuthorizationUnavailable):
                host.GitHubFullBodyApprovalV3(self.client, 'signed', [self.req], self.policy)
            verifier.assert_called_once_with('signed')
        import deployment_compose_approval_host as old
        approval = self.approval()
        grant = approval.validate(self.req)
        with self.assertRaises(AuthorizationUnavailable):
            approval.consume(old.ComposeAuthorizationEvidence(**vars(grant)), self.req)
        self.assertEqual(self.policy.bundle_context()['bundle_hash'], self.req.plan_hash)


class ParallelAuthorityTests(unittest.TestCase):
    client_for = ComposeApprovalTests.client_for

    def setUp(self):
        ComposeApprovalTests.setUp(self)
        import deployment_compose_live_review_v3_host as live
        self.live = live
        self.live_client = object.__new__(live._ReadRetryGitHubClient)
        self.batches = []

    def fetch(self, _client, queries):
        self.batches.append(queries)
        return {role: self.client.request('GET',path)[0] for role,path in queries}

    def approval(self, verifier=None):
        return host.GitHubFullBodyApprovalV3(
            self.live_client, 'signed', [self.req], self.policy,
            verifier=verifier or (lambda _: copy.deepcopy(self.claims)))

    def batch_patch(self, callback=None):
        return mock.patch.object(self.live._ReadRetryGitHubClient, 'fetch_authority_reads',
                                 autospec=True, side_effect=callback or self.fetch)

    def test_exact_live_client_fetches_seven_fresh_roles_each_check(self):
        with self.batch_patch(), mock.patch.object(self.live._ReadRetryGitHubClient, 'request') as sequential:
            approval = self.approval()
            first = approval.validate(self.req)
            self.assertEqual(len(self.batches), 2)
            self.assertEqual(len(self.batches[0]), 7)
            self.assertEqual(self.batches[0], self.batches[1])
            self.client.data['/repos/sample/host/actions/runs/123/approvals'][0]['comment'] = 'revoked'
            with self.assertRaises(AuthorizationUnavailable):
                approval.validate(self.req)
            self.assertEqual(len(self.batches), 3)
            self.assertEqual(first.request_hash, self.req.digest())
            sequential.assert_not_called()

    def test_scene_recovery_uses_fresh_batches_and_rechecks_consumed_ledger(self):
        self.req = request(operation='recovery', profile_id=host.SCENE_RECOVERY_PROFILE,
                           history_hash='1'*64, components=('web',))
        self.policy = host.SceneRecoveryApprovalPolicyV3(
            **vars(policy(operation='recovery', expected_history_hash=self.req.history_hash, components=('web',))),
            expected_observation_hash=self.req.observation_hash, expected_scene_review_hash='2'*64)
        self.claims = dict(claims(self.policy), aud=host.AUDIENCE)
        self.client = self.client_for([self.req])

        def request_live(_client, *args, **kwargs):
            return self.client.request(*args, **kwargs)

        with self.batch_patch(), mock.patch.object(self.live._ReadRetryGitHubClient, 'request',
                                                  autospec=True, side_effect=request_live) as direct:
            approval = host.GitHubSceneRecoveryApprovalV3(
                self.live_client, 'signed', [self.req], self.policy,
                verifier=lambda _: copy.deepcopy(self.claims))
            receipt = approval.consume(approval.validate(self.req), self.req)
            approval.verify_consumption_receipt(self.req, receipt)
            self.assertEqual(len(self.batches), 5)
            self.assertTrue(all(len(queries) == 7 for queries in self.batches))
            self.assertEqual([call.args[1] for call in direct.call_args_list], ['POST', 'GET'])
            self.assertIn('workflow-compose-scene-recovery-v3/', direct.call_args_list[-1].args[2])

            with self.assertRaises(AuthorizationUnavailable):
                approval.verify_consumption_receipt(self.req, replace(receipt))
            self.assertEqual(len(self.batches), 5)

            self.client.data['/repos/sample/host/actions/runs/123/approvals'][0]['comment'] = 'revoked'
            with self.assertRaises(AuthorizationUnavailable):
                approval.verify_consumption_receipt(self.req, receipt)
            self.assertEqual(len(self.batches), 6)
            self.assertEqual(direct.call_count, 2)

    def test_invalid_jwt_or_claims_never_start_batch(self):
        with self.batch_patch() as fetch:
            with self.assertRaises(AuthorizationUnavailable):
                host.GitHubFullBodyApprovalV3(self.live_client, 'invalid-jwt', [self.req], self.policy)
            with self.assertRaises(AuthorizationUnavailable):
                self.approval(verifier=mock.Mock(side_effect=AuthorizationUnavailable('bad signature')))
            self.claims['repository_id'] = '999'
            with self.assertRaises(AuthorizationUnavailable):
                self.approval()
            fetch.assert_not_called()

    def test_consumed_guard_reads_ledger_with_fresh_authority_without_second_post(self):
        def request(_client, *args, **kwargs):
            return self.client.request(*args, **kwargs)
        with self.batch_patch(), mock.patch.object(self.live._ReadRetryGitHubClient, 'request',
                                                  autospec=True, side_effect=request) as direct:
            approval = self.approval()
            with self.assertRaises(AuthorizationUnavailable):
                approval.check_consumed_intent(self.req)
            self.assertEqual(len(self.batches),1)
            approval.consume(approval.validate(self.req), self.req)
            self.assertEqual(len(self.batches), 4)
            self.assertTrue(all(len(queries)==7 for queries in self.batches))
            approval.check_consumed_intent(self.req)
            self.assertEqual(len(self.batches), 5)
            marker=approval._ledger_marker(self.req)
            path='/repos/sample/ledger/git/ref/'+marker
            self.assertEqual(dict(self.batches[-1])['consumed-ledger'],path)
            self.assertEqual(len(self.batches[-1]),8)
            self.client.markers[marker]['object']['sha']='0'*40
            with self.assertRaisesRegex(AuthorizationUnavailable,'ledger changed'):
                approval.check_consumed_intent(self.req)
            self.client.markers[marker]['object']['sha']=self.policy.ledger_sha
            self.client.data['/repos/sample/host/actions/runs/123/approvals'][0]['comment'] = 'revoked'
            with self.assertRaises(AuthorizationUnavailable):
                approval.check_consumed_intent(self.req)
            self.assertEqual(len(self.batches), 7)
            self.assertEqual([call.args[1] for call in direct.call_args_list], ['POST'])

    def test_consumed_guard_rejects_oidc_expiry_while_ledger_batch_is_in_flight(self):
        import release_host
        def direct(_client, *args, **kwargs):
            return self.client.request(*args, **kwargs)
        now=[release_host.time.time()]
        def fetch_then_expire(client, queries):
            values=self.fetch(client,queries)
            if 'consumed-ledger' in dict(queries):
                now[0]=self.claims['exp']
            return values
        with self.batch_patch(fetch_then_expire), mock.patch.object(self.live._ReadRetryGitHubClient,'request',
                autospec=True,side_effect=direct), mock.patch.object(release_host.time,'time',side_effect=lambda:now[0]):
            approval=self.approval()
            approval.consume(approval.validate(self.req),self.req)
            with self.assertRaisesRegex(AuthorizationUnavailable,'expired during authority verification'):
                approval.check_consumed_intent(self.req)

    def test_fake_client_does_not_opt_in(self):
        with mock.patch.object(self.client, 'fetch_authority_reads', create=True) as fetch:
            ComposeApprovalTests.approval(self)
            fetch.assert_not_called()

    def test_source_path_mismatch_rejected(self):
        with self.batch_patch() as fetch, mock.patch.object(self.live, '__file__', '/tmp/candidate.py'):
            with self.assertRaises(AuthorizationUnavailable):
                self.approval()
            fetch.assert_not_called()

    def test_same_host_and_target_remain_separate_reads(self):
        self.policy = replace(self.policy, target_repository=self.policy.host_repository, target_repository_id=1)
        self.req = replace(self.req, source=replace(self.req.source, origin='https://github.com/sample/host.git',
                                                  project_path='sample/host', project_id=1))
        self.client = self.client_for([self.req])
        with self.batch_patch():
            self.approval()
        queries = self.batches[0]
        self.assertEqual(len(queries), 7)
        self.assertEqual(queries[:2], (('host-repository', '/repos/sample/host'),
                                      ('target-repository', '/repos/sample/host')))

    def test_bad_batch_or_any_role_rejects_without_sequential_fallback(self):
        mutations = {
            'host-repository': lambda x: x.update(id=99),
            'target-repository': lambda x: x.update(id=99),
            'ledger-repository': lambda x: x.update(id=99),
            'oidc-subject': lambda x: x.update(use_default=False),
            'workflow-run': lambda x: x.update(status='completed'),
            'protected-environment': lambda x: x.update(can_admins_bypass=True),
            'approvals': lambda x: x[0].update(user={'id': 99}),
        }
        for role, mutate in mutations.items():
            def fetch(client, queries):
                result = self.fetch(client, queries)
                mutate(result[role])
                return result
            with self.subTest(role=role), self.batch_patch(fetch), self.assertRaises(AuthorizationUnavailable):
                self.approval()
        for result in ({}, {'extra': {}}, None, []):
            # None is the base hook's explicit sequential sentinel, so a live
            # client's invalid None must be rejected by its V3 hook.
            with self.subTest(result=result), self.batch_patch(lambda *_: result), \
                    mock.patch.object(self.live._ReadRetryGitHubClient, 'request') as sequential, \
                    self.assertRaises(AuthorizationUnavailable):
                self.approval()
            sequential.assert_not_called()
        def null_subject(client, queries):
            result = self.fetch(client, queries)
            result['oidc-subject'] = None
            return result
        with self.batch_patch(null_subject), self.assertRaises(AuthorizationUnavailable):
            self.approval()

    def test_token_expiring_during_batch_denies(self):
        import time
        now = time.time()
        with mock.patch.object(host.time, 'time', return_value=now) as clock:
            def fetch(client, queries):
                result = self.fetch(client, queries)
                clock.return_value = self.claims['exp'] + 1
                return result
            with self.batch_patch(fetch), self.assertRaises(AuthorizationUnavailable):
                self.approval()


if __name__ == '__main__':
    unittest.main()
