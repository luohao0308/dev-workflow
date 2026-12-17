"""Exercise actual historical distributions, without synthetic old sources."""
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
ENV = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1', 'DEV_WORKFLOW_NON_INTERACTIVE': '1', 'PYTHONUTF8': '1'}
CORE_START = b'<!-- AI-WORKFLOW:CORE:START -->'
CORE_END = b'<!-- AI-WORKFLOW:CORE:END -->'


def snapshot(root):
    return {path.relative_to(root).as_posix(): path.read_bytes()
            for path in root.rglob('*') if path.is_file() and not path.is_symlink()}


def archive_baseline(destination, tag='v0.8.0'):
    result = subprocess.run(['git', '-C', str(ROOT), 'archive', '--format=tar', tag],
                            capture_output=True, env=ENV)
    if result.returncode:
        raise AssertionError(result.stderr.decode('utf-8', errors='replace'))
    destination.mkdir()
    with tarfile.open(fileobj=io.BytesIO(result.stdout), mode='r:') as archive:
        members = archive.getmembers()
        # Validate every member before extracting any of the historical distribution.
        for member in members:
            name = PurePosixPath(member.name)
            if (name.is_absolute() or '..' in name.parts or '\\' in member.name
                    or ':' in member.name or not name.parts
                    or not (member.isfile() or member.isdir())
                    or not (destination / member.name).resolve().is_relative_to(destination)):
                raise AssertionError('Unsafe historical archive member: ' + member.name)
        for member in members:
            path = destination / member.name
            if member.isdir():
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as source, path.open('wb') as target:
                    shutil.copyfileobj(source, target)
                path.chmod(stat.S_IMODE(member.mode) & 0o777)


def outside_core(data):
    start = data.index(CORE_START)
    finish = data.index(CORE_END) + len(CORE_END)
    if data[finish:finish + 2] == b'\r\n':
        finish += 2
    elif data[finish:finish + 1] == b'\n':
        finish += 1
    return data[:start], data[finish:]


class HistoricalUpgradeTests(unittest.TestCase):
    def test_cross_version_install_preserves_baseline_until_upgrade(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            baseline = root / 'v0.15.0'
            archive_baseline(baseline, '013f0207429b116083bcec012ba8d87fc8246991')
            target = root / 'project'
            target.mkdir()
            subprocess.run(['git', '-C', target, 'init', '-q'], check=True)
            def install(source, *options):
                return subprocess.run([sys.executable, source / 'scripts/workflow.py', 'install',
                                       '--target', target, '--non-interactive', *options],
                                      capture_output=True, text=True, encoding='utf-8', env=ENV)

            first = install(baseline)
            self.assertEqual(first.returncode, 0, first.stderr)
            before = snapshot(target)
            for args in ((), ('--packs', 'delivery-cicd'), ('--all-packs', '--dry-run')):
                with self.subTest(args=args):
                    refused = install(ROOT, *args)
                    self.assertNotEqual(refused.returncode, 0)
                    self.assertIn('upgrade.py', refused.stderr)
                    self.assertIn('0.15.0', refused.stderr)
                    self.assertEqual(snapshot(target), before)

            plan = root / 'plan.json'
            upgrade = [sys.executable, ROOT / 'scripts/upgrade.py']
            subprocess.run([*upgrade, 'plan', '--target', target, '--baseline', baseline, '--output', plan],
                           check=True, capture_output=True, env=ENV)
            subprocess.run([*upgrade, 'apply', '--target', target, '--plan', plan],
                           check=True, capture_output=True, env=ENV)
            added = install(ROOT, '--packs', 'delivery-cicd')
            self.assertEqual(added.returncode, 0, added.stderr)
            manifest = json.loads((target / '.dev-workflow/manifest.json').read_bytes())
            self.assertIn('delivery-cicd', manifest['installedPacks'])
            self.assertEqual(manifest['workflowVersion'], (ROOT / 'VERSION').read_text().strip())
            self.assertEqual((target / 'AGENTS.md').read_text(encoding='utf-8'),
                             (ROOT / 'core/AGENTS.md').read_text(encoding='utf-8'))

    def test_v015_patch_upgrade_checks_appended_core_against_old_distribution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            baseline = root / 'v0.15.0'
            archive_baseline(baseline, '013f0207429b116083bcec012ba8d87fc8246991')
            target = root / 'project'
            target.mkdir()
            agents = target / 'AGENTS.md'
            agents.write_bytes(b'# Project rules\n')
            subprocess.run([sys.executable, str(baseline / 'scripts/workflow.py'), 'install',
                            '--target', str(target), '--non-interactive'], env=ENV, capture_output=True, check=True)
            before = agents.read_bytes()
            args = [sys.executable, str(ROOT / 'scripts/upgrade.py'), 'plan', '--target', str(target),
                    '--baseline', str(baseline)]
            for clean in (True, False):
                with self.subTest(clean=clean):
                    if not clean:
                        agents.write_bytes(before.replace(CORE_END, b'Changed core\n' + CORE_END))
                    plan = json.loads(subprocess.check_output(args, env=ENV))
                    self.assertEqual(plan['ready'], clean, plan['conflicts'])
                    self.assertEqual('AGENTS.md' in plan['conflicts'], not clean)

    def test_v014_all_packs_upgrade_and_rollback(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            baseline = root / 'v0.14.0'
            archive_baseline(baseline, 'v0.14.0')
            target = root / 'project'
            target.mkdir()

            def run(*args):
                result = subprocess.run([*map(str, args)], capture_output=True, encoding='utf-8', env=ENV)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                return result.stdout

            run('git', '-C', target, 'init', '-q')
            agents = target / 'AGENTS.md'
            agents.write_bytes(b'# Project rules\r\n\r\nKeep this preamble.\r\n')
            if os.name == 'nt':
                run('pwsh', '-NoProfile', '-File', baseline / 'scripts/install.ps1',
                    '-TargetPath', target, '-AllPacks', '-NonInteractiveInstall')
            else:
                run('bash', baseline / 'scripts/install.sh', '--target', target, '--all-packs', '--non-interactive')
            agents.write_bytes(agents.read_bytes() + b'\nKeep this trailing rule.\n')
            legacy = target / 'scripts/deployment_execute.py'
            legacy.write_bytes(legacy.read_bytes() + b'\n# Local deployment customization\n')
            excludes = target / '.git/info/exclude'
            user_override = b'!/scripts/release_execute.py\n'
            excludes.write_bytes(excludes.read_bytes() + user_override)
            manifest = target / '.dev-workflow/manifest.json'
            before = snapshot(target)
            old_manifest = json.loads(manifest.read_bytes())
            command = (sys.executable, ROOT / 'scripts/upgrade.py')
            plan_path = root / 'plan.json'
            run(*command, 'plan', '--target', target, '--baseline', baseline, '--output', plan_path)
            plan = json.loads(plan_path.read_bytes())
            self.assertTrue(plan['ready'], plan['conflicts'])
            retired = {row['path'] for row in plan['entries'] if row['action'] == 'retire'}
            self.assertIn('scripts/deployment_execute.py', retired)
            self.assertIn('scripts/release_execute.py', retired)
            self.assertEqual(snapshot(target), before)

            applied = json.loads(run(*command, 'apply', '--target', target, '--plan', plan_path))
            new_manifest = json.loads(manifest.read_bytes())
            self.assertEqual(new_manifest['workflowVersion'], (ROOT / 'VERSION').read_text().strip())
            for key in ('installedPacks', 'enabledCapabilities', 'gitPolicy', 'onboarding'):
                self.assertEqual(old_manifest[key], new_manifest[key])
            self.assertEqual(outside_core(agents.read_bytes()), outside_core(before['AGENTS.md']))
            self.assertTrue(retired.isdisjoint(row['path'] for row in new_manifest['files']))
            for path in retired:
                self.assertEqual((target / path).read_bytes(), before[path])
            run('git', '-C', target, 'check-ignore', '--', 'scripts/deployment_execute.py')
            self.assertTrue(excludes.read_bytes().endswith(user_override))
            release_ignore = subprocess.run(['git', '-C', str(target), 'check-ignore', '--', 'scripts/release_execute.py'],
                                            capture_output=True, env=ENV)
            self.assertEqual(release_ignore.returncode, 1)
            run(sys.executable, ROOT / 'scripts/workflow.py', 'install', '--target', target,
                '--dry-run', '--non-interactive')
            run(*command, 'plan', '--target', target, '--output', root / 'second-plan.json')
            self.assertTrue(json.loads((root / 'second-plan.json').read_bytes())['ready'])
            run(*command, 'rollback', '--target', target, '--transaction', applied['transaction'])
            self.assertEqual({name: data for name, data in snapshot(target).items()
                              if not name.startswith('.dev-workflow/upgrades/')}, before)

    @unittest.skipIf(os.name == 'nt', 'v0.8.0 Bash archive fixtures run on Linux/macOS')
    def test_historical_upgrade_preserves_and_rejects_conflicting_runtime_helper(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            baseline = root / 'v0.8.0'
            archive_baseline(baseline)
            target = root / 'project'
            target.mkdir()
            installed = subprocess.run(['bash', str(baseline / 'scripts/install.sh'),
                                        '--target', str(target), '--non-interactive'],
                                       capture_output=True, text=True, env=ENV)
            self.assertEqual(installed.returncode, 0, installed.stdout + installed.stderr)
            helper = target / 'scripts/workflow_lock.py'
            helper.write_bytes(b'PROJECT_HELPER = True\n')
            (target / 'scripts/workflow_plan.py').write_bytes(b'PROJECT_PLAN = True\n')
            before = snapshot(target)
            plan_path = root / 'plan.json'
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/upgrade.py'),
                                     'plan', '--target', str(target), '--baseline', str(baseline),
                                     '--output', str(plan_path)], capture_output=True, text=True, env=ENV)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            plan = json.loads(plan_path.read_text(encoding='utf-8'))
            self.assertFalse(plan['ready'])
            self.assertIn('scripts/workflow_lock.py', plan['conflicts'])
            self.assertIn('scripts/workflow_plan.py', plan['conflicts'])
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/upgrade.py'),
                                     'apply', '--target', str(target), '--plan', str(plan_path)],
                                    capture_output=True, text=True, env=ENV)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(snapshot(target), before)

    @unittest.skipIf(os.name == 'nt', 'v0.8.0 Bash archive fixtures run on Linux/macOS')
    def test_local_v080_archive_upgrades_and_rolls_back_preserving_project_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            baseline = root / 'v0.8.0'
            archive_baseline(baseline)
            self.assertEqual((baseline / 'VERSION').read_text().strip(), '0.8.0')
            source = root / 'current-distribution'
            source.mkdir()
            for name in ('core', 'packs', 'scripts', 'src'):
                shutil.copytree(ROOT / name, source / name,
                                ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
            shutil.copy2(ROOT / 'VERSION', source / 'VERSION')
            current_version = (source / 'VERSION').read_text().strip()
            self.assertNotEqual(current_version, '0.8.0')
            target = root / 'project'
            target.mkdir()
            install = subprocess.run(['bash', str(baseline / 'scripts/install.sh'),
                                      '--target', str(target), '--packs', 'delivery',
                                      '--non-interactive'],
                                     capture_output=True, text=True, env=ENV)
            self.assertEqual(install.returncode, 0, install.stdout + install.stderr)
            manifest_path = target / '.dev-workflow/manifest.json'
            initial_manifest = json.loads(manifest_path.read_text())
            self.assertEqual(initial_manifest['workflowVersion'], '0.8.0')
            self.assertEqual(initial_manifest['gitPolicy']['pushActor'], 'user')
            adopt = subprocess.run([sys.executable, str(target / 'scripts/workflow_config.py'),
                                    'adopt', '--create', '--repo', str(target)],
                                   capture_output=True, text=True, env=ENV)
            self.assertEqual(adopt.returncode, 0, adopt.stdout + adopt.stderr)
            agents = target / 'AGENTS.md'
            agents.write_bytes(b'Project-specific preamble: preserve my rules.\n\n'
                               + agents.read_bytes()
                               + b'\nProject-specific trailing notes: keep this evidence.\n')
            before = snapshot(target)
            manifest = json.loads(manifest_path.read_text())
            outside_before = outside_core(before['AGENTS.md'])
            plan_path = root / 'reviewed-plan.json'

            def cli(*args):
                return subprocess.run([sys.executable, str(source / 'scripts/upgrade.py'),
                                       *map(str, args)], capture_output=True, text=True, env=ENV)

            planned = cli('plan', '--target', target, '--baseline', baseline, '--output', plan_path)
            self.assertEqual(planned.returncode, 0, planned.stdout + planned.stderr)
            plan = json.loads(plan_path.read_text())
            self.assertEqual(plan['fromVersion'], '0.8.0')
            self.assertEqual(plan['toVersion'], current_version)
            self.assertEqual(plan['baseline'], str(baseline))
            self.assertTrue(plan['ready'], plan)
            self.assertEqual(plan['conflicts'], [])
            self.assertTrue(any(entry['action'] in ('update', 'merge', 'create')
                                for entry in plan['entries']), 'Historical test must apply actual changes')
            self.assertEqual(snapshot(target), before)
            applied = cli('apply', '--target', target, '--plan', plan_path)
            self.assertEqual(applied.returncode, 0, applied.stdout + applied.stderr)
            transaction = json.loads(applied.stdout)['transaction']
            after_manifest = json.loads(manifest_path.read_text())
            self.assertEqual(after_manifest['workflowVersion'], current_version)
            self.assertEqual(after_manifest['gitPolicy'], manifest['gitPolicy'])
            self.assertEqual(after_manifest['projectConfiguration'], manifest['projectConfiguration'])
            self.assertEqual(after_manifest['enabledCapabilities'], manifest['enabledCapabilities'])
            self.assertEqual(after_manifest['installedPacks'], manifest['installedPacks'])
            self.assertEqual((target / 'workflow.config.json').read_bytes(), before['workflow.config.json'])
            self.assertEqual(outside_core(agents.read_bytes()), outside_before)
            self.assertFalse((target / 'scripts/upgrade.py').exists())
            rolled_back = cli('rollback', '--target', target, '--transaction', transaction)
            self.assertEqual(rolled_back.returncode, 0, rolled_back.stdout + rolled_back.stderr)
            restored = {name: data for name, data in snapshot(target).items()
                        if not name.startswith('.dev-workflow/upgrades/')}
            self.assertEqual(restored, before)
            journal = target / '.dev-workflow/upgrades' / transaction / 'journal.json'
            self.assertEqual(json.loads(journal.read_text())['status'], 'rolled-back')


if __name__ == '__main__':
    unittest.main()
