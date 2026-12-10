"""Exercise adopted configuration through the actual Bash distribution tools."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.test_upgrade_historical import archive_baseline, outside_core

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipIf(os.name == 'nt', 'Bash install coverage runs on Linux/macOS; PowerShell has integration.ps1')
class ConfigInstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.env = dict(os.environ, DEV_WORKFLOW_NON_INTERACTIVE='1', PYTHONDONTWRITEBYTECODE='1', LC_ALL='C')

    def install(self, *args, ok=True):
        result = subprocess.run(['bash', str(ROOT / 'scripts/install.sh'), '--target', str(self.root), *args], capture_output=True, text=True, env=self.env)
        self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)
        return result

    def cfg(self, action):
        result = subprocess.run([sys.executable, '-B', str(self.root / 'scripts/workflow_config.py'), action, '--repo', str(self.root)], capture_output=True, text=True, env=self.env)
        self.assertEqual(result.returncode, 0, result.stderr)

    def snapshot(self):
        return {str(p.relative_to(self.root)): p.read_bytes() for p in self.root.rglob('*') if p.is_file()}

    def declaration(self):
        return dict(schemaVersion=1, enabledCapabilities=['release'], commands={}, documents={}, extensions={'release': {'strategy': 'commit-sha'}})

    def test_core_reference_collision_is_rejected_before_install(self):
        rel = 'docs/WORKFLOW-CORE-REFERENCE.md'
        path = self.root / rel
        path.parent.mkdir()
        path.write_text('Project reference\n')
        before = self.snapshot()
        self.assertIn(rel, self.install(ok=False).stderr)
        self.assertEqual(self.snapshot(), before)
        stock = (ROOT / 'core' / rel).read_bytes().replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
        path.write_bytes(stock)
        self.install()
        self.assertEqual(path.read_bytes(), stock)

    def test_adopted_installer_updates_configuration_and_preserves_policy(self):
        self.install('--packs', 'release')
        project = self.root / 'workflow.config.json'
        manifest = self.root / '.dev-workflow/manifest.json'
        project.write_text(json.dumps(self.declaration()))
        self.cfg('adopt')
        policy = json.loads(manifest.read_text())['gitPolicy']
        before = self.snapshot()
        self.install('--enable-capabilities', 'containers:compose', '--dry-run')
        self.assertEqual(before, self.snapshot())
        self.install('--enable-capabilities', 'containers:compose')
        current = json.loads(manifest.read_text())
        self.assertEqual(current['enabledCapabilities'], ['release', 'containers:compose'])
        self.assertEqual(current['enabledCapabilities'], json.loads(project.read_text())['enabledCapabilities'])
        self.assertTrue(current['projectConfiguration']['adopted'])
        self.assertEqual(current['gitPolicy'], policy)
        self.assertFalse((self.root / '.agents').exists())
        project.write_text('{bad')
        before = self.snapshot()
        self.install(ok=False)
        self.assertEqual(before, self.snapshot())
        result = subprocess.run(['bash', str(ROOT / 'scripts/audit.sh'), '--target', str(self.root)], capture_output=True, text=True, env=self.env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('config.invalid', result.stdout)

    def test_clone_with_valid_unadopted_configuration_can_bootstrap(self):
        project = self.root / 'workflow.config.json'
        project.write_text(json.dumps(self.declaration()))
        before = project.read_bytes()
        self.install()
        self.assertEqual(before, project.read_bytes())
        manifest = json.loads((self.root / '.dev-workflow/manifest.json').read_text())
        self.assertEqual(manifest['enabledCapabilities'], [])
        self.assertIsNone(manifest.get('projectConfiguration'))
        self.cfg('adopt')
        self.assertEqual(json.loads((self.root / '.dev-workflow/manifest.json').read_text())['enabledCapabilities'], ['release'])

    def test_adding_a_pack_preserves_the_complete_existing_git_policy(self):
        self.install('--packs', 'delivery')
        path = self.root / '.dev-workflow/manifest.json'
        manifest = json.loads(path.read_text())
        policy = manifest['gitPolicy']
        policy.update(independentReviewRequired=True, directProtectedBranchPushAllowed=False)
        policy['reviewNotes'] = {'团队': 'first\u2028second\u0085third'}
        path.write_text(json.dumps(manifest))

        self.install('--packs', 'delivery,delivery-cicd')
        updated = json.loads(path.read_text())
        self.assertIn('delivery-cicd', updated['installedPacks'])
        self.assertEqual(updated['gitPolicy'], policy)
        result = subprocess.run(
            ['bash', str(ROOT / 'scripts/uninstall.sh'), '--target', str(self.root), '--packs', 'delivery-cicd'],
            capture_output=True, text=True, env=self.env,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(path.read_text())['gitPolicy'], policy)

    def test_all_packs_never_installs_skills_or_active_project_configuration(self):
        self.install('--all-packs')
        self.assertFalse((self.root / '.agents').exists())
        self.assertFalse((self.root / 'workflow.config.json').exists())
        self.assertTrue((self.root / 'scripts/release_prepare.py').exists())

    def test_installed_read_only_commands_never_create_bytecode(self):
        def git(*args):
            subprocess.run(['git', '-C', str(self.root), *args], check=True, capture_output=True)
        git('init', '-q')
        git('config', 'user.name', 'Test')
        git('config', 'user.email', 'test@example.test')
        self.install('--packs', 'release')
        (self.root / 'workflow.config.json').write_text(json.dumps(self.declaration()))
        self.cfg('adopt')
        git('add', 'workflow.config.json')
        git('commit', '-qm', 'project configuration')
        before = self.snapshot()
        env = dict(self.env)
        env.pop('PYTHONDONTWRITEBYTECODE', None)
        for name in ('workflow_check.py', 'release_prepare.py'):
            result = subprocess.run([sys.executable, str(self.root / 'scripts' / name), '--repo', str(self.root), '--json'],
                                    capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before, self.snapshot())
        self.assertFalse((self.root / 'scripts/__pycache__').exists())

    def test_audit_detects_missing_new_core_tool(self):
        self.install()
        (self.root / 'scripts/workflow_check.py').unlink()
        result = subprocess.run(['bash', str(ROOT / 'scripts/audit.sh'), '--target', str(self.root)],
                                capture_output=True, text=True, env=self.env)
        self.assertEqual(result.returncode, 1)
        self.assertIn('scripts/workflow_check.py', result.stdout)

    def test_published_v070_can_upgrade_then_add_new_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory).resolve()
            source = workspace / 'v0.7.0'
            archive_baseline(source, 'v0.7.0')
            old = subprocess.run(['bash', str(source / 'scripts/install.sh'), '--target', str(self.root)],
                                 capture_output=True, text=True, env=self.env)
            self.assertEqual(old.returncode, 0, old.stdout + old.stderr)
            agents = self.root / 'AGENTS.md'
            agents.write_bytes(agents.read_bytes() + b'\nProject-specific instructions.\n')
            before = agents.read_bytes()
            previous = json.loads((self.root / '.dev-workflow/manifest.json').read_text())
            self.assertEqual(previous['workflowVersion'], '0.7.0')
            plan = workspace / 'upgrade.json'
            upgrade = [sys.executable, str(ROOT / 'scripts/upgrade.py')]
            for args in (['plan', '--baseline', source, '--output', plan], ['apply', '--plan', plan]):
                result = subprocess.run([*upgrade, *args, '--target', self.root],
                                        capture_output=True, text=True, env=self.env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.install('--packs', 'release')
        current = json.loads((self.root / '.dev-workflow/manifest.json').read_text())
        self.assertEqual(current['workflowVersion'], (ROOT / 'VERSION').read_text().strip())
        self.assertNotEqual(current['workflowVersion'], previous['workflowVersion'])
        self.assertEqual(outside_core(agents.read_bytes()), outside_core(before))
        self.assertEqual(current['gitPolicy'], previous['gitPolicy'])
        self.assertTrue((self.root / 'scripts/workflow_check.py').is_file())
        self.assertTrue((self.root / 'scripts/release_prepare.py').is_file())


if __name__ == '__main__':
    unittest.main()
