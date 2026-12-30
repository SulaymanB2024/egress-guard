"""Install static UI changes without disturbing the running Mac service."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SYNC = ROOT / 'scripts/sync-mac-control-center.py'
SOURCE = ROOT / 'macos/control-center/dashboard'


class AssetSyncTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.runtime = self.base / 'runtime'
        self.runtime.mkdir()
        self.dashboard = self.runtime / 'dashboard'
        self.sentinels = ['guard.py', 'dashboard_insights.py', 'dashboard_server.py', 'learn_store.py']
        for name in self.sentinels:
            (self.runtime / name).write_text('local-only')

    def sync(self, *options):
        return subprocess.run([sys.executable, '-B', str(SYNC), str(self.runtime), '--dashboard-only', *options],
                              capture_output=True, text=True, timeout=10)

    def test_install_and_readback_are_scoped_and_idempotent(self):
        self.assertEqual(self.sync().returncode, 1)
        self.assertFalse(self.dashboard.exists())
        result = self.sync('--install')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('reload the dashboard', result.stdout)
        self.assertEqual(self.sync().returncode, 0)
        before = {}
        expected = {'index.html', 'app.js', 'app.css', 'monitor.js', 'workspace.css',
                    'fingerprint-lab.js', 'bugs.js', 'marks.js', 'companies.js', 'PRODUCT.md', 'DESIGN_REFERENCES.md'}
        self.assertEqual(set(p.name for p in self.dashboard.iterdir()), expected)
        for path in self.dashboard.iterdir():
            self.assertEqual(path.read_bytes(), (SOURCE / path.name).read_bytes())
            before[path] = path.stat().st_ino
        self.assertEqual(self.sync('--install').returncode, 0)
        self.assertEqual({path: path.stat().st_ino for path in before}, before)
        self.assertEqual(set(p.name for p in self.runtime.iterdir()), set(self.sentinels) | {'dashboard'})
        for name in self.sentinels:
            self.assertEqual((self.runtime / name).read_text(), 'local-only')

    def test_does_not_follow_a_redirected_parent(self):
        outside = self.base / 'outside'
        outside.mkdir()
        self.dashboard.symlink_to(outside, target_is_directory=True)
        self.assertEqual(self.sync('--install').returncode, 2)
        self.assertEqual(list(outside.iterdir()), [])

    def test_late_nonregular_target_stops_before_any_write(self):
        self.dashboard.mkdir()
        marker = self.dashboard / 'index.html'
        marker.write_bytes((SOURCE / 'index.html').read_bytes())
        link = self.dashboard / 'DESIGN_REFERENCES.md'
        link.symlink_to(self.base / 'outside')
        self.assertEqual(self.sync('--install').returncode, 2)
        self.assertEqual(marker.read_bytes(), (SOURCE / 'index.html').read_bytes())
        self.assertFalse((self.base / 'outside').exists())
        self.assertEqual(set(self.dashboard.iterdir()), {marker, link})

    def sync_core(self, *options):
        return subprocess.run([sys.executable, '-B', str(SYNC), str(self.runtime), '--core-only', *options],
                              capture_output=True, text=True, timeout=10)

    def test_core_only_update_preserves_local_modules_and_assets(self):
        self.assertEqual(self.sync_core().returncode, 1)
        self.assertFalse((self.runtime / 'dashboard_core.py').exists())
        result = self.sync_core('--install')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('service restart separate', result.stdout)
        self.assertEqual(self.sync_core().returncode, 0)
        target = self.runtime / 'dashboard_core.py'
        self.assertEqual(target.read_bytes(), (SOURCE.parent / 'dashboard_core.py').read_bytes())
        self.assertEqual({p.name for p in self.runtime.iterdir()}, set(self.sentinels) | {target.name})
        before = target.stat().st_ino
        self.assertEqual(self.sync_core('--install').returncode, 0)
        self.assertEqual(before, target.stat().st_ino)
        for name in self.sentinels:
            self.assertEqual((self.runtime / name).read_text(), 'local-only')

    def test_core_only_refuses_ambiguous_scope_and_redirected_file(self):
        self.assertEqual(self.sync_core('--install', '--dashboard-only').returncode, 2)
        self.assertFalse(self.dashboard.exists())
        target = self.runtime / 'dashboard_core.py'
        self.assertFalse(target.exists())
        target.symlink_to(self.runtime / 'guard.py')
        self.assertEqual(self.sync_core('--install').returncode, 2)
        self.assertEqual((self.runtime / 'guard.py').read_text(), 'local-only')

    def test_refuses_to_overwrite_a_live_change_main_never_had(self):
        self.dashboard.mkdir()
        edited = self.dashboard / 'app.js'
        edited.write_text('// fixed in the live folder only\n')
        check = self.sync()
        self.assertEqual(check.returncode, 1)
        self.assertIn('app.js', check.stderr)
        result = self.sync('--install')
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn('app.js', result.stderr)
        self.assertEqual(edited.read_text(), '// fixed in the live folder only\n')
        self.assertEqual(list(self.dashboard.iterdir()), [edited], 'nothing else may be written either')

    def test_replaces_an_older_version_that_main_had(self):
        path = 'macos/control-center/dashboard_core.py'
        def git(*command):
            return subprocess.run(['git', '-C', str(ROOT), *command], capture_output=True, check=True).stdout
        current = (ROOT / path).read_bytes()
        older = next((body for body in (git('show', f'{commit}:{path}') for commit in
                      git('log', '--format=%H', 'origin/main', '--', path).decode().split())
                      if body != current), None)
        if older is None:
            self.skipTest('This checkout has no earlier history')
        target = self.runtime / 'dashboard_core.py'
        target.write_bytes(older)
        result = self.sync_core('--install')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_bytes(), current)
