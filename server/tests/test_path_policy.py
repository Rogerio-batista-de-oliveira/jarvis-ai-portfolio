import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
PROJECT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "path_policy",
    PROJECT / "server/system_tools/path_policy.py"
)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)
class PathPolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.workspace = self.base / "workspace"
        self.workspace.mkdir()
        self.external = self.base / "external"
        self.external.mkdir()
        self.original_root = policy.WORKSPACE_ROOT
        self.original_roots = policy.ALLOWED_ROOTS
        policy.WORKSPACE_ROOT = self.workspace
        policy.ALLOWED_ROOTS = (self.workspace,)
        self.addCleanup(self.restore_policy)
        self.normal = self.workspace / "normal.txt"
        self.normal.write_text("Internal test data")
        self.outside = self.external / "outside.txt"
        self.outside.write_text("External test data")
    def restore_policy(self):
        policy.WORKSPACE_ROOT = self.original_root
        policy.ALLOWED_ROOTS = self.original_roots
    def allowed(self, path):
        return policy.is_path_allowed(str(path))
    def test_workspace_root(self):
        self.assertTrue(self.allowed(self.workspace))
    def test_normal_file(self):
        self.assertTrue(self.allowed(self.normal))
    def test_new_file(self):
        self.assertTrue(
            self.allowed(self.workspace / "new.txt")
        )
    def test_nested_new_file(self):
        self.assertTrue(
            self.allowed(
                self.workspace / "documents/test.txt"
            )
        )
    def test_external_file(self):
        self.assertFalse(self.allowed(self.outside))
    def test_external_directory(self):
        self.assertFalse(self.allowed(self.external))
    def test_parent_traversal(self):
        self.assertFalse(
            self.allowed(
                self.workspace / "../external/outside.txt"
            )
        )
    def test_similar_directory_name(self):
        self.assertFalse(
            self.allowed(
                self.base / "workspace_fake/test.txt"
            )
        )
    def test_empty_path(self):
        self.assertFalse(policy.is_path_allowed(""))
    def test_whitespace_path(self):
        self.assertFalse(policy.is_path_allowed("   "))
    def test_null_path(self):
        self.assertFalse(policy.is_path_allowed(None))
    def test_missing_workspace(self):
        policy.WORKSPACE_ROOT = self.base / "missing"
        self.assertFalse(self.allowed(self.normal))
    def test_external_hardlink(self):
        link = self.workspace / "hardlink.txt"
        try:
            os.link(self.outside, link)
        except OSError:
            self.skipTest("Hard links unavailable")
        self.assertFalse(self.allowed(link))
        self.assertEqual(
            self.outside.read_text(),
            "External test data"
        )
    def test_internal_hardlink(self):
        link = self.workspace / "internal_link.txt"
        try:
            os.link(self.normal, link)
        except OSError:
            self.skipTest("Hard links unavailable")
        self.assertFalse(self.allowed(link))
        self.assertFalse(self.allowed(self.normal))
        link.unlink()
        self.assertTrue(self.allowed(self.normal))
    def test_external_symlink(self):
        link = self.workspace / "symlink"
        try:
            link.symlink_to(
                self.external,
                target_is_directory=True
            )
        except OSError:
            self.skipTest("Symlinks unavailable")
        try:
            self.assertFalse(self.allowed(link))
            self.assertFalse(
                self.allowed(link / "outside.txt")
            )
        finally:
            link.unlink()
    @unittest.skipUnless(
        os.name == "nt",
        "Windows junction test"
    )
    def test_external_junction(self):
        link = self.workspace / "junction"
        result = subprocess.run(
            [
                "cmd.exe", "/d", "/c", "mklink",
                "/J", str(link), str(self.external)
            ],
            capture_output=True,
            text=True
        )
        if result.returncode != 0:
            self.skipTest("Junction unavailable")
        try:
            self.assertFalse(self.allowed(link))
            self.assertFalse(
                self.allowed(link / "outside.txt")
            )
        finally:
            os.rmdir(link)
    def test_production_root_configuration(self):
        expected = PROJECT / "workspace"
        self.assertEqual(self.original_root, expected)
        self.assertEqual(
            self.original_roots,
            (expected,)
        )
if __name__ == "__main__":
    unittest.main()
