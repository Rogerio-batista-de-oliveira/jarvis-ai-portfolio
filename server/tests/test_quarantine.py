
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            prefix="jarvis_quarantine_"
        )
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.server = self.root / "server"
        modules = self.server / "system_tools"
        modules.mkdir(parents=True)
        original = (
            Path(__file__).resolve().parents[1]
            / "system_tools"
        )
        for name in (
            "__init__.py",
            "file_system.py",
            "path_policy.py",
            "transaction_journal.py"
        ):
            shutil.copy2(
                original / name,
                modules / name
            )
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.external = self.root / "external"
        self.external.mkdir()
        self.module_patch = patch.dict(sys.modules)
        self.module_patch.start()
        self.addCleanup(self.module_patch.stop)
        for name in list(sys.modules):
            if (
                name == "system_tools"
                or name.startswith("system_tools.")
            ):
                sys.modules.pop(name, None)
        self.path_patch = patch.object(
            sys,
            "path",
            [str(self.server)] + sys.path
        )
        self.path_patch.start()
        self.addCleanup(self.path_patch.stop)
        from system_tools import file_system
        from system_tools import path_policy
        self.fs = file_system
        self.assertEqual(
            path_policy.WORKSPACE_ROOT,
            self.workspace
        )
        self.assertTrue(
            Path(file_system.__file__)
            .resolve()
            .is_relative_to(self.root)
        )
        self.metadata = (
            self.fs._get_quarantine_metadata_path()
        )
        self.assertTrue(
            self.metadata.is_relative_to(
                self.server / "data"
            )
        )
    def make_file(self, name="document.txt"):
        path = self.workspace / name
        path.write_text(
            "Synthetic data",
            encoding="utf-8"
        )
        return path
    def quarantine(self, path):
        result = self.fs.delete_path(str(path))
        self.assertTrue(result["success"], result)
        item = Path(result["quarantine_path"])
        self.assertTrue(
            item.is_relative_to(
                self.server / "data" / "quarantine"
            )
        )
        return item
    def make_hardlink(self, source, destination):
        try:
            os.link(source, destination)
        except OSError as error:
            self.skipTest(str(error))
    def make_symlink(
        self, source, destination, directory=False
    ):
        try:
            destination.symlink_to(
                source,
                target_is_directory=directory
            )
        except OSError as error:
            self.skipTest(str(error))
    def test_normal_deletion(self):
        path = self.make_file()
        item = self.quarantine(path)
        self.assertFalse(path.exists())
        self.assertEqual(
            item.read_text(),
            "Synthetic data"
        )
    def test_original_restoration(self):
        path = self.make_file()
        item = self.quarantine(path)
        result = self.fs.restore_original_path(
            str(item)
        )
        self.assertTrue(result["success"], result)
        self.assertFalse(item.exists())
        self.assertEqual(
            path.read_text(),
            "Synthetic data"
        )
    def test_alternative_restoration(self):
        path = self.make_file()
        item = self.quarantine(path)
        destination = self.workspace / "restored.txt"
        result = self.fs.restore_path(
            str(item),
            str(destination)
        )
        self.assertTrue(result["success"], result)
        self.assertFalse(item.exists())
        self.assertEqual(
            destination.read_text(),
            "Synthetic data"
        )
    def test_external_destination(self):
        item = self.quarantine(self.make_file())
        destination = self.external / "blocked.txt"
        result = self.fs.restore_path(
            str(item),
            str(destination)
        )
        self.assertFalse(result["success"])
        self.assertTrue(item.exists())
        self.assertFalse(destination.exists())
    def test_existing_destination(self):
        item = self.quarantine(self.make_file())
        destination = self.workspace / "occupied.txt"
        destination.write_text("Protected")
        result = self.fs.restore_path(
            str(item),
            str(destination)
        )
        self.assertFalse(result["success"])
        self.assertTrue(item.exists())
        self.assertEqual(
            destination.read_text(),
            "Protected"
        )
    def test_workspace_root_protected(self):
        result = self.fs.delete_path(
            str(self.workspace)
        )
        self.assertFalse(result["success"])
        self.assertTrue(self.workspace.is_dir())
    def test_external_file_protected(self):
        path = self.external / "protected.txt"
        path.write_text("Protected")
        result = self.fs.delete_path(str(path))
        self.assertFalse(result["success"])
        self.assertEqual(path.read_text(), "Protected")
    def test_delete_rollback(self):
        path = self.make_file()
        with patch.object(
            self.fs,
            "_save_quarantine_metadata",
            side_effect=OSError("Synthetic failure")
        ):
            result = self.fs.delete_path(str(path))
        self.assertFalse(result["success"])
        self.assertEqual(
            path.read_text(),
            "Synthetic data"
        )
    def test_restore_rollback(self):
        path = self.make_file()
        item = self.quarantine(path)
        with patch.object(
            self.fs,
            "_save_quarantine_metadata",
            side_effect=OSError("Synthetic failure")
        ):
            result = self.fs.restore_path(
                str(item),
                str(path)
            )
        self.assertFalse(result["success"])
        self.assertFalse(path.exists())
        self.assertEqual(
            item.read_text(),
            "Synthetic data"
        )
    def test_metadata_read_write(self):
        self.fs._save_quarantine_metadata(
            {"test": "valid"}
        )
        self.assertEqual(
            self.fs._load_quarantine_metadata(),
            {"test": "valid"}
        )
    def test_metadata_hardlink(self):
        protected = self.external / "protected.json"
        protected.write_text("{}")
        self.metadata.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        self.make_hardlink(protected, self.metadata)
        with self.assertRaises(RuntimeError):
            self.fs._load_quarantine_metadata()
        with self.assertRaises(RuntimeError):
            self.fs._save_quarantine_metadata({})
        self.assertEqual(protected.read_text(), "{}")
    def test_metadata_symlink(self):
        protected = self.external / "protected.json"
        protected.write_text("{}")
        self.metadata.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        self.make_symlink(protected, self.metadata)
        with self.assertRaises(RuntimeError):
            self.fs._load_quarantine_metadata()
        with self.assertRaises(RuntimeError):
            self.fs._save_quarantine_metadata({})
        self.assertEqual(protected.read_text(), "{}")
    def test_broken_metadata_symlink(self):
        self.metadata.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        self.make_symlink(
            self.external / "missing.json",
            self.metadata
        )
        with self.assertRaises(RuntimeError):
            self.fs._load_quarantine_metadata()
    def test_direct_hardlink(self):
        protected = self.external / "protected.txt"
        protected.write_text("Protected")
        link = self.workspace / "link.txt"
        self.make_hardlink(protected, link)
        result = self.fs.delete_path(str(link))
        self.assertFalse(result["success"])
        self.assertTrue(link.exists())
        self.assertEqual(
            protected.read_text(),
            "Protected"
        )
    def test_directory_with_hardlink(self):
        protected = self.external / "protected.txt"
        protected.write_text("Protected")
        folder = self.workspace / "folder"
        folder.mkdir()
        self.make_hardlink(
            protected,
            folder / "link.txt"
        )
        result = self.fs.delete_path(str(folder))
        self.assertFalse(result["success"])
        self.assertTrue(folder.exists())
        self.assertEqual(
            protected.read_text(),
            "Protected"
        )
    def test_directory_with_symlink(self):
        folder = self.workspace / "folder"
        folder.mkdir()
        self.make_symlink(
            self.external,
            folder / "link",
            directory=True
        )
        result = self.fs.delete_path(str(folder))
        self.assertFalse(result["success"])
        self.assertTrue(folder.exists())
    def test_restore_hardlinked_file(self):
        item = self.quarantine(self.make_file())
        self.make_hardlink(
            item,
            self.external / "alias.txt"
        )
        destination = self.workspace / "restored.txt"
        result = self.fs.restore_path(
            str(item),
            str(destination)
        )
        self.assertFalse(result["success"])
        self.assertTrue(item.exists())
        self.assertFalse(destination.exists())
    @unittest.skipUnless(
        os.name == "nt",
        "Windows junction test"
    )
    def test_quarantine_junction(self):
        quarantine = (
            self.server / "data" / "quarantine"
        )
        quarantine.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        result = subprocess.run(
            [
                "cmd.exe", "/d", "/c", "mklink",
                "/J", str(quarantine),
                str(self.external)
            ],
            capture_output=True,
            text=True
        )
        if result.returncode != 0:
            self.skipTest("Junction unavailable")
        try:
            path = self.make_file()
            result = self.fs.delete_path(str(path))
            self.assertFalse(result["success"])
            self.assertTrue(path.exists())
            self.assertEqual(
                list(self.external.iterdir()),
                []
            )
        finally:
            os.rmdir(quarantine)
if __name__ == "__main__":
    unittest.main()
