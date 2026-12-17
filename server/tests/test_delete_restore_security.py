
import os
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch
import test_quarantine as fixture
class DeleteRestoreSecurityTests(unittest.TestCase):
    setUp = fixture.QuarantineTests.setUp
    make_symlink = fixture.QuarantineTests.make_symlink
    def assert_success(self, result):
        self.assertTrue(
            result.get("success"),
            result
        )
    def assert_rejected(self, result):
        self.assertFalse(
            result.get("success"),
            result
        )
    def make_document(self, directory, name="document.txt"):
        path = directory / name
        path.write_bytes(b"Original content")
        return path
    def quarantine_document(self):
        original = self.make_document(self.workspace)
        result = self.fs.delete_path(str(original))
        self.assert_success(result)
        item = Path(result["quarantine_path"])
        self.assertTrue(item.is_file())
        self.assertFalse(original.exists())
        return original, item
    def make_junction(self, target, link):
        if os.name != "nt":
            self.skipTest("Windows junction required")
        result = subprocess.run(
            [
                "cmd.exe",
                "/d",
                "/c",
                "mklink",
                "/J",
                str(link),
                str(target)
            ],
            capture_output=True,
            text=True
        )
        if result.returncode != 0:
            self.skipTest("Cannot create Windows junction")
        self.addCleanup(
            lambda: link.rmdir() if link.is_junction() else None
        )
        self.assertTrue(link.is_junction())
    # ==============================================
    # DELETE ANCESTOR SECURITY
    # ==============================================
    def test_delete_internal_symbolic_ancestor(self):
        directory = self.workspace / "documents"
        directory.mkdir()
        original = self.make_document(directory)
        link = self.workspace / "symbolic"
        self.make_symlink(
            directory,
            link,
            directory=True
        )
        result = self.fs.delete_path(
            str(link / original.name)
        )
        self.assert_rejected(result)
        self.assertEqual(
            original.read_bytes(),
            b"Original content"
        )
    def test_delete_external_symbolic_ancestor(self):
        original = self.make_document(self.external)
        link = self.workspace / "symbolic"
        self.make_symlink(
            self.external,
            link,
            directory=True
        )
        result = self.fs.delete_path(
            str(link / original.name)
        )
        self.assert_rejected(result)
        self.assertEqual(
            original.read_bytes(),
            b"Original content"
        )
    def test_delete_junction_ancestor(self):
        directory = self.workspace / "documents"
        directory.mkdir()
        original = self.make_document(directory)
        link = self.workspace / "junction"
        self.make_junction(directory, link)
        result = self.fs.delete_path(
            str(link / original.name)
        )
        self.assert_rejected(result)
        self.assertEqual(
            original.read_bytes(),
            b"Original content"
        )
    # ==============================================
    # RESTORE DESTINATION SECURITY
    # ==============================================
    def test_restore_symbolic_destination_ancestor(self):
        original, item = self.quarantine_document()
        directory = self.workspace / "destination"
        directory.mkdir()
        link = self.workspace / "symbolic"
        self.make_symlink(
            directory,
            link,
            directory=True
        )
        result = self.fs.restore_path(
            str(item),
            str(link / "restored.txt")
        )
        self.assert_rejected(result)
        self.assertTrue(item.exists())
        self.assertFalse(original.exists())
        self.assertFalse(
            (directory / "restored.txt").exists()
        )
    def test_restore_junction_destination_ancestor(self):
        original, item = self.quarantine_document()
        directory = self.workspace / "destination"
        directory.mkdir()
        link = self.workspace / "junction"
        self.make_junction(directory, link)
        result = self.fs.restore_path(
            str(item),
            str(link / "restored.txt")
        )
        self.assert_rejected(result)
        self.assertTrue(item.exists())
        self.assertFalse(
            (directory / "restored.txt").exists()
        )
    # ==============================================
    # ROLLBACK COLLISION SECURITY
    # ==============================================
    def test_delete_rollback_collision(self):
        original = self.make_document(self.workspace)
        def fail_metadata_save(metadata):
            original.write_bytes(
                b"Concurrent replacement"
            )
            raise OSError(
                "simulated_metadata_save_failure"
            )
        with patch.object(
            self.fs,
            "_save_quarantine_metadata",
            side_effect=fail_metadata_save
        ):
            result = self.fs.delete_path(
                str(original)
            )
        self.assert_rejected(result)
        self.assertEqual(
            result.get("error"),
            "metadata_save_failed_rollback_failed"
        )
        self.assertEqual(
            original.read_bytes(),
            b"Concurrent replacement"
        )
        quarantined = Path(
            result["quarantine_path"]
        )
        self.assertEqual(
            quarantined.read_bytes(),
            b"Original content"
        )
    def test_restore_rollback_collision(self):
        original, item = self.quarantine_document()
        destination = self.workspace / "restored.txt"
        def fail_metadata_save(metadata):
            item.write_bytes(
                b"Concurrent quarantine replacement"
            )
            raise OSError(
                "simulated_metadata_save_failure"
            )
        with patch.object(
            self.fs,
            "_save_quarantine_metadata",
            side_effect=fail_metadata_save
        ):
            result = self.fs.restore_path(
                str(item),
                str(destination)
            )
        self.assert_rejected(result)
        self.assertEqual(
            result.get("error"),
            "metadata_save_failed_rollback_failed"
        )
        self.assertEqual(
            item.read_bytes(),
            b"Concurrent quarantine replacement"
        )
        self.assertEqual(
            destination.read_bytes(),
            b"Original content"
        )
    # ==============================================
    # PRE-MOVEMENT REVALIDATION
    # ==============================================
    def test_restore_destination_created_during_validation(self):
        original, item = self.quarantine_document()
        destination = self.workspace / "restored.txt"
        validate_tree = self.fs._validate_safe_tree
        def validate_and_create_destination(path):
            validate_tree(path)
            if Path(path) == item:
                destination.write_bytes(
                    b"Concurrent destination"
                )
        with patch.object(
            self.fs,
            "_validate_safe_tree",
            side_effect=validate_and_create_destination
        ):
            result = self.fs.restore_path(
                str(item),
                str(destination)
            )
        self.assert_rejected(result)
        self.assertEqual(
            result.get("error"),
            "destination_already_exists"
        )
        self.assertEqual(
            destination.read_bytes(),
            b"Concurrent destination"
        )
        self.assertEqual(
            item.read_bytes(),
            b"Original content"
        )
if __name__ == "__main__":
    unittest.main()
