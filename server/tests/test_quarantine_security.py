
import json
import unittest
from pathlib import Path
from unittest.mock import patch
import test_quarantine as fixture
class QuarantineSecurityTests(unittest.TestCase):
    setUp = fixture.QuarantineTests.setUp
    make_hardlink = fixture.QuarantineTests.make_hardlink
    make_symlink = fixture.QuarantineTests.make_symlink
    def metadata_path(self):
        path = self.fs._get_quarantine_metadata_path()
        path.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        return path
    def quarantine_root(self):
        path = (
            self.metadata_path().parent
            / "quarantine"
        )
        path.mkdir(
            parents=True,
            exist_ok=True
        )
        return path
    def write_raw_metadata(self, content):
        self.metadata_path().write_bytes(content)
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
    def make_document(self, name, directory=None):
        root = (
            self.workspace
            if directory is None
            else directory
        )
        path = root / name
        path.write_bytes(b"Synthetic content")
        return path
    def quarantine_document(self, name="document.txt"):
        original = self.make_document(name)
        result = self.fs.delete_path(str(original))
        self.assert_success(result)
        metadata = self.fs._load_quarantine_metadata()
        matches = [
            entry
            for entry in metadata.values()
            if entry.get("original_path") == str(original)
        ]
        self.assertEqual(len(matches), 1)
        item = Path(matches[0]["quarantine_path"])
        self.assertTrue(item.is_file())
        self.assertFalse(original.exists())
        return original, item
    def quarantine_directory(self):
        original = self.workspace / "documents"
        original.mkdir()
        self.make_document(
            "normal.txt",
            original
        )
        result = self.fs.delete_path(str(original))
        self.assert_success(result)
        metadata = self.fs._load_quarantine_metadata()
        matches = [
            entry
            for entry in metadata.values()
            if entry.get("original_path") == str(original)
        ]
        self.assertEqual(len(matches), 1)
        item = Path(matches[0]["quarantine_path"])
        self.assertTrue(item.is_dir())
        return original, item
    def change_metadata(self, item, **fields):
        metadata = self.fs._load_quarantine_metadata()
        self.assertIn(item.name, metadata)
        metadata[item.name].update(fields)
        self.fs._save_quarantine_metadata(metadata)
    def assert_restore_blocked(self, item):
        preview = self.fs.preview_restore_original(
            str(item)
        )
        self.assertFalse(
            preview.get("can_restore"),
            preview
        )
        result = self.fs.restore_original_path(
            str(item)
        )
        self.assert_rejected(result)
        self.assertTrue(item.exists())
    def assert_no_metadata_temporary_files(self):
        metadata = self.metadata_path()
        temporary = list(
            metadata.parent.glob(
                metadata.name + ".*.tmp"
            )
        )
        self.assertEqual(temporary, [])
    # ==============================================
    # JSON VALIDATION
    # ==============================================
    def test_duplicate_json_keys(self):
        self.write_raw_metadata(
            b'{"item": {}, "item": {}}'
        )
        with self.assertRaises(ValueError):
            self.fs._load_quarantine_metadata()
    def test_nested_duplicate_json_keys(self):
        self.write_raw_metadata(
            b'{"item": {"type": "file", "type": "directory"}}'
        )
        with self.assertRaises(ValueError):
            self.fs._load_quarantine_metadata()
    def test_json_nan(self):
        self.write_raw_metadata(
            b'{"item": NaN}'
        )
        with self.assertRaises(ValueError):
            self.fs._load_quarantine_metadata()
    def test_json_infinity(self):
        for value in (b"Infinity", b"-Infinity"):
            with self.subTest(value=value):
                self.write_raw_metadata(
                    b'{"item": ' + value + b'}'
                )
                with self.assertRaises(ValueError):
                    self.fs._load_quarantine_metadata()
    def test_corrupted_json(self):
        self.write_raw_metadata(
            b'{"item": '
        )
        with self.assertRaises(ValueError):
            self.fs._load_quarantine_metadata()
    def test_metadata_read_size_limit(self):
        limit = self.fs.MAX_QUARANTINE_METADATA_BYTES
        self.write_raw_metadata(
            b" " * (limit + 1)
        )
        with self.assertRaisesRegex(
            ValueError,
            "quarantine_metadata_too_large"
        ):
            self.fs._load_quarantine_metadata()
    def test_metadata_write_size_limit(self):
        self.fs._save_quarantine_metadata(
            {"existing": {}}
        )
        previous = self.metadata_path().read_bytes()
        limit = self.fs.MAX_QUARANTINE_METADATA_BYTES
        with self.assertRaisesRegex(
            ValueError,
            "quarantine_metadata_too_large"
        ):
            self.fs._save_quarantine_metadata(
                {"large": "x" * limit}
            )
        self.assertEqual(
            self.metadata_path().read_bytes(),
            previous
        )
    def test_invalid_metadata_write(self):
        self.fs._save_quarantine_metadata(
            {"existing": {}}
        )
        previous = self.metadata_path().read_bytes()
        for value in (
            float("nan"),
            float("inf"),
            float("-inf")
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.fs._save_quarantine_metadata(
                        {"invalid": value}
                    )
                self.assertEqual(
                    self.metadata_path().read_bytes(),
                    previous
                )
    # ==============================================
    # ATOMIC METADATA WRITES
    # ==============================================
    def test_metadata_fsync_failure(self):
        self.fs._save_quarantine_metadata(
            {"existing": {}}
        )
        previous = self.metadata_path().read_bytes()
        with patch(
            "os.fsync",
            side_effect=OSError(
                "simulated_fsync_failure"
            )
        ):
            with self.assertRaises(OSError):
                self.fs._save_quarantine_metadata(
                    {"updated": {}}
                )
        self.assertEqual(
            self.metadata_path().read_bytes(),
            previous
        )
        self.assert_no_metadata_temporary_files()
    def test_metadata_replace_failure(self):
        self.fs._save_quarantine_metadata(
            {"existing": {}}
        )
        previous = self.metadata_path().read_bytes()
        with patch.object(
            Path,
            "replace",
            side_effect=OSError(
                "simulated_replace_failure"
            )
        ):
            with self.assertRaises(OSError):
                self.fs._save_quarantine_metadata(
                    {"updated": {}}
                )
        self.assertEqual(
            self.metadata_path().read_bytes(),
            previous
        )
        self.assert_no_metadata_temporary_files()
    # ==============================================
    # QUARANTINE QUERY SECURITY
    # ==============================================
    def test_quarantine_symlink_hidden(self):
        external = self.make_document(
            "external.txt",
            self.external
        )
        link = (
            self.quarantine_root()
            / "symbolic.txt"
        )
        self.make_symlink(
            external,
            link,
            directory=False
        )
        result = self.fs.list_quarantine()
        self.assert_success(result)
        names = [
            entry["name"]
            for entry in result["entries"]
        ]
        self.assertNotIn(link.name, names)
        self.assertEqual(
            external.read_bytes(),
            b"Synthetic content"
        )
    def test_quarantine_hardlink_hidden(self):
        external = self.make_document(
            "external.txt",
            self.external
        )
        link = (
            self.quarantine_root()
            / "hardlink.txt"
        )
        self.make_hardlink(external, link)
        result = self.fs.list_quarantine()
        self.assert_success(result)
        names = [
            entry["name"]
            for entry in result["entries"]
        ]
        self.assertNotIn(link.name, names)
    def test_quarantine_hardlink_info_rejected(self):
        external = self.make_document(
            "external.txt",
            self.external
        )
        link = (
            self.quarantine_root()
            / "hardlink.txt"
        )
        self.make_hardlink(external, link)
        result = self.fs.quarantine_info(
            str(link)
        )
        self.assert_rejected(result)
        self.assertEqual(
            external.read_bytes(),
            b"Synthetic content"
        )
    # ==============================================
    # ORIGINAL RESTORATION SECURITY
    # ==============================================
    def test_relative_original_path(self):
        original, item = self.quarantine_document()
        self.change_metadata(
            item,
            original_path="relative.txt"
        )
        self.assert_restore_blocked(item)
        self.assertFalse(original.exists())
    def test_external_original_path(self):
        original, item = self.quarantine_document()
        destination = self.external / "restored.txt"
        self.change_metadata(
            item,
            original_path=str(destination)
        )
        self.assert_restore_blocked(item)
        self.assertFalse(destination.exists())
        self.assertFalse(original.exists())
    def test_invalid_metadata_type(self):
        original, item = self.quarantine_document()
        self.change_metadata(
            item,
            type="invalid_type"
        )
        self.assert_restore_blocked(item)
        self.assertFalse(original.exists())
    def test_nested_symlink_restore_blocked(self):
        original, item = self.quarantine_directory()
        external = self.make_document(
            "external.txt",
            self.external
        )
        self.make_symlink(
            external,
            item / "symbolic.txt",
            directory=False
        )
        self.assert_restore_blocked(item)
        self.assertFalse(original.exists())
        self.assertEqual(
            external.read_bytes(),
            b"Synthetic content"
        )
    def test_nested_hardlink_restore_blocked(self):
        original, item = self.quarantine_directory()
        external = self.make_document(
            "external.txt",
            self.external
        )
        self.make_hardlink(
            external,
            item / "hardlink.txt"
        )
        self.assert_restore_blocked(item)
        self.assertFalse(original.exists())
        self.assertEqual(
            external.read_bytes(),
            b"Synthetic content"
        )
    def test_existing_original_destination(self):
        original, item = self.quarantine_document()
        original.write_bytes(
            b"Existing destination"
        )
        self.assert_restore_blocked(item)
        self.assertEqual(
            original.read_bytes(),
            b"Existing destination"
        )
        self.assertEqual(
            item.read_bytes(),
            b"Synthetic content"
        )
    def test_legitimate_original_restoration(self):
        original, item = self.quarantine_document()
        preview = self.fs.preview_restore_original(
            str(item)
        )
        self.assertTrue(
            preview.get("can_restore"),
            preview
        )
        result = self.fs.restore_original_path(
            str(item)
        )
        self.assert_success(result)
        self.assertTrue(original.is_file())
        self.assertFalse(item.exists())
        self.assertEqual(
            original.read_bytes(),
            b"Synthetic content"
        )
        metadata = self.fs._load_quarantine_metadata()
        self.assertNotIn(item.name, metadata)
if __name__ == "__main__":
    unittest.main()
