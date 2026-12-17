
import unittest
from pathlib import Path
from unittest.mock import patch
import test_quarantine as fixture
class MetadataIntegrationTests(unittest.TestCase):
    setUp = fixture.QuarantineTests.setUp
    def metadata_path(self):
        return self.fs._get_quarantine_metadata_path()
    def make_document(self, name="document.txt"):
        path = self.workspace / name
        path.write_bytes(b"Original content")
        return path
    def assert_success(self, result):
        self.assertTrue(
            result.get("success"),
            result
        )
    def assert_rejected(self, result):
        self.assertIs(
            result.get("success"),
            False,
            result
        )
    def quarantine_document(self, name="document.txt"):
        original = self.make_document(name)
        result = self.fs.delete_path(str(original))
        self.assert_success(result)
        metadata = self.fs._load_quarantine_metadata()
        matches = [
            record
            for record in metadata.values()
            if record["original_path"] == str(original)
        ]
        self.assertEqual(len(matches), 1)
        item = Path(matches[0]["quarantine_path"])
        self.assertTrue(item.is_file())
        self.assertFalse(original.exists())
        return original, item
    def corrupt_metadata(self, item, **fields):
        metadata = self.fs._load_quarantine_metadata()
        self.assertIn(item.name, metadata)
        metadata[item.name].update(fields)
        # Deliberately bypass operational validation
        # to simulate corrupted persistent data.
        self.fs._save_quarantine_metadata(metadata)
        return self.metadata_path().read_bytes()
    def assert_preserved(self, original, item, previous):
        self.assertFalse(original.exists())
        self.assertEqual(
            item.read_bytes(),
            b"Original content"
        )
        self.assertEqual(
            self.metadata_path().read_bytes(),
            previous
        )
    def test_validated_empty_index(self):
        self.assertEqual(
            self.fs._load_validated_quarantine_metadata(),
            {}
        )
    def test_validated_round_trip(self):
        original, item = self.quarantine_document()
        metadata = (
            self.fs._load_validated_quarantine_metadata()
        )
        self.assertIn(item.name, metadata)
        self.fs._save_validated_quarantine_metadata(
            metadata
        )
        self.assertEqual(
            self.fs._load_validated_quarantine_metadata(),
            metadata
        )
    def test_generated_directory_record(self):
        original = self.workspace / "documents"
        original.mkdir()
        (original / "child.txt").write_bytes(
            b"Child content"
        )
        result = self.fs.delete_path(str(original))
        self.assert_success(result)
        metadata = (
            self.fs._load_validated_quarantine_metadata()
        )
        self.assertEqual(len(metadata), 1)
        record = next(iter(metadata.values()))
        self.assertEqual(record["type"], "directory")
        item = Path(record["quarantine_path"])
        self.assertEqual(
            (item / "child.txt").read_bytes(),
            b"Child content"
        )
    def test_validated_loader_rejects_corruption(self):
        original, item = self.quarantine_document()
        previous = self.corrupt_metadata(
            item,
            type="invalid"
        )
        with self.assertRaises(ValueError):
            self.fs._load_validated_quarantine_metadata()
        self.assert_preserved(
            original, item, previous
        )
    def test_validated_saver_preserves_previous_index(self):
        original, item = self.quarantine_document()
        previous = self.metadata_path().read_bytes()
        metadata = (
            self.fs._load_validated_quarantine_metadata()
        )
        metadata[item.name]["type"] = "invalid"
        with self.assertRaises(ValueError):
            self.fs._save_validated_quarantine_metadata(
                metadata
            )
        self.assert_preserved(
            original, item, previous
        )
    def test_delete_blocked_by_corrupted_index(self):
        original, item = self.quarantine_document()
        previous = self.corrupt_metadata(
            item,
            type="invalid"
        )
        second = self.make_document("second.txt")
        result = self.fs.delete_path(str(second))
        self.assert_rejected(result)
        self.assertEqual(
            second.read_bytes(),
            b"Original content"
        )
        self.assert_preserved(
            original, item, previous
        )
    def test_restore_blocked_by_corrupted_index(self):
        original, item = self.quarantine_document()
        previous = self.corrupt_metadata(
            item,
            type="invalid"
        )
        result = self.fs.restore_path(
            str(item),
            str(original)
        )
        self.assert_rejected(result)
        self.assert_preserved(
            original, item, previous
        )
    def test_original_restore_blocked_by_corruption(self):
        original, item = self.quarantine_document()
        previous = self.corrupt_metadata(
            item,
            unexpected="invalid"
        )
        result = self.fs.restore_original_path(
            str(item)
        )
        self.assert_rejected(result)
        self.assert_preserved(
            original, item, previous
        )
    def test_preview_blocked_by_corruption(self):
        original, item = self.quarantine_document()
        previous = self.corrupt_metadata(
            item,
            deleted_at="invalid-date"
        )
        result = self.fs.preview_restore_original(
            str(item)
        )
        self.assertIs(
            result.get("can_restore"),
            False,
            result
        )
        self.assert_preserved(
            original, item, previous
        )
    def test_list_blocked_by_corruption(self):
        original, item = self.quarantine_document()
        previous = self.corrupt_metadata(
            item,
            unexpected="invalid"
        )
        result = self.fs.list_quarantine()
        self.assert_rejected(result)
        self.assert_preserved(
            original, item, previous
        )
    def test_info_blocked_by_corruption(self):
        original, item = self.quarantine_document()
        previous = self.corrupt_metadata(
            item,
            type="invalid"
        )
        result = self.fs.quarantine_info(
            str(item)
        )
        self.assert_rejected(result)
        self.assert_preserved(
            original, item, previous
        )
    def test_delete_rollback_on_validation_failure(self):
        original, item = self.quarantine_document()
        previous = self.metadata_path().read_bytes()
        second = self.make_document("second.txt")
        before = set(item.parent.iterdir())
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=ValueError(
                "injected_validation_failure"
            )
        ):
            result = self.fs.delete_path(
                str(second)
            )
        self.assert_rejected(result)
        self.assertEqual(
            second.read_bytes(),
            b"Original content"
        )
        self.assertEqual(
            set(item.parent.iterdir()),
            before
        )
        self.assert_preserved(
            original, item, previous
        )
    def test_restore_rollback_on_validation_failure(self):
        original, item = self.quarantine_document()
        previous = self.metadata_path().read_bytes()
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=ValueError(
                "injected_validation_failure"
            )
        ):
            result = self.fs.restore_path(
                str(item),
                str(original)
            )
        self.assert_rejected(result)
        self.assert_preserved(
            original, item, previous
        )
    def test_validated_saver_rejects_before_persistence(self):
        original, item = self.quarantine_document()
        previous = self.metadata_path().read_bytes()
        metadata = (
            self.fs._load_validated_quarantine_metadata()
        )
        metadata[item.name]["original_path"] = str(
            self.external / "document.txt"
        )
        with patch.object(
            self.fs,
            "_save_quarantine_metadata"
        ) as persistence:
            with self.assertRaises(ValueError):
                self.fs._save_validated_quarantine_metadata(
                    metadata
                )
            persistence.assert_not_called()
        self.assert_preserved(
            original, item, previous
        )
    def test_complete_validated_lifecycle(self):
        original, item = self.quarantine_document()
        listing = self.fs.list_quarantine()
        self.assert_success(listing)
        information = self.fs.quarantine_info(
            str(item)
        )
        self.assert_success(information)
        preview = self.fs.preview_restore_original(
            str(item)
        )
        self.assertIs(
            preview.get("can_restore"),
            True,
            preview
        )
        result = self.fs.restore_original_path(
            str(item)
        )
        self.assert_success(result)
        self.assertEqual(
            original.read_bytes(),
            b"Original content"
        )
        self.assertFalse(item.exists())
        self.assertEqual(
            self.fs._load_validated_quarantine_metadata(),
            {}
        )
if __name__ == "__main__":
    unittest.main()
