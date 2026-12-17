"""Permanent integration tests for transactional restoration."""
import importlib
import unittest
from pathlib import Path
from unittest.mock import patch
import test_quarantine as fixture
class RestoreTransactionTests(unittest.TestCase):
    make_hardlink = fixture.QuarantineTests.make_hardlink
    make_symlink = fixture.QuarantineTests.make_symlink
    def setUp(self):
        fixture.QuarantineTests.setUp(self)
        self.journal = importlib.import_module(
            "system_tools.transaction_journal"
        )
        self.assertEqual(
            Path(self.journal.__file__).parent,
            Path(self.fs.__file__).parent
        )
        self.root = self.journal._journal_root()
        self.quarantine = (
            self.journal._quarantine_root()
        )
        self.original = self.workspace / "document.txt"
        self.content = b"Synthetic restore transaction"
        self.original.write_bytes(self.content)
        result = self.fs.delete_path(
            str(self.original)
        )
        self.assertTrue(result["success"], result)
        self.item = Path(result["quarantine_path"])
        self.destination = self.workspace / "restored.txt"
        self.assertEqual(
            self.item.read_bytes(),
            self.content
        )
        self.assertFalse(self.original.exists())
        self.previous_metadata = (
            self.fs._load_validated_quarantine_metadata()
        )
        self.previous_records = set(
            self.root.glob("*.json")
        )
    def restore(self, destination=None):
        if destination is None:
            destination = self.destination
        return self.fs.restore_path(
            str(self.item),
            str(destination)
        )
    def new_records(self):
        paths = (
            set(self.root.glob("*.json"))
            - self.previous_records
        )
        return [
            self.journal.load_transaction(path.stem)
            for path in sorted(paths)
        ]
    def restore_record(self):
        records = self.new_records()
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(
            record["operation"],
            "restore"
        )
        self.assertEqual(record["version"], 2)
        return record
    def assert_preserved(self):
        self.assertTrue(self.item.is_file())
        self.assertEqual(
            self.item.read_bytes(),
            self.content
        )
        self.assertFalse(self.destination.exists())
        self.assertEqual(
            self.fs._load_validated_quarantine_metadata(),
            self.previous_metadata
        )
    def assert_completed(self, result, destination):
        self.assertTrue(result["success"], result)
        self.assertTrue(result["restored"])
        self.assertFalse(result["recovery_required"])
        self.assertEqual(
            result["transaction_state"],
            "COMPLETED"
        )
        record = self.restore_record()
        self.assertEqual(
            record["transaction_id"],
            result["transaction_id"]
        )
        self.assertEqual(
            record["state"],
            "COMPLETED"
        )
        self.assertEqual(
            record["revision"],
            3
        )
        self.assertEqual(
            record["source"],
            str(self.item)
        )
        self.assertEqual(
            record["destination"],
            str(destination)
        )
        self.assertFalse(self.item.exists())
        self.assertTrue(destination.exists())
        self.assertNotIn(
            self.item.name,
            self.fs._load_validated_quarantine_metadata()
        )
        return record
    def assert_pending(self, result):
        self.assertFalse(result["success"], result)
        self.assertTrue(
            result["recovery_required"],
            result
        )
        record = self.restore_record()
        self.assertNotIn(
            record["state"],
            self.journal.TERMINAL_STATES
        )
        self.assertEqual(
            result["transaction_id"],
            record["transaction_id"]
        )
        return record
    def inject_transition_failure(self, state):
        transition = self.journal.transition_transaction
        def fail_selected(
            identifier,
            expected_state,
            new_state
        ):
            if new_state == state:
                raise OSError(
                    "Injected journal transition failure"
                )
            return transition(
                identifier,
                expected_state,
                new_state
            )
        return patch.object(
            self.journal,
            "transition_transaction",
            side_effect=fail_selected
        )
    # ==============================================
    # GROUP 1: RESTORE AND PERSISTENCE
    # ==============================================
    def test_completed_file_restoration(self):
        result = self.restore()
        self.assert_completed(
            result,
            self.destination
        )
        self.assertEqual(
            self.destination.read_bytes(),
            self.content
        )
    def test_completed_directory_restoration(self):
        folder = self.workspace / "folder"
        folder.mkdir()
        nested = folder / "nested.txt"
        nested.write_bytes(b"Nested synthetic content")
        result = self.fs.delete_path(str(folder))
        self.assertTrue(result["success"], result)
        self.item = Path(result["quarantine_path"])
        self.previous_records = set(
            self.root.glob("*.json")
        )
        destination = self.workspace / "restored_folder"
        result = self.restore(destination)
        record = self.assert_completed(
            result,
            destination
        )
        self.assertEqual(
            record["identity"]["type"],
            "directory"
        )
        self.assertEqual(
            (destination / "nested.txt").read_bytes(),
            b"Nested synthetic content"
        )
    def test_original_path_restoration(self):
        result = self.fs.restore_original_path(
            str(self.item)
        )
        self.assertEqual(
            result["tool_name"],
            "restore_original_path"
        )
        self.assert_completed(
            result,
            self.original
        )
        self.assertEqual(
            self.original.read_bytes(),
            self.content
        )
    def test_alternative_destination(self):
        alternative = (
            self.workspace / "alternative.txt"
        )
        result = self.restore(alternative)
        self.assert_completed(
            result,
            alternative
        )
        self.assertFalse(self.original.exists())
        self.assertEqual(
            alternative.read_bytes(),
            self.content
        )
    def test_unregistered_item_restoration(self):
        self.item = self.quarantine / "unregistered.txt"
        self.item.write_bytes(self.content)
        result = self.restore()
        record = self.assert_completed(
            result,
            self.destination
        )
        self.assertIsNone(
            record["recovery"]["metadata_before"]
        )
        self.assertIsNone(
            record["recovery"]["metadata_after"]
        )
        self.assertEqual(
            self.fs._load_validated_quarantine_metadata(),
            self.previous_metadata
        )
    def test_recovery_metadata_snapshot(self):
        result = self.restore()
        record = self.assert_completed(
            result,
            self.destination
        )
        self.assertEqual(
            record["recovery"],
            {
                "metadata_key": self.item.name,
                "metadata_before":
                    self.previous_metadata[self.item.name],
                "metadata_after": None,
            }
        )
    # ==============================================
    # GROUP 2: TRANSACTION SEQUENCE
    # ==============================================
    def test_prepared_persisted_before_rename(self):
        rename = Path.rename
        observed = []
        def inspect_rename(path, target):
            if path == self.item:
                record = self.restore_record()
                self.assertEqual(
                    record["state"],
                    "PREPARED"
                )
                self.assertTrue(self.item.exists())
                self.assertFalse(
                    self.destination.exists()
                )
                observed.append(True)
            return rename(path, target)
        with patch.object(
            Path,
            "rename",
            new=inspect_rename
        ):
            result = self.restore()
        self.assert_completed(
            result,
            self.destination
        )
        self.assertEqual(observed, [True])
    def test_file_moved_before_metadata_save(self):
        save = self.fs._save_validated_quarantine_metadata
        observed = []
        def inspect_save(metadata):
            record = self.restore_record()
            self.assertEqual(
                record["state"],
                "FILE_MOVED"
            )
            self.assertFalse(self.item.exists())
            self.assertEqual(
                self.destination.read_bytes(),
                self.content
            )
            self.assertNotIn(
                self.item.name,
                metadata
            )
            observed.append(True)
            return save(metadata)
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=inspect_save
        ):
            result = self.restore()
        self.assert_completed(
            result,
            self.destination
        )
        self.assertEqual(observed, [True])
    # ==============================================
    # GROUP 3: FAILURES AND ROLLBACK
    # ==============================================
    def test_prepare_failure_preserves_quarantine(self):
        with patch.object(
            self.journal,
            "prepare_transaction",
            side_effect=OSError(
                "Injected preparation failure"
            )
        ):
            result = self.restore()
        self.assertFalse(result["success"])
        self.assert_preserved()
        self.assertEqual(self.new_records(), [])
    def test_rename_failure_preserves_quarantine(self):
        rename = Path.rename
        def fail_rename(path, target):
            if path == self.item:
                raise OSError(
                    "Injected rename failure"
                )
            return rename(path, target)
        with patch.object(
            Path,
            "rename",
            new=fail_rename
        ):
            result = self.restore()
        self.assert_pending(result)
        self.assert_preserved()
    def test_file_moved_transition_failure(self):
        with self.inject_transition_failure(
            "FILE_MOVED"
        ):
            result = self.restore()
        self.assert_pending(result)
        self.assertFalse(self.item.exists())
        self.assertEqual(
            self.destination.read_bytes(),
            self.content
        )
        self.assertEqual(
            self.fs._load_validated_quarantine_metadata(),
            self.previous_metadata
        )
    def test_metadata_failure_rolls_back(self):
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=OSError(
                "Injected metadata failure"
            )
        ):
            result = self.restore()
        self.assertFalse(result["success"])
        self.assertEqual(
            result["transaction_state"],
            "ROLLED_BACK"
        )
        self.assertFalse(
            result["recovery_required"]
        )
        self.assertEqual(
            self.restore_record()["state"],
            "ROLLED_BACK"
        )
        self.assert_preserved()
    def test_metadata_saved_then_exception(self):
        save = self.fs._save_validated_quarantine_metadata
        def save_then_fail(metadata):
            save(metadata)
            raise OSError(
                "Injected post-commit failure"
            )
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=save_then_fail
        ):
            result = self.restore()
        self.assert_pending(result)
        self.assertFalse(self.item.exists())
        self.assertEqual(
            self.destination.read_bytes(),
            self.content
        )
        self.assertNotIn(
            self.item.name,
            self.fs._load_validated_quarantine_metadata()
        )
    def test_rollback_collision_preserves_both_files(self):
        replacement = b"Concurrent replacement"
        def fail_with_collision(metadata):
            self.item.write_bytes(replacement)
            raise OSError(
                "Injected metadata failure"
            )
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=fail_with_collision
        ):
            result = self.restore()
        self.assert_pending(result)
        self.assertEqual(
            result["error"],
            "metadata_save_failed_rollback_failed"
        )
        self.assertEqual(
            self.item.read_bytes(),
            replacement
        )
        self.assertEqual(
            self.destination.read_bytes(),
            self.content
        )
        self.assertEqual(
            self.fs._load_validated_quarantine_metadata(),
            self.previous_metadata
        )
    def test_metadata_committed_transition_failure(self):
        with self.inject_transition_failure(
            "METADATA_COMMITTED"
        ):
            result = self.restore()
        self.assert_pending(result)
        self.assertFalse(self.item.exists())
        self.assertEqual(
            self.destination.read_bytes(),
            self.content
        )
        self.assertNotIn(
            self.item.name,
            self.fs._load_validated_quarantine_metadata()
        )
    def test_completed_transition_failure(self):
        with self.inject_transition_failure(
            "COMPLETED"
        ):
            result = self.restore()
        self.assert_pending(result)
        self.assertFalse(self.item.exists())
        self.assertEqual(
            self.destination.read_bytes(),
            self.content
        )
        self.assertNotIn(
            self.item.name,
            self.fs._load_validated_quarantine_metadata()
        )
    # ==============================================
    # GROUP 4: SECURITY AND PENDING TRANSACTIONS
    # ==============================================
    def test_pending_delete_blocks_restore(self):
        another = self.workspace / "another.txt"
        another.write_bytes(b"Another synthetic file")
        self.journal.prepare_transaction(
            "delete",
            str(another),
            str(self.quarantine / "pending.txt")
        )
        before = set(self.root.glob("*.json"))
        result = self.restore()
        self.assertFalse(result["success"])
        self.assert_preserved()
        self.assertEqual(
            set(self.root.glob("*.json")),
            before
        )
        self.assertEqual(
            another.read_bytes(),
            b"Another synthetic file"
        )
    def test_pending_restore_blocks_delete(self):
        with self.inject_transition_failure(
            "FILE_MOVED"
        ):
            result = self.restore()
        self.assert_pending(result)
        another = self.workspace / "another.txt"
        another.write_bytes(b"Protected synthetic file")
        before = set(self.root.glob("*.json"))
        result = self.fs.delete_path(str(another))
        self.assertFalse(result["success"])
        self.assertEqual(
            another.read_bytes(),
            b"Protected synthetic file"
        )
        self.assertEqual(
            set(self.root.glob("*.json")),
            before
        )
    def test_corrupted_journal_blocks_restore(self):
        corrupted = self.root / (
            "a" * 32 + ".json"
        )
        corrupted.write_bytes(b"{invalid json")
        before = set(self.root.glob("*.json"))
        result = self.restore()
        self.assertFalse(result["success"])
        self.assert_preserved()
        self.assertEqual(
            corrupted.read_bytes(),
            b"{invalid json"
        )
        self.assertEqual(
            set(self.root.glob("*.json")),
            before
        )
    def test_existing_destination_creates_no_transaction(self):
        self.destination.write_bytes(
            b"Existing destination"
        )
        result = self.restore()
        self.assertFalse(result["success"])
        self.assertEqual(
            result["error"],
            "destination_already_exists"
        )
        self.assertEqual(
            self.destination.read_bytes(),
            b"Existing destination"
        )
        self.assertEqual(
            self.item.read_bytes(),
            self.content
        )
        self.assertEqual(
            self.fs._load_validated_quarantine_metadata(),
            self.previous_metadata
        )
        self.assertEqual(self.new_records(), [])
if __name__ == "__main__":
    unittest.main()
