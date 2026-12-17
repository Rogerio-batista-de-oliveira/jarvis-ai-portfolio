
import importlib
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4
import test_quarantine as fixture
class DeleteTransactionTests(unittest.TestCase):
    def setUp(self):
        fixture.QuarantineTests.setUp(self)
        self.journal = importlib.import_module(
            "system_tools.transaction_journal"
        )
        self.assertTrue(
            Path(self.journal.__file__)
            .resolve()
            .is_relative_to(self.root)
        )
        self.journal_root = (
            self.journal._journal_root()
        )
        self.quarantine = (
            self.journal._quarantine_root()
        )
        self.assertEqual(
            self.journal_root.parent,
            self.metadata.parent
        )
        self.target = self.workspace / "document.txt"
        self.content = b"Synthetic transaction data"
        self.target.write_bytes(self.content)
    def delete(self):
        return self.fs.delete_path(str(self.target))
    def records(self):
        return [
            self.journal.load_transaction(path.stem)
            for path in sorted(
                self.journal_root.glob("*.json")
            )
        ]
    def single_record(self):
        records = self.records()
        self.assertEqual(len(records), 1)
        return records[0]
    def assert_original_preserved(self):
        self.assertTrue(self.target.is_file())
        self.assertEqual(
            self.target.read_bytes(),
            self.content
        )
    def assert_quarantined_preserved(self):
        record = self.single_record()
        destination = Path(record["destination"])
        self.assertFalse(self.target.exists())
        self.assertTrue(destination.is_file())
        self.assertEqual(
            destination.read_bytes(),
            self.content
        )
        return record
    def assert_pending_blocks_delete(self):
        another = self.workspace / "another.txt"
        another.write_bytes(b"Another document")
        result = self.fs.delete_path(str(another))
        self.assertFalse(result["success"], result)
        self.assertEqual(
            result["error"],
            "pending_transaction_recovery_required"
        )
        self.assertEqual(
            another.read_bytes(),
            b"Another document"
        )
    def fail_transition(self, expected_state):
        original_transition = (
            self.journal.transition_transaction
        )
        def transition(identifier, expected, new_state):
            if expected == expected_state:
                raise OSError(
                    "Injected journal transition failure"
                )
            return original_transition(
                identifier,
                expected,
                new_state
            )
        return patch.object(
            self.journal,
            "transition_transaction",
            side_effect=transition
        )
    # ==============================================
    # NORMAL DELETION AND PERSISTENCE
    # ==============================================
    def test_completed_file_transaction(self):
        result = self.delete()
        self.assertTrue(result["success"], result)
        self.assertEqual(
            result["transaction_state"],
            "COMPLETED"
        )
        self.assertFalse(
            result["recovery_required"]
        )
        record = self.assert_quarantined_preserved()
        self.assertEqual(record["version"], 2)
        self.assertEqual(record["operation"], "delete")
        self.assertEqual(record["state"], "COMPLETED")
        self.assertEqual(record["revision"], 3)
        self.assertEqual(
            record["transaction_id"],
            result["transaction_id"]
        )
    def test_completed_directory_transaction(self):
        directory = self.workspace / "folder"
        directory.mkdir()
        nested = directory / "nested.txt"
        nested.write_bytes(self.content)
        result = self.fs.delete_path(str(directory))
        self.assertTrue(result["success"], result)
        record = self.single_record()
        self.assertEqual(record["state"], "COMPLETED")
        self.assertEqual(
            record["identity"]["type"],
            "directory"
        )
        destination = Path(record["destination"])
        self.assertFalse(directory.exists())
        self.assertEqual(
            (destination / "nested.txt").read_bytes(),
            self.content
        )
    def test_recovery_metadata_matches_index(self):
        result = self.delete()
        self.assertTrue(result["success"], result)
        record = self.single_record()
        recovery = record["recovery"]
        metadata = (
            self.fs._load_validated_quarantine_metadata()
        )
        self.assertIsNone(
            recovery["metadata_before"]
        )
        self.assertEqual(
            metadata[recovery["metadata_key"]],
            recovery["metadata_after"]
        )
    def test_prepared_persisted_before_rename(self):
        original_rename = Path.rename
        observed = []
        def rename(path, destination):
            if path == self.target:
                record = self.single_record()
                self.assertEqual(
                    record["state"],
                    "PREPARED"
                )
                self.assertTrue(path.exists())
                self.assertFalse(
                    Path(destination).exists()
                )
                observed.append(record["transaction_id"])
            return original_rename(path, destination)
        with patch.object(Path, "rename", new=rename):
            result = self.delete()
        self.assertTrue(result["success"], result)
        self.assertEqual(
            observed,
            [result["transaction_id"]]
        )
    def test_file_moved_before_metadata_save(self):
        original_save = (
            self.fs._save_validated_quarantine_metadata
        )
        observed = []
        def save(metadata):
            record = self.single_record()
            self.assertEqual(
                record["state"],
                "FILE_MOVED"
            )
            self.assertFalse(self.target.exists())
            self.assertTrue(
                Path(record["destination"]).exists()
            )
            observed.append(record["transaction_id"])
            return original_save(metadata)
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=save
        ):
            result = self.delete()
        self.assertTrue(result["success"], result)
        self.assertEqual(
            observed,
            [result["transaction_id"]]
        )
    # ==============================================
    # FAILURE INJECTION
    # ==============================================
    def test_prepare_failure_preserves_original(self):
        with patch.object(
            self.journal,
            "prepare_transaction",
            side_effect=OSError("Injected prepare failure")
        ):
            result = self.delete()
        self.assertFalse(result["success"], result)
        self.assert_original_preserved()
        self.assertEqual(self.records(), [])
        self.assertEqual(
            self.fs._load_validated_quarantine_metadata(),
            {}
        )
    def test_rename_failure_preserves_original(self):
        with patch.object(
            Path,
            "rename",
            side_effect=OSError("Injected rename failure")
        ):
            result = self.delete()
        self.assertFalse(result["success"], result)
        self.assertTrue(result["recovery_required"])
        self.assert_original_preserved()
        record = self.single_record()
        self.assertEqual(
            record["state"],
            "RECOVERY_REQUIRED"
        )
        self.assertFalse(
            Path(record["destination"]).exists()
        )
        self.assert_pending_blocks_delete()
    def test_file_moved_transition_failure(self):
        with self.fail_transition("PREPARED"):
            result = self.delete()
        self.assertFalse(result["success"], result)
        self.assertTrue(result["recovery_required"])
        record = self.assert_quarantined_preserved()
        self.assertEqual(record["state"], "PREPARED")
        self.assertEqual(
            self.fs._load_validated_quarantine_metadata(),
            {}
        )
        self.assert_pending_blocks_delete()
    def test_metadata_failure_rolls_back(self):
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=OSError("Injected metadata failure")
        ):
            result = self.delete()
        self.assertFalse(result["success"], result)
        self.assertFalse(result["recovery_required"])
        self.assertEqual(
            result["transaction_state"],
            "ROLLED_BACK"
        )
        self.assert_original_preserved()
        record = self.single_record()
        self.assertEqual(record["state"], "ROLLED_BACK")
        self.assertFalse(
            Path(record["destination"]).exists()
        )
        self.assertEqual(
            self.fs._load_validated_quarantine_metadata(),
            {}
        )
    def test_metadata_committed_transition_failure(self):
        with self.fail_transition("FILE_MOVED"):
            result = self.delete()
        self.assertFalse(result["success"], result)
        self.assertTrue(result["recovery_required"])
        record = self.assert_quarantined_preserved()
        self.assertEqual(
            record["state"],
            "FILE_MOVED"
        )
        metadata = (
            self.fs._load_validated_quarantine_metadata()
        )
        self.assertEqual(
            metadata[record["recovery"]["metadata_key"]],
            record["recovery"]["metadata_after"]
        )
        self.assert_pending_blocks_delete()
    def test_completed_transition_failure(self):
        with self.fail_transition("METADATA_COMMITTED"):
            result = self.delete()
        self.assertFalse(result["success"], result)
        self.assertTrue(result["recovery_required"])
        record = self.assert_quarantined_preserved()
        self.assertEqual(
            record["state"],
            "METADATA_COMMITTED"
        )
        self.assert_pending_blocks_delete()
    def test_metadata_saved_then_exception(self):
        original_save = (
            self.fs._save_validated_quarantine_metadata
        )
        def save_then_fail(metadata):
            original_save(metadata)
            raise OSError(
                "Injected failure after metadata commit"
            )
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=save_then_fail
        ):
            result = self.delete()
        self.assertFalse(result["success"], result)
        self.assertTrue(result["recovery_required"])
        record = self.assert_quarantined_preserved()
        self.assertEqual(
            record["state"],
            "RECOVERY_REQUIRED"
        )
        metadata = (
            self.fs._load_validated_quarantine_metadata()
        )
        self.assertEqual(
            metadata[record["recovery"]["metadata_key"]],
            record["recovery"]["metadata_after"]
        )
        self.assert_pending_blocks_delete()
    def test_rollback_collision_preserves_both_files(self):
        replacement = b"New independent document"
        def fail_with_collision(metadata):
            self.target.write_bytes(replacement)
            raise OSError("Injected rollback collision")
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=fail_with_collision
        ):
            result = self.delete()
        self.assertFalse(result["success"], result)
        self.assertTrue(result["recovery_required"])
        self.assertEqual(
            result["error"],
            "metadata_save_failed_rollback_failed"
        )
        self.assertEqual(
            self.target.read_bytes(),
            replacement
        )
        record = self.single_record()
        self.assertEqual(
            record["state"],
            "RECOVERY_REQUIRED"
        )
        self.assertEqual(
            Path(record["destination"]).read_bytes(),
            self.content
        )
    # ==============================================
    # JOURNAL GUARD AND SECURITY
    # ==============================================
    def test_pending_prepared_transaction_blocks_delete(self):
        self.quarantine.mkdir(parents=True)
        self.journal.prepare_transaction(
            "delete",
            str(self.target),
            str(self.quarantine / "pending.txt")
        )
        self.assert_pending_blocks_delete()
        self.assert_original_preserved()
    def test_corrupted_journal_blocks_delete(self):
        self.journal_root.mkdir(parents=True)
        record = (
            self.journal_root
            / (uuid4().hex + ".json")
        )
        record.write_text(
            "{invalid json",
            encoding="utf-8"
        )
        result = self.delete()
        self.assertFalse(result["success"], result)
        self.assert_original_preserved()
        self.assertEqual(
            record.read_text(encoding="utf-8"),
            "{invalid json"
        )
    def test_unknown_journal_artifact_blocks_delete(self):
        self.journal_root.mkdir(parents=True)
        artifact = self.journal_root / "unexpected.txt"
        artifact.write_bytes(b"Unresolved artifact")
        result = self.delete()
        self.assertFalse(result["success"], result)
        self.assertEqual(
            result["error"],
            "unresolved_journal_artifact"
        )
        self.assert_original_preserved()
        self.assertEqual(
            artifact.read_bytes(),
            b"Unresolved artifact"
        )
    def test_journal_directory_entry_blocks_delete(self):
        self.journal_root.mkdir(parents=True)
        artifact = self.journal_root / "unexpected"
        artifact.mkdir()
        result = self.delete()
        self.assertFalse(result["success"], result)
        self.assertEqual(
            result["error"],
            "unexpected_journal_item"
        )
        self.assert_original_preserved()
        self.assertTrue(artifact.is_dir())
    def test_external_path_creates_no_transaction(self):
        external = self.external / "protected.txt"
        external.write_bytes(b"Protected content")
        result = self.fs.delete_path(str(external))
        self.assertFalse(result["success"], result)
        self.assertEqual(
            external.read_bytes(),
            b"Protected content"
        )
        self.assertEqual(self.records(), [])
    # ==============================================
    # INTEGRITY AND CONTINUITY
    # ==============================================
    def test_completed_transactions_allow_new_deletions(self):
        for index in range(5):
            target = (
                self.workspace / f"document_{index}.txt"
            )
            target.write_bytes(self.content)
            result = self.fs.delete_path(str(target))
            self.assertTrue(result["success"], result)
            self.assertFalse(target.exists())
        records = self.records()
        self.assertEqual(len(records), 5)
        for record in records:
            self.assertEqual(
                record["state"],
                "COMPLETED"
            )
            self.assertEqual(
                Path(record["destination"]).read_bytes(),
                self.content
            )
        self.assertEqual(
            len(
                self.fs._load_validated_quarantine_metadata()
            ),
            5
        )
        self.assert_original_preserved()
    def test_rolled_back_transaction_allows_retry(self):
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=OSError("Injected metadata failure")
        ):
            failed = self.delete()
        self.assertFalse(failed["success"], failed)
        self.assert_original_preserved()
        successful = self.delete()
        self.assertTrue(
            successful["success"],
            successful
        )
        records = self.records()
        self.assertEqual(len(records), 2)
        self.assertEqual(
            {record["state"] for record in records},
            {"ROLLED_BACK", "COMPLETED"}
        )
        self.assertFalse(self.target.exists())
        self.assertEqual(
            Path(
                successful["quarantine_path"]
            ).read_bytes(),
            self.content
        )
if __name__ == "__main__":
    unittest.main()
