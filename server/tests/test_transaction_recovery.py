"""Permanent read-only transaction recovery tests."""
import importlib
import shutil
import sys
import unittest
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4
import test_quarantine as fixture
class TransactionRecoveryTests(unittest.TestCase):
    make_hardlink = fixture.QuarantineTests.make_hardlink
    make_symlink = fixture.QuarantineTests.make_symlink
    def setUp(self):
        fixture.QuarantineTests.setUp(self)
        isolated_tools = Path(
            self.fs.__file__
        ).parent
        actual_tools = (
            Path(__file__).resolve().parents[1]
            / "system_tools"
        )
        shutil.copy2(
            actual_tools / "transaction_recovery.py",
            isolated_tools / "transaction_recovery.py"
        )
        sys.modules.pop(
            "system_tools.transaction_recovery",
            None
        )
        self.journal = importlib.import_module(
            "system_tools.transaction_journal"
        )
        self.recovery = importlib.import_module(
            "system_tools.transaction_recovery"
        )
        self.assertEqual(
            Path(self.journal.__file__).parent,
            isolated_tools
        )
        self.assertEqual(
            Path(self.recovery.__file__).parent,
            isolated_tools
        )
        self.assertIs(
            self.recovery.fs,
            self.fs
        )
        self.assertIs(
            self.recovery.journal,
            self.journal
        )
        self.quarantine = (
            self.journal._quarantine_root()
        )
        self.quarantine.mkdir(
            parents=True,
            exist_ok=True
        )
        self.journal_root = (
            self.journal._journal_root()
        )
        self.metadata_path = (
            self.fs._get_quarantine_metadata_path()
        )
        self.original = (
            self.workspace / "document.txt"
        )
        self.original.write_bytes(
            b"Synthetic recovery data"
        )
        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%dT%H%M%S%fZ")
        name = (
            f"{timestamp}_{uuid4().hex}_"
            f"{self.original.name}"
        )
        self.target = self.quarantine / name
        self.entry = {
            "original_path": str(self.original),
            "quarantine_path": str(self.target),
            "type": "file",
            "deleted_at": datetime.now(
                timezone.utc
            ).isoformat(),
        }
    def prepare_delete(self, legacy=False):
        recovery = None
        if not legacy:
            recovery = {
                "metadata_key": self.target.name,
                "metadata_before": None,
                "metadata_after": self.entry,
            }
        return self.journal.prepare_transaction(
            "delete",
            str(self.original),
            str(self.target),
            recovery=recovery
        )
    def prepare_restore(self, registered=True):
        self.original.rename(self.target)
        before = None
        if registered:
            before = self.entry
            self.fs._save_validated_quarantine_metadata({
                self.target.name: self.entry
            })
        return self.journal.prepare_transaction(
            "restore",
            str(self.target),
            str(self.original),
            recovery={
                "metadata_key": self.target.name,
                "metadata_before": before,
                "metadata_after": None,
            }
        )
    def transition(self, record, state):
        return self.journal.transition_transaction(
            record["transaction_id"],
            record["state"],
            state
        )
    def diagnose(self, record):
        result = self.recovery.diagnose_transaction(
            record["transaction_id"]
        )
        self.assertTrue(
            result["read_only"]
        )
        self.assertFalse(
            result["execution_authorized"]
        )
        return result
    def assert_decision(self, record, expected):
        result = self.diagnose(record)
        self.assertEqual(
            result["decision"],
            expected,
            result
        )
        return result
    def commit_delete_metadata(self):
        self.fs._save_validated_quarantine_metadata({
            self.target.name: self.entry
        })
    def record_path(self, record):
        return (
            self.journal_root
            / (record["transaction_id"] + ".json")
        )
    # ======================================
    # STATE AND DECISION TESTS: 10
    # ======================================
    def test_prepared_delete(self):
        record = self.prepare_delete()
        result = self.assert_decision(
            record,
            "ROLLBACK_CANDIDATE"
        )
        self.assertEqual(
            result["source_status"],
            "MATCH"
        )
        self.assertEqual(
            result["destination_status"],
            "MISSING"
        )
        self.assertEqual(
            result["metadata_status"],
            "BEFORE"
        )
    def test_prepared_after_physical_move(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        self.assert_decision(
            record,
            "METADATA_PENDING"
        )
    def test_file_moved_metadata_pending(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        record = self.transition(
            record,
            "FILE_MOVED"
        )
        self.assert_decision(
            record,
            "METADATA_PENDING"
        )
    def test_file_moved_metadata_committed(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        record = self.transition(
            record,
            "FILE_MOVED"
        )
        self.commit_delete_metadata()
        self.assert_decision(
            record,
            "COMPLETE_CANDIDATE"
        )
    def test_metadata_committed_state(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        record = self.transition(
            record,
            "FILE_MOVED"
        )
        self.commit_delete_metadata()
        record = self.transition(
            record,
            "METADATA_COMMITTED"
        )
        self.assert_decision(
            record,
            "COMPLETE_CANDIDATE"
        )
    def test_recovery_required_after_commit(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        self.commit_delete_metadata()
        record = self.transition(
            record,
            "RECOVERY_REQUIRED"
        )
        self.assert_decision(
            record,
            "COMPLETE_CANDIDATE"
        )
    def test_recovery_required_original_preserved(self):
        record = self.prepare_delete()
        record = self.transition(
            record,
            "RECOVERY_REQUIRED"
        )
        self.assert_decision(
            record,
            "ROLLBACK_CANDIDATE"
        )
    def test_registered_restore_prepared(self):
        record = self.prepare_restore()
        self.assert_decision(
            record,
            "ROLLBACK_CANDIDATE"
        )
    def test_registered_restore_metadata_pending(self):
        record = self.prepare_restore()
        self.target.rename(self.original)
        record = self.transition(
            record,
            "FILE_MOVED"
        )
        self.assert_decision(
            record,
            "METADATA_PENDING"
        )
    def test_registered_restore_committed(self):
        record = self.prepare_restore()
        self.target.rename(self.original)
        record = self.transition(
            record,
            "FILE_MOVED"
        )
        self.fs._save_validated_quarantine_metadata({})
        self.assert_decision(
            record,
            "COMPLETE_CANDIDATE"
        )
    # ======================================
    # SECURITY AND INTEGRITY TESTS: 8
    # ======================================
    def test_both_paths_present(self):
        record = self.prepare_delete()
        self.target.write_bytes(
            b"Conflicting destination"
        )
        self.assert_decision(
            record,
            "BLOCKED"
        )
        self.assertTrue(self.original.is_file())
        self.assertTrue(self.target.is_file())
    def test_both_paths_missing(self):
        record = self.prepare_delete()
        self.original.unlink()
        self.assert_decision(
            record,
            "BLOCKED"
        )
    def test_identity_mismatch(self):
        record = self.prepare_delete()
        displaced = (
            self.workspace / "displaced.txt"
        )
        self.original.rename(displaced)
        self.original.write_bytes(
            b"Different file"
        )
        self.assert_decision(
            record,
            "BLOCKED"
        )
    def test_metadata_conflict(self):
        record = self.prepare_delete()
        conflicting = dict(self.entry)
        conflicting["deleted_at"] = (
            "2020-01-01T00:00:00+00:00"
        )
        self.fs._save_validated_quarantine_metadata({
            self.target.name: conflicting
        })
        result = self.assert_decision(
            record,
            "BLOCKED"
        )
        self.assertEqual(
            result["metadata_status"],
            "CONFLICT"
        )
    def test_corrupted_metadata(self):
        record = self.prepare_delete()
        self.metadata_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        self.metadata_path.write_text(
            "{invalid",
            encoding="utf-8"
        )
        self.assert_decision(
            record,
            "BLOCKED"
        )
    def test_symbolic_destination(self):
        record = self.prepare_delete()
        external = self.external / "external.txt"
        external.write_bytes(
            b"External protected data"
        )
        self.make_symlink(
            external,
            self.target
        )
        self.assert_decision(
            record,
            "BLOCKED"
        )
        self.assertEqual(
            external.read_bytes(),
            b"External protected data"
        )
    def test_hardlinked_source(self):
        record = self.prepare_delete()
        link = self.workspace / "linked.txt"
        self.make_hardlink(
            self.original,
            link
        )
        self.assert_decision(
            record,
            "BLOCKED"
        )
    def test_committed_metadata_missing(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        record = self.transition(
            record,
            "FILE_MOVED"
        )
        record = self.transition(
            record,
            "METADATA_COMMITTED"
        )
        self.assert_decision(
            record,
            "BLOCKED"
        )
    # ======================================
    # JOURNAL AND REPORT TESTS: 8
    # ======================================
    def test_empty_journal(self):
        report = (
            self.recovery.diagnose_pending_transactions()
        )
        self.assertTrue(report["success"])
        self.assertTrue(report["complete"])
        self.assertTrue(report["safe_to_continue"])
        self.assertFalse(
            report["recovery_required"]
        )
        self.assertEqual(
            report["pending_count"],
            0
        )
        self.assertFalse(
            self.journal_root.exists()
        )
    def test_terminal_transaction(self):
        record = self.prepare_delete()
        record = self.transition(
            record,
            "ROLLED_BACK"
        )
        self.assert_decision(
            record,
            "TERMINAL"
        )
        report = (
            self.recovery.diagnose_pending_transactions()
        )
        self.assertEqual(
            report["terminal_count"],
            1
        )
        self.assertTrue(
            report["safe_to_continue"]
        )
    def test_legacy_transaction(self):
        record = self.prepare_delete(
            legacy=True
        )
        self.assert_decision(
            record,
            "MANUAL_REVIEW"
        )
    def test_unregistered_restore(self):
        record = self.prepare_restore(
            registered=False
        )
        result = self.assert_decision(
            record,
            "MANUAL_REVIEW"
        )
        self.assertEqual(
            result["metadata_status"],
            "BOTH"
        )
    def test_corrupted_journal(self):
        record = self.prepare_delete()
        self.record_path(record).write_text(
            "{invalid",
            encoding="utf-8"
        )
        self.assert_decision(
            record,
            "BLOCKED"
        )
        report = (
            self.recovery.diagnose_pending_transactions()
        )
        self.assertEqual(
            report["artifact_count"],
            1
        )
        self.assertFalse(
            report["safe_to_continue"]
        )
    def test_unknown_journal_artifact(self):
        self.journal_root.mkdir(
            parents=True,
            exist_ok=True
        )
        artifact = (
            self.journal_root / "abandoned.tmp"
        )
        artifact.write_bytes(
            b"Unresolved journal artifact"
        )
        report = (
            self.recovery.diagnose_pending_transactions()
        )
        self.assertEqual(
            report["artifact_count"],
            1
        )
        self.assertTrue(
            report["recovery_required"]
        )
        self.assertFalse(
            report["safe_to_continue"]
        )
        self.assertTrue(
            artifact.exists()
        )
    def test_invalid_report_limits(self):
        for value in (
            None, True, False, 0,
            -1, 1001, 1.5, "10"
        ):
            with self.subTest(value=value):
                report = (
                    self.recovery
                    .diagnose_pending_transactions(value)
                )
                self.assertFalse(
                    report["success"]
                )
                self.assertEqual(
                    report["error"],
                    "invalid_report_limit"
                )
    def test_report_truncation(self):
        self.journal_root.mkdir(
            parents=True,
            exist_ok=True
        )
        for number in range(5):
            (
                self.journal_root
                / f"artifact-{number}.tmp"
            ).write_bytes(b"test")
        report = (
            self.recovery
            .diagnose_pending_transactions(limit=2)
        )
        self.assertTrue(report["complete"])
        self.assertTrue(report["truncated"])
        self.assertEqual(
            report["artifact_count"],
            5
        )
        self.assertEqual(
            report["detail_count"],
            5
        )
        self.assertEqual(
            len(report["transactions"]),
            2
        )
        self.assertFalse(
            report["safe_to_continue"]
        )
    # ======================================
    # DATA PRESERVATION TESTS: 4
    # ======================================
    def test_diagnosis_preserves_file_and_journal(self):
        record = self.prepare_delete()
        path = self.record_path(record)
        journal_before = path.read_bytes()
        content_before = self.original.read_bytes()
        self.diagnose(record)
        self.assertEqual(
            path.read_bytes(),
            journal_before
        )
        self.assertEqual(
            self.original.read_bytes(),
            content_before
        )
        self.assertFalse(
            self.target.exists()
        )
    def test_diagnosis_preserves_metadata(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        self.commit_delete_metadata()
        before = self.metadata_path.read_bytes()
        self.diagnose(record)
        self.assertEqual(
            self.metadata_path.read_bytes(),
            before
        )
        self.assertTrue(
            self.target.is_file()
        )
    def test_repeated_diagnosis_is_stable(self):
        record = self.prepare_delete()
        first = self.diagnose(record)
        second = self.diagnose(record)
        self.assertEqual(first, second)
        self.assertEqual(
            self.journal.load_transaction(
                record["transaction_id"]
            ),
            record
        )
    def test_no_mutating_operations(self):
        record = self.prepare_delete()
        original_open = Path.open
        def guarded_open(
            path,
            mode="r",
            *args,
            **kwargs
        ):
            if any(
                flag in mode
                for flag in "wax+"
            ):
                self.fail(
                    "Write attempted during diagnosis"
                )
            return original_open(
                path,
                mode,
                *args,
                **kwargs
            )
        with ExitStack() as stack:
            for method in (
                "rename",
                "replace",
                "unlink",
                "mkdir",
                "rmdir",
                "write_bytes",
                "write_text",
            ):
                stack.enter_context(
                    patch.object(
                        Path,
                        method,
                        side_effect=AssertionError(
                            "Unexpected mutation"
                        )
                    )
                )
            stack.enter_context(
                patch.object(
                    Path,
                    "open",
                    guarded_open
                )
            )
            for method in (
                "prepare_transaction",
                "transition_transaction",
                "_write_record",
            ):
                stack.enter_context(
                    patch.object(
                        self.journal,
                        method,
                        side_effect=AssertionError(
                            "Unexpected journal mutation"
                        )
                    )
                )
            for method in (
                "_save_quarantine_metadata",
                "_save_validated_quarantine_metadata",
            ):
                stack.enter_context(
                    patch.object(
                        self.fs,
                        method,
                        side_effect=AssertionError(
                            "Unexpected metadata mutation"
                        )
                    )
                )
            self.assert_decision(
                record,
                "ROLLBACK_CANDIDATE"
            )
            report = (
                self.recovery
                .diagnose_pending_transactions()
            )
            self.assertTrue(
                report["complete"]
            )
            self.assertEqual(
                report["pending_count"],
                1
            )
            self.assertEqual(
                report["blocked_count"],
                0
            )
            self.assertFalse(
                report["safe_to_continue"]
            )
if __name__ == "__main__":
    unittest.main()
