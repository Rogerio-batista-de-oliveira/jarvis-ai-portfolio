
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch
from system_tools import (
    interrupted_state_verification as verification,
)
ACTION = "12345678-1234-4234-8234-123456789abc"
PLAN = "a" * 64
TRANSACTION = "b" * 32
class InterruptedStateVerificationTests(
    unittest.TestCase
):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.source = self.root / "source.txt"
        self.destination = self.root / "destination.txt"
        self.destination.write_bytes(
            b"synthetic-recovery-content"
        )
        stat = self.destination.stat()
        self.record = {
            "version": 2,
            "transaction_id": TRANSACTION,
            "operation": "delete",
            "state": "COMPLETED",
            "revision": 3,
            "source": str(self.source),
            "destination": str(self.destination),
            "identity": {
                "device": stat.st_dev,
                "inode": stat.st_ino,
                "type": "file",
            },
        }
        self.diagnosis = {
            "success": True,
            "action_id": ACTION,
            "plan_id": PLAN,
            "transaction_id": TRANSACTION,
            "transaction_state": "COMPLETED",
            "transaction_revision": 3,
        }
        self.snapshot = {
            "records": [],
            "clock_rollback_detected": False,
        }
        self.metadata = {}
        self.metadata_status = "AFTER"
        self.service = Mock()
        self.service.diagnose_interrupted_recovery.side_effect = (
            lambda _: deepcopy(self.diagnosis)
        )
        self.load_record = self.install(
            verification.journal,
            "load_transaction",
            side_effect=lambda _: deepcopy(self.record),
        )
        self.read_authorizations = self.install(
            verification.interrupted,
            "_read_authorizations",
            side_effect=lambda _: deepcopy(self.snapshot),
        )
        self.load_metadata = self.install(
            verification.fs,
            "_load_validated_quarantine_metadata",
            side_effect=lambda: deepcopy(self.metadata),
        )
        self.install(
            verification.journal,
            "_validate_storage_path",
            side_effect=self.validate_test_path,
        )
        self.install(
            verification.fs,
            "_validate_internal_path",
            side_effect=self.validate_test_path,
        )
        self.inspect_path = self.install(
            verification.recovery,
            "_inspect_transaction_path",
            side_effect=self.inspect_real_test_path,
        )
        self.inspect_metadata = self.install(
            verification.recovery,
            "_inspect_metadata",
            side_effect=lambda record, metadata:
                self.metadata_status,
        )
        self.save_metadata = self.install(
            verification.fs,
            "_save_validated_quarantine_metadata",
            side_effect=AssertionError(
                "Unexpected metadata mutation"
            ),
        )
        self.transition = self.install(
            verification.journal,
            "transition_transaction",
            side_effect=AssertionError(
                "Unexpected journal mutation"
            ),
        )
    def install(self, module, name, **kwargs):
        patcher = patch.object(
            module,
            name,
            **kwargs,
        )
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked
    def validate_test_path(self, path):
        path = Path(path)
        self.assertIn(
            path,
            (self.source, self.destination),
        )
        self.assertEqual(
            path.parent,
            self.root,
        )
        if path.is_symlink():
            raise ValueError("unsafe_test_path")
        return path
    def inspect_real_test_path(self, path, record):
        self.validate_test_path(path)
        self.assertEqual(
            record["transaction_id"],
            TRANSACTION,
        )
        try:
            stat = path.lstat()
        except FileNotFoundError:
            return "MISSING"
        identity = record["identity"]
        if (
            stat.st_dev != identity["device"]
            or stat.st_ino != identity["inode"]
            or not path.is_file()
            or stat.st_nlink != 1
        ):
            return "IDENTITY_MISMATCH"
        return "MATCH"
    def invoke(
        self,
        action=ACTION,
        plan=PLAN,
        transaction=TRANSACTION,
    ):
        result = (
            verification
            .verify_interrupted_terminal_state(
                self.service,
                action,
                plan,
                transaction,
            )
        )
        self.assertIs(
            result["read_only"],
            True,
        )
        for field in (
            "execution_authorized",
            "automatic_retry_allowed",
            "discard_authorized",
        ):
            self.assertIs(
                result[field],
                False,
            )
        self.assertIs(
            result["manual_review_required"],
            True,
        )
        self.save_metadata.assert_not_called()
        self.transition.assert_not_called()
        return result
    def assert_blocked(self, result):
        self.assertIs(
            result["success"],
            False,
        )
        self.assertIs(
            result["terminal_state_verified"],
            False,
        )
    def test_01_completed_state(self):
        result = self.invoke()
        self.assertIs(
            result["success"],
            True,
        )
        self.assertIs(
            result["terminal_state_verified"],
            True,
        )
        self.assertIs(
            result["physical_state_verified"],
            True,
        )
        self.assertIs(
            result["metadata_verified"],
            True,
        )
        self.assertIs(
            result["authorization_verified"],
            True,
        )
    def test_02_rolled_back_state(self):
        self.destination.rename(self.source)
        self.record["state"] = "ROLLED_BACK"
        self.diagnosis[
            "transaction_state"
        ] = "ROLLED_BACK"
        self.metadata_status = "BEFORE"
        self.assertIs(
            self.invoke()["success"],
            True,
        )
    def test_03_both_paths_present(self):
        self.source.write_bytes(b"collision")
        self.assert_blocked(
            self.invoke()
        )
    def test_04_both_paths_missing(self):
        self.destination.unlink()
        self.assert_blocked(
            self.invoke()
        )
    def test_05_wrong_file_identity(self):
        self.record["identity"]["inode"] += 1
        self.assert_blocked(
            self.invoke()
        )
    def test_06_metadata_conflict(self):
        self.metadata_status = "CONFLICT"
        self.assert_blocked(
            self.invoke()
        )
    def test_07_ambiguous_metadata(self):
        self.metadata_status = "BOTH"
        self.assert_blocked(
            self.invoke()
        )
    def test_08_wrong_metadata_snapshot(self):
        self.metadata_status = "BEFORE"
        self.assert_blocked(
            self.invoke()
        )
    def test_09_nonterminal_transaction(self):
        self.record["state"] = "FILE_MOVED"
        self.diagnosis[
            "transaction_state"
        ] = "FILE_MOVED"
        self.assert_blocked(
            self.invoke()
        )
    def test_10_legacy_transaction(self):
        self.record["version"] = 1
        self.assert_blocked(
            self.invoke()
        )
    def test_11_invalid_binding(self):
        for plan, transaction in (
            ("invalid", TRANSACTION),
            (PLAN, "invalid"),
            (PLAN.upper(), TRANSACTION),
            (None, TRANSACTION),
        ):
            with self.subTest(
                plan=plan,
                transaction=transaction,
            ):
                self.assert_blocked(
                    self.invoke(
                        plan=plan,
                        transaction=transaction,
                    )
                )
        self.load_record.assert_not_called()
    def test_12_diagnosis_binding_mismatch(self):
        self.diagnosis["plan_id"] = "c" * 64
        self.assert_blocked(
            self.invoke()
        )
    def test_13_transaction_revision_mismatch(self):
        self.record["revision"] += 1
        self.assert_blocked(
            self.invoke()
        )
    def test_14_missing_authorization_storage(self):
        self.snapshot = None
        self.assert_blocked(
            self.invoke()
        )
    def test_15_clock_rollback(self):
        self.snapshot[
            "clock_rollback_detected"
        ] = True
        self.assert_blocked(
            self.invoke()
        )
    def test_16_active_authorizations(self):
        for state in ("PENDING", "APPROVED"):
            with self.subTest(state=state):
                self.snapshot["records"] = [
                    {"state": state}
                ]
                self.assert_blocked(
                    self.invoke()
                )
    def test_17_changed_journal_snapshot(self):
        changed = deepcopy(self.record)
        changed["revision"] += 1
        self.load_record.side_effect = [
            deepcopy(self.record),
            changed,
        ]
        self.assert_blocked(
            self.invoke()
        )
    def test_18_changed_metadata_snapshot(self):
        self.load_metadata.side_effect = [
            {},
            {"changed": True},
        ]
        self.assert_blocked(
            self.invoke()
        )
    def test_19_physical_state_changes(self):
        self.inspect_path.side_effect = [
            "MISSING",
            "MATCH",
            "MISSING",
            "IDENTITY_MISMATCH",
        ]
        self.assert_blocked(
            self.invoke()
        )
    def test_20_read_only_content_preservation(self):
        before = self.destination.read_bytes()
        identity_before = (
            self.destination.stat().st_ino
        )
        first = self.invoke()
        second = self.invoke()
        self.assertIs(
            first["success"],
            True,
        )
        self.assertEqual(
            first,
            second,
        )
        self.assertEqual(
            self.destination.read_bytes(),
            before,
        )
        self.assertEqual(
            self.destination.stat().st_ino,
            identity_before,
        )
        self.assertFalse(
            self.source.exists()
        )
if __name__ == "__main__":
    unittest.main()
