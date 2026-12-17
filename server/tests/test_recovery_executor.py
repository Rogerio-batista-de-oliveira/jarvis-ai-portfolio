"""Isolated tests for Recovery Executor V1."""
import copy
import importlib
import shutil
import sys
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4
import test_quarantine as fixture
class RecoveryExecutorTests(unittest.TestCase):
    make_hardlink = fixture.QuarantineTests.make_hardlink
    make_symlink = fixture.QuarantineTests.make_symlink
    def setUp(self):
        fixture.QuarantineTests.setUp(self)
        actual_tools = (
            Path(__file__).resolve().parents[1]
            / "system_tools"
        )
        isolated_tools = Path(
            self.fs.__file__
        ).resolve().parent
        self.assertNotEqual(
            isolated_tools,
            actual_tools
        )
        for name in (
            "transaction_recovery",
            "recovery_planner",
            "recovery_executor",
        ):
            shutil.copyfile(
                actual_tools / (name + ".py"),
                isolated_tools / (name + ".py")
            )
            sys.modules.pop(
                "system_tools." + name,
                None
            )
        self.journal = importlib.import_module(
            "system_tools.transaction_journal"
        )
        self.recovery = importlib.import_module(
            "system_tools.transaction_recovery"
        )
        self.planner = importlib.import_module(
            "system_tools.recovery_planner"
        )
        self.executor = importlib.import_module(
            "system_tools.recovery_executor"
        )
        for module in (
            self.journal,
            self.recovery,
            self.planner,
            self.executor,
        ):
            self.assertEqual(
                Path(module.__file__).resolve().parent,
                isolated_tools
            )
        self.assertIs(
            self.executor.fs,
            self.fs
        )
        self.assertIs(
            self.executor.journal,
            self.journal
        )
        self.assertIs(
            self.executor.planner,
            self.planner
        )
        self.assertIs(
            self.executor.recovery,
            self.recovery
        )
        self.quarantine = (
            self.journal._quarantine_root()
        )
        self.quarantine.mkdir(
            parents=True,
            exist_ok=True
        )
        self.metadata_path = (
            self.fs._get_quarantine_metadata_path()
        )
        self.assertEqual(
            self.quarantine.parent,
            self.metadata_path.parent
        )
        self.original = (
            self.workspace / "document.txt"
        )
        self.content = b"Synthetic executor content"
        self.original.write_bytes(
            self.content
        )
        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%dT%H%M%S%fZ")
        self.target = self.quarantine / (
            timestamp
            + "_"
            + uuid4().hex
            + "_document.txt"
        )
        self.entry = {
            "original_path": str(self.original),
            "quarantine_path": str(self.target),
            "type": "file",
            "deleted_at": datetime.now(
                timezone.utc
            ).isoformat(),
        }
        self.authorizations = {}
        self.authorization_calls = []
        self.authorization_lock = threading.Lock()
    # ======================================
    # FIXTURE HELPERS
    # ======================================
    def prepare_delete(self, legacy=False):
        snapshots = {
            "metadata_key": self.target.name,
            "metadata_before": None,
            "metadata_after": self.entry,
        }
        return self.journal.prepare_transaction(
            "delete",
            str(self.original),
            str(self.target),
            recovery=None if legacy else snapshots
        )
    def prepare_restore(self, registered=True):
        self.original.rename(self.target)
        if registered:
            self.fs._save_validated_quarantine_metadata({
                self.target.name: self.entry,
            })
        snapshots = {
            "metadata_key": self.target.name,
            "metadata_before":
                self.entry if registered else None,
            "metadata_after": None,
        }
        return self.journal.prepare_transaction(
            "restore",
            str(self.target),
            str(self.original),
            recovery=snapshots
        )
    def transition(self, record, state):
        return self.journal.transition_transaction(
            record["transaction_id"],
            record["state"],
            state
        )
    def plan(self, record):
        result = self.planner.create_recovery_plan(
            record["transaction_id"]
        )
        self.assertTrue(
            result["success"],
            result
        )
        self.assertIsNotNone(
            result["plan"]
        )
        return result["plan"]
    def grant(self, plan):
        token = uuid4().hex
        with self.authorization_lock:
            self.authorizations[token] = (
                plan["plan_id"],
                plan["transaction_id"]
            )
        return token
    def consume(
        self,
        authorization_id,
        plan_id,
        transaction_id
    ):
        with self.authorization_lock:
            self.authorization_calls.append(
                (
                    authorization_id,
                    plan_id,
                    transaction_id
                )
            )
            expected = self.authorizations.get(
                authorization_id
            )
            if expected != (
                plan_id,
                transaction_id
            ):
                return False
            del self.authorizations[
                authorization_id
            ]
            return True
    def execute(self, plan, token=None):
        if token is None:
            token = self.grant(plan)
        return self.executor.execute_recovery_plan(
            plan,
            authorization_id=token,
            consume_authorization=self.consume
        )
    def read_metadata_index(self):
        return (
            self.fs._load_validated_quarantine_metadata()
        )
    def journal_record(self, record):
        return self.journal.load_transaction(
            record["transaction_id"]
        )
    def snapshot(self):
        result = {}
        for root in (
            self.workspace,
            self.quarantine.parent,
        ):
            if root.exists():
                for path in root.rglob("*"):
                    key = str(path)
                    if path.is_file():
                        result[key] = (
                            "file",
                            path.read_bytes()
                        )
                    elif path.is_dir():
                        result[key] = (
                            "directory",
                            None
                        )
        return result
    def assert_completed(
        self,
        result,
        record,
        state,
        steps
    ):
        self.assertTrue(
            result["success"],
            result
        )
        self.assertTrue(
            result["authorization_consumed"]
        )
        self.assertTrue(
            result["execution_started"]
        )
        self.assertEqual(
            result["steps_completed"],
            steps
        )
        self.assertEqual(
            result["transaction_state"],
            state
        )
        self.assertFalse(
            result["recovery_required"]
        )
        self.assertFalse(
            result["user_files_moved"]
        )
        self.assertFalse(
            result["user_files_deleted"]
        )
        self.assertEqual(
            self.journal_record(record)["state"],
            state
        )
    def assert_blocked(self, result, before):
        self.assertFalse(
            result["success"],
            result
        )
        self.assertFalse(
            result["execution_started"]
        )
        self.assertEqual(
            result["steps_completed"],
            0
        )
        self.assertEqual(
            self.snapshot(),
            before
        )
    # ======================================
    # 01-03: FINALIZE ROLLBACK
    # ======================================
    def test_prepared_rollback(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        result = self.execute(plan)
        self.assert_completed(
            result, record, "ROLLED_BACK", 1
        )
        self.assertEqual(
            self.original.read_bytes(),
            self.content
        )
        self.assertFalse(self.target.exists())
        self.assertEqual(self.read_metadata_index(), {})
    def test_file_moved_rollback(self):
        record = self.prepare_delete()
        record = self.transition(
            record, "FILE_MOVED"
        )
        result = self.execute(
            self.plan(record)
        )
        self.assert_completed(
            result, record, "ROLLED_BACK", 1
        )
        self.assertEqual(
            self.original.read_bytes(),
            self.content
        )
        self.assertFalse(self.target.exists())
    def test_recovery_required_rollback(self):
        record = self.prepare_delete()
        record = self.transition(
            record, "RECOVERY_REQUIRED"
        )
        result = self.execute(
            self.plan(record)
        )
        self.assert_completed(
            result, record, "ROLLED_BACK", 1
        )
        self.assertEqual(
            self.original.read_bytes(),
            self.content
        )
        self.assertEqual(self.read_metadata_index(), {})
    # ======================================
    # 04-08: COMMIT METADATA
    # ======================================
    def test_prepared_after_physical_move(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        result = self.execute(
            self.plan(record)
        )
        self.assert_completed(
            result, record, "COMPLETED", 4
        )
        self.assertEqual(
            self.read_metadata_index(),
            {self.target.name: self.entry}
        )
        self.assertEqual(
            self.target.read_bytes(),
            self.content
        )
        self.assertFalse(self.original.exists())
    def test_file_moved_metadata_commit(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        record = self.transition(
            record, "FILE_MOVED"
        )
        result = self.execute(
            self.plan(record)
        )
        self.assert_completed(
            result, record, "COMPLETED", 3
        )
        self.assertEqual(
            self.read_metadata_index(),
            {self.target.name: self.entry}
        )
    def test_recovery_required_metadata_commit(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        record = self.transition(
            record, "RECOVERY_REQUIRED"
        )
        result = self.execute(
            self.plan(record)
        )
        self.assert_completed(
            result, record, "COMPLETED", 2
        )
        self.assertEqual(
            self.read_metadata_index(),
            {self.target.name: self.entry}
        )
    def test_registered_restore_metadata_commit(self):
        record = self.prepare_restore()
        self.target.rename(self.original)
        record = self.transition(
            record, "FILE_MOVED"
        )
        result = self.execute(
            self.plan(record)
        )
        self.assert_completed(
            result, record, "COMPLETED", 3
        )
        self.assertEqual(self.read_metadata_index(), {})
        self.assertEqual(
            self.original.read_bytes(),
            self.content
        )
        self.assertFalse(self.target.exists())
    def test_restore_recovery_required_commit(self):
        record = self.prepare_restore()
        self.target.rename(self.original)
        record = self.transition(
            record, "RECOVERY_REQUIRED"
        )
        result = self.execute(
            self.plan(record)
        )
        self.assert_completed(
            result, record, "COMPLETED", 2
        )
        self.assertEqual(self.read_metadata_index(), {})
        self.assertEqual(
            self.original.read_bytes(),
            self.content
        )
    # ======================================
    # 09-11: FINALIZE COMMIT
    # ======================================
    def test_file_moved_already_committed(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        record = self.transition(
            record, "FILE_MOVED"
        )
        self.fs._save_validated_quarantine_metadata({
            self.target.name: self.entry
        })
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=AssertionError(
                "Unexpected metadata write"
            )
        ) as writer:
            result = self.execute(
                self.plan(record)
            )
            writer.assert_not_called()
        self.assert_completed(
            result, record, "COMPLETED", 2
        )
    def test_metadata_committed_finalize(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        record = self.transition(
            record, "FILE_MOVED"
        )
        self.fs._save_validated_quarantine_metadata({
            self.target.name: self.entry
        })
        record = self.transition(
            record, "METADATA_COMMITTED"
        )
        result = self.execute(
            self.plan(record)
        )
        self.assert_completed(
            result, record, "COMPLETED", 1
        )
    def test_recovery_required_finalize(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        self.fs._save_validated_quarantine_metadata({
            self.target.name: self.entry
        })
        record = self.transition(
            record, "RECOVERY_REQUIRED"
        )
        result = self.execute(
            self.plan(record)
        )
        self.assert_completed(
            result, record, "COMPLETED", 1
        )
    # ======================================
    # 12-18: AUTHORIZATION SECURITY
    # ======================================
    def test_missing_authorization(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        before = self.snapshot()
        result = (
            self.executor.execute_recovery_plan(
                plan
            )
        )
        self.assert_blocked(result, before)
        self.assertEqual(
            result["reason"],
            "authorization_required"
        )
    def test_missing_authorization_provider(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        before = self.snapshot()
        result = (
            self.executor.execute_recovery_plan(
                plan,
                authorization_id="synthetic"
            )
        )
        self.assert_blocked(result, before)
    def test_authorization_denied(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        before = self.snapshot()
        result = self.execute(
            plan, token="unknown-token"
        )
        self.assert_blocked(result, before)
        self.assertEqual(
            result["reason"],
            "authorization_denied"
        )
    def test_non_boolean_authorization(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        before = self.snapshot()
        result = (
            self.executor.execute_recovery_plan(
                plan,
                authorization_id="synthetic",
                consume_authorization=lambda *args: 1
            )
        )
        self.assert_blocked(result, before)
        self.assertFalse(
            result["authorization_consumed"]
        )
    def test_authorization_provider_exception(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        before = self.snapshot()
        def provider(*args):
            raise RuntimeError(
                "Synthetic authorization failure"
            )
        result = (
            self.executor.execute_recovery_plan(
                plan,
                authorization_id="synthetic",
                consume_authorization=provider
            )
        )
        self.assert_blocked(result, before)
    def test_authorization_bound_to_plan(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        token = self.grant(plan)
        record = self.transition(
            record, "RECOVERY_REQUIRED"
        )
        new_plan = self.plan(record)
        self.assertNotEqual(
            plan["plan_id"],
            new_plan["plan_id"]
        )
        before = self.snapshot()
        result = self.execute(
            new_plan, token=token
        )
        self.assert_blocked(result, before)
        self.assertEqual(
            result["reason"],
            "authorization_denied"
        )
    def test_consumed_authorization_cannot_be_reused(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        token = self.grant(plan)
        with patch.object(
            self.executor,
            "_execute_transition",
            side_effect=RuntimeError(
                "Synthetic execution failure"
            )
        ):
            first = self.execute(
                plan, token=token
            )
        self.assertFalse(first["success"])
        self.assertTrue(
            first["authorization_consumed"]
        )
        self.assertNotIn(
            token,
            self.authorizations
        )
        before = self.snapshot()
        second = self.execute(
            plan, token=token
        )
        self.assert_blocked(second, before)
        self.assertEqual(
            second["reason"],
            "authorization_denied"
        )
    # ======================================
    # 19-23: PLAN INTEGRITY
    # ======================================
    def test_tampered_plan(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        plan["expected_revision"] += 1
        before = self.snapshot()
        result = self.execute(plan)
        self.assert_blocked(result, before)
        self.assertEqual(
            result["reason"],
            "invalid_plan_integrity"
        )
        self.assertEqual(
            self.authorization_calls,
            []
        )
    def test_rehashed_forged_plan(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        forged = copy.deepcopy(plan)
        forged.pop("plan_id")
        forged["steps"][0]["new_state"] = (
            "COMPLETED"
        )
        forged = self.planner._seal_plan(
            forged
        )
        self.assertTrue(
            self.planner.verify_plan_integrity(
                forged
            )
        )
        before = self.snapshot()
        result = self.execute(forged)
        self.assert_blocked(result, before)
        self.assertEqual(
            self.authorization_calls,
            []
        )
    def test_stale_transaction_revision(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        self.transition(
            record, "RECOVERY_REQUIRED"
        )
        before = self.snapshot()
        result = self.execute(plan)
        self.assert_blocked(result, before)
        self.assertEqual(
            self.authorization_calls,
            []
        )
    def test_stale_physical_state(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        self.original.rename(self.target)
        before = self.snapshot()
        result = self.execute(plan)
        self.assert_blocked(result, before)
        self.assertEqual(
            self.authorization_calls,
            []
        )
    def test_stale_metadata_snapshot(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%dT%H%M%S%fZ")
        other = self.quarantine / (
            timestamp
            + "_"
            + uuid4().hex
            + "_other.txt"
        )
        other.write_bytes(b"Unrelated data")
        entry = {
            "original_path": str(
                self.workspace / "other.txt"
            ),
            "quarantine_path": str(other),
            "type": "file",
            "deleted_at": datetime.now(
                timezone.utc
            ).isoformat(),
        }
        self.fs._save_validated_quarantine_metadata({
            other.name: entry
        })
        before = self.snapshot()
        result = self.execute(plan)
        self.assert_blocked(result, before)
        self.assertEqual(
            self.authorization_calls,
            []
        )
    # ======================================
    # 24-30: FAILURES AND CONFLICTS
    # ======================================
    def test_multiple_pending_transactions(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        other = self.workspace / "other.txt"
        other.write_bytes(b"Other transaction")
        self.journal.prepare_transaction(
            "delete",
            str(other),
            str(self.quarantine / "other.txt")
        )
        before = self.snapshot()
        result = self.execute(plan)
        self.assert_blocked(result, before)
        self.assertEqual(
            self.authorization_calls,
            []
        )
    def test_unknown_journal_artifact(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        artifact = (
            self.journal._journal_root()
            / "unknown.tmp"
        )
        artifact.write_bytes(
            b"Synthetic artifact"
        )
        before = self.snapshot()
        result = self.execute(plan)
        self.assert_blocked(result, before)
        self.assertEqual(
            self.authorization_calls,
            []
        )
    def test_legacy_transaction_manual_review(self):
        record = self.prepare_delete(
            legacy=True
        )
        plan = self.plan(record)
        self.assertFalse(
            plan["actionable"]
        )
        before = self.snapshot()
        result = self.execute(plan)
        self.assert_blocked(result, before)
        self.assertEqual(
            result["reason"],
            "plan_not_actionable"
        )
    def test_terminal_transaction_no_action(self):
        record = self.prepare_delete()
        record = self.transition(
            record, "ROLLED_BACK"
        )
        plan = self.plan(record)
        before = self.snapshot()
        result = self.execute(plan)
        self.assert_blocked(result, before)
        self.assertEqual(
            result["reason"],
            "plan_not_actionable"
        )
    def test_change_during_authorization(self):
        record = self.prepare_delete()
        plan = self.plan(record)
        token = self.grant(plan)
        def provider(
            authorization_id,
            plan_id,
            transaction_id
        ):
            accepted = self.consume(
                authorization_id,
                plan_id,
                transaction_id
            )
            if accepted:
                self.journal.transition_transaction(
                    transaction_id,
                    "PREPARED",
                    "RECOVERY_REQUIRED"
                )
            return accepted
        result = (
            self.executor.execute_recovery_plan(
                plan,
                authorization_id=token,
                consume_authorization=provider
            )
        )
        self.assertFalse(result["success"])
        self.assertTrue(
            result["authorization_consumed"]
        )
        self.assertFalse(
            result["execution_started"]
        )
        self.assertEqual(
            self.journal_record(record)["state"],
            "RECOVERY_REQUIRED"
        )
        self.assertEqual(
            self.original.read_bytes(),
            self.content
        )
        self.assertEqual(self.read_metadata_index(), {})
    def test_metadata_write_failure(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        record = self.transition(
            record, "FILE_MOVED"
        )
        plan = self.plan(record)
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=OSError(
                "Synthetic metadata failure"
            )
        ):
            result = self.execute(plan)
        self.assertFalse(result["success"])
        self.assertTrue(
            result["recovery_required"]
        )
        self.assertEqual(
            self.journal_record(record)["state"],
            "FILE_MOVED"
        )
        self.assertEqual(self.read_metadata_index(), {})
        self.assertEqual(
            self.target.read_bytes(),
            self.content
        )
        self.assertFalse(self.original.exists())
        # A fresh authorization permits recovery.
        retry = self.execute(
            self.plan(record)
        )
        self.assert_completed(
            retry, record, "COMPLETED", 3
        )
    def test_partial_commit_transition_failure(self):
        record = self.prepare_delete()
        self.original.rename(self.target)
        record = self.transition(
            record, "FILE_MOVED"
        )
        plan = self.plan(record)
        real_transition = (
            self.journal.transition_transaction
        )
        def fail_final_transition(
            identifier,
            expected_state,
            new_state
        ):
            if new_state == "COMPLETED":
                raise OSError(
                    "Synthetic final transition failure"
                )
            return real_transition(
                identifier,
                expected_state,
                new_state
            )
        with patch.object(
            self.journal,
            "transition_transaction",
            side_effect=fail_final_transition
        ):
            result = self.execute(plan)
        self.assertFalse(result["success"])
        self.assertTrue(
            result["recovery_required"]
        )
        self.assertEqual(
            result["steps_completed"],
            2
        )
        self.assertEqual(
            self.journal_record(record)["state"],
            "METADATA_COMMITTED"
        )
        self.assertEqual(
            self.read_metadata_index(),
            {self.target.name: self.entry}
        )
        self.assertEqual(
            self.target.read_bytes(),
            self.content
        )
        # Recovery must not rewrite committed metadata.
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=AssertionError(
                "Metadata must not be rewritten"
            )
        ) as writer:
            retry = self.execute(
                self.plan(record)
            )
            writer.assert_not_called()
        self.assert_completed(
            retry, record, "COMPLETED", 1
        )
if __name__ == "__main__":
    unittest.main()
