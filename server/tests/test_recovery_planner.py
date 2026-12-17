"""Isolated tests for read-only recovery planning."""
import copy
import importlib
import shutil
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4
import test_quarantine as fixture
class RecoveryPlannerTests(unittest.TestCase):
    def setUp(self):
        fixture.QuarantineTests.setUp(self)
        source_tools = (
            Path(__file__).resolve().parents[1]
            / "system_tools"
        )
        isolated_tools = (
            Path(self.fs.__file__).parent
        )
        self.assertNotEqual(
            source_tools,
            isolated_tools
        )
        for name in (
            "transaction_journal.py",
            "transaction_recovery.py",
            "recovery_planner.py",
        ):
            shutil.copyfile(
                source_tools / name,
                isolated_tools / name
            )
        for name in (
            "system_tools.recovery_planner",
            "system_tools.transaction_recovery",
            "system_tools.transaction_journal",
        ):
            sys.modules.pop(name, None)
            package = sys.modules.get(
                "system_tools"
            )
            attribute = name.rsplit(".", 1)[-1]
            if (
                package is not None
                and hasattr(package, attribute)
            ):
                delattr(package, attribute)
        importlib.invalidate_caches()
        self.journal = importlib.import_module(
            "system_tools.transaction_journal"
        )
        self.recovery = importlib.import_module(
            "system_tools.transaction_recovery"
        )
        self.planner = importlib.import_module(
            "system_tools.recovery_planner"
        )
        for module in (
            self.journal,
            self.recovery,
            self.planner,
        ):
            self.assertEqual(
                Path(module.__file__).parent,
                isolated_tools
            )
        self.assertIs(
            self.planner.fs,
            self.fs
        )
        self.assertIs(
            self.planner.journal,
            self.journal
        )
        self.assertIs(
            self.recovery.journal,
            self.journal
        )
        self.quarantine = (
            self.journal._quarantine_root()
        )
        self.assertEqual(
            self.quarantine.parent,
            self.fs._get_quarantine_metadata_path().parent
        )
        self.quarantine.mkdir(
            parents=True,
            exist_ok=True
        )
        self.source = (
            self.workspace / "planner_document.txt"
        )
        self.content = b"Synthetic planner test data"
        self.source.write_bytes(
            self.content
        )
        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%dT%H%M%S%fZ")
        name = (
            f"{timestamp}_{uuid4().hex}_"
            f"{self.source.name}"
        )
        self.target = self.quarantine / name
        self.entry = {
            "original_path": str(self.source),
            "quarantine_path": str(self.target),
            "type": "file",
            "deleted_at": datetime.now(
                timezone.utc
            ).isoformat(),
        }
    def prepare_delete(self, legacy=False):
        kwargs = {}
        if not legacy:
            kwargs["recovery"] = {
                "metadata_key": self.target.name,
                "metadata_before": None,
                "metadata_after": self.entry,
            }
        return self.journal.prepare_transaction(
            "delete",
            str(self.source),
            str(self.target),
            **kwargs
        )
    def prepare_restore(self, registered=True):
        self.source.rename(
            self.target
        )
        before = None
        if registered:
            before = self.entry
            self.fs._save_validated_quarantine_metadata({
                self.target.name: self.entry
            })
        return self.journal.prepare_transaction(
            "restore",
            str(self.target),
            str(self.source),
            recovery={
                "metadata_key": self.target.name,
                "metadata_before": before,
                "metadata_after": None,
            }
        )
    def advance(self, record, state):
        return self.journal.transition_transaction(
            record["transaction_id"],
            record["state"],
            state
        )
    def commit_delete_metadata(self):
        self.fs._save_validated_quarantine_metadata({
            self.target.name: self.entry
        })
    def plan(self, record):
        return self.planner.create_recovery_plan(
            record["transaction_id"]
        )
    def assert_strategy(
        self,
        result,
        strategy,
        actionable=True
    ):
        self.assertEqual(
            result["strategy"],
            strategy,
            result
        )
        self.assertEqual(
            result["actionable"],
            actionable
        )
        self.assertTrue(
            result["read_only"]
        )
        self.assertFalse(
            result["execution_authorized"]
        )
        self.assertIsNotNone(
            result["plan"]
        )
        plan = result["plan"]
        self.assertEqual(
            plan["actionable"],
            actionable
        )
        self.assertEqual(
            plan["requires_confirmation"],
            actionable
        )
        self.assertEqual(
            plan["requires_revalidation"],
            actionable
        )
        self.assertFalse(
            plan["execution_authorized"]
        )
        self.assertTrue(
            self.planner.verify_plan_integrity(
                plan
            )
        )
        return plan
    def assert_transitions(self, plan, expected):
        actual = [
            (
                step["expected_state"],
                step["new_state"]
            )
            for step in plan["steps"]
            if step["action"] == "TRANSITION_JOURNAL"
        ]
        self.assertEqual(
            actual,
            expected
        )
        for current, new in actual:
            self.assertIn(
                new,
                self.journal.TRANSITIONS[current]
            )
    # ======================================
    # 1. PLAN GENERATION AND STRATEGIES
    # ======================================
    def test_prepared_rollback_plan(self):
        record = self.prepare_delete()
        plan = self.assert_strategy(
            self.plan(record),
            "FINALIZE_ROLLBACK"
        )
        self.assertEqual(
            plan["target_state"],
            "ROLLED_BACK"
        )
        self.assert_transitions(
            plan,
            [("PREPARED", "ROLLED_BACK")]
        )
    def test_file_moved_rollback_plan(self):
        record = self.prepare_delete()
        record = self.advance(
            record,
            "FILE_MOVED"
        )
        plan = self.assert_strategy(
            self.plan(record),
            "FINALIZE_ROLLBACK"
        )
        self.assert_transitions(
            plan,
            [("FILE_MOVED", "ROLLED_BACK")]
        )
    def test_recovery_required_rollback_plan(self):
        record = self.prepare_delete()
        record = self.advance(
            record,
            "RECOVERY_REQUIRED"
        )
        plan = self.assert_strategy(
            self.plan(record),
            "FINALIZE_ROLLBACK"
        )
        self.assert_transitions(
            plan,
            [("RECOVERY_REQUIRED", "ROLLED_BACK")]
        )
    def test_prepared_after_move_plan(self):
        record = self.prepare_delete()
        self.source.rename(self.target)
        plan = self.assert_strategy(
            self.plan(record),
            "COMMIT_METADATA"
        )
        self.assertEqual(
            [step["action"] for step in plan["steps"]],
            [
                "TRANSITION_JOURNAL",
                "APPLY_METADATA_SNAPSHOT",
                "TRANSITION_JOURNAL",
                "TRANSITION_JOURNAL",
            ]
        )
        self.assert_transitions(
            plan,
            [
                ("PREPARED", "FILE_MOVED"),
                ("FILE_MOVED", "METADATA_COMMITTED"),
                ("METADATA_COMMITTED", "COMPLETED"),
            ]
        )
    def test_file_moved_metadata_plan(self):
        record = self.prepare_delete()
        self.source.rename(self.target)
        record = self.advance(
            record,
            "FILE_MOVED"
        )
        plan = self.assert_strategy(
            self.plan(record),
            "COMMIT_METADATA"
        )
        self.assertEqual(
            plan["steps"][0],
            {
                "action": "APPLY_METADATA_SNAPSHOT",
                "metadata_key": self.target.name,
                "expected_entry": None,
                "replacement_entry": self.entry,
            }
        )
        self.assert_transitions(
            plan,
            [
                ("FILE_MOVED", "METADATA_COMMITTED"),
                ("METADATA_COMMITTED", "COMPLETED"),
            ]
        )
    def test_recovery_required_metadata_plan(self):
        record = self.prepare_delete()
        self.source.rename(self.target)
        record = self.advance(
            record,
            "RECOVERY_REQUIRED"
        )
        plan = self.assert_strategy(
            self.plan(record),
            "COMMIT_METADATA"
        )
        self.assertEqual(
            len(plan["steps"]),
            2
        )
        self.assert_transitions(
            plan,
            [("RECOVERY_REQUIRED", "COMPLETED")]
        )
    def test_file_moved_committed_plan(self):
        record = self.prepare_delete()
        self.source.rename(self.target)
        record = self.advance(
            record,
            "FILE_MOVED"
        )
        self.commit_delete_metadata()
        plan = self.assert_strategy(
            self.plan(record),
            "FINALIZE_COMMIT"
        )
        self.assert_transitions(
            plan,
            [
                ("FILE_MOVED", "METADATA_COMMITTED"),
                ("METADATA_COMMITTED", "COMPLETED"),
            ]
        )
    def test_metadata_committed_plan(self):
        record = self.prepare_delete()
        self.source.rename(self.target)
        record = self.advance(
            record,
            "FILE_MOVED"
        )
        self.commit_delete_metadata()
        record = self.advance(
            record,
            "METADATA_COMMITTED"
        )
        plan = self.assert_strategy(
            self.plan(record),
            "FINALIZE_COMMIT"
        )
        self.assert_transitions(
            plan,
            [("METADATA_COMMITTED", "COMPLETED")]
        )
    def test_recovery_required_committed_plan(self):
        record = self.prepare_delete()
        self.source.rename(self.target)
        self.commit_delete_metadata()
        record = self.advance(
            record,
            "RECOVERY_REQUIRED"
        )
        plan = self.assert_strategy(
            self.plan(record),
            "FINALIZE_COMMIT"
        )
        self.assert_transitions(
            plan,
            [("RECOVERY_REQUIRED", "COMPLETED")]
        )
    def test_registered_restore_metadata_plan(self):
        record = self.prepare_restore()
        self.target.rename(self.source)
        record = self.advance(
            record,
            "FILE_MOVED"
        )
        plan = self.assert_strategy(
            self.plan(record),
            "COMMIT_METADATA"
        )
        self.assertEqual(
            plan["operation"],
            "restore"
        )
        self.assertEqual(
            plan["steps"][0],
            {
                "action": "APPLY_METADATA_SNAPSHOT",
                "metadata_key": self.target.name,
                "expected_entry": self.entry,
                "replacement_entry": None,
            }
        )
    def test_terminal_no_action(self):
        record = self.prepare_delete()
        record = self.advance(
            record,
            "ROLLED_BACK"
        )
        plan = self.assert_strategy(
            self.plan(record),
            "NO_ACTION",
            actionable=False
        )
        self.assertEqual(
            plan["steps"],
            []
        )
    def test_manual_review_legacy_and_unregistered(self):
        legacy = self.prepare_delete(
            legacy=True
        )
        plan = self.assert_strategy(
            self.plan(legacy),
            "MANUAL_REVIEW",
            actionable=False
        )
        self.assertEqual(plan["steps"], [])
        self.advance(
            legacy,
            "ROLLED_BACK"
        )
        record = self.prepare_restore(
            registered=False
        )
        plan = self.assert_strategy(
            self.plan(record),
            "MANUAL_REVIEW",
            actionable=False
        )
        self.assertEqual(plan["steps"], [])
    # ======================================
    # 2. INTEGRITY AND DETERMINISM
    # ======================================
    def test_deterministic_plan(self):
        record = self.prepare_delete()
        first = self.plan(record)
        second = self.plan(record)
        self.assertEqual(
            first,
            second
        )
    def test_canonical_key_order(self):
        first = {
            "a": 1,
            "b": {"x": 2, "y": 3},
        }
        second = {
            "b": {"y": 3, "x": 2},
            "a": 1,
        }
        self.assertEqual(
            self.planner._fingerprint(first),
            self.planner._fingerprint(second)
        )
    def test_valid_plan_fingerprint(self):
        record = self.prepare_delete()
        plan = self.plan(record)["plan"]
        self.assertRegex(
            plan["plan_id"],
            r"^[0-9a-f]{64}$"
        )
        self.assertTrue(
            self.planner.verify_plan_integrity(plan)
        )
    def test_modified_revision_invalidates_hash(self):
        record = self.prepare_delete()
        plan = self.plan(record)["plan"]
        plan["expected_revision"] += 1
        self.assertFalse(
            self.planner.verify_plan_integrity(plan)
        )
    def test_modified_step_invalidates_hash(self):
        record = self.prepare_delete()
        plan = self.plan(record)["plan"]
        plan["steps"][0]["new_state"] = "COMPLETED"
        self.assertFalse(
            self.planner.verify_plan_integrity(plan)
        )
    def test_invalid_fingerprint_inputs(self):
        record = self.prepare_delete()
        original = self.plan(record)["plan"]
        for value in (
            None,
            [],
            {},
            "invalid",
            123,
        ):
            with self.subTest(value=value):
                self.assertFalse(
                    self.planner.verify_plan_integrity(
                        value
                    )
                )
        for field, value in (
            ("plan_id", "x" * 64),
            ("plan_id", "0" * 63),
            ("plan_version", True),
            ("plan_version", 2),
            ("read_only", False),
            ("execution_authorized", True),
        ):
            with self.subTest(field=field):
                plan = copy.deepcopy(original)
                plan[field] = value
                self.assertFalse(
                    self.planner.verify_plan_integrity(
                        plan
                    )
                )
    # ======================================
    # 3. REVALIDATION
    # ======================================
    def test_fresh_plan_revalidation(self):
        record = self.prepare_delete()
        plan = self.plan(record)["plan"]
        result = (
            self.planner.revalidate_recovery_plan(
                plan
            )
        )
        self.assertTrue(result["success"])
        self.assertTrue(result["valid"])
        self.assertTrue(result["fresh"])
        self.assertTrue(result["actionable"])
        self.assertFalse(result["execution_authorized"])
    def test_state_change_invalidates_plan(self):
        record = self.prepare_delete()
        plan = self.plan(record)["plan"]
        self.advance(
            record,
            "RECOVERY_REQUIRED"
        )
        result = (
            self.planner.revalidate_recovery_plan(
                plan
            )
        )
        self.assertFalse(result["valid"])
        self.assertFalse(result["fresh"])
        self.assertEqual(
            result["reason"],
            "stale_or_modified_plan"
        )
    def test_physical_move_invalidates_plan(self):
        record = self.prepare_delete()
        plan = self.plan(record)["plan"]
        self.source.rename(self.target)
        result = (
            self.planner.revalidate_recovery_plan(
                plan
            )
        )
        self.assertFalse(result["valid"])
        self.assertFalse(result["actionable"])
    def test_metadata_change_invalidates_plan(self):
        record = self.prepare_delete()
        self.source.rename(self.target)
        record = self.advance(
            record,
            "FILE_MOVED"
        )
        plan = self.plan(record)["plan"]
        self.commit_delete_metadata()
        result = (
            self.planner.revalidate_recovery_plan(
                plan
            )
        )
        self.assertFalse(result["valid"])
        self.assertFalse(result["fresh"])
    def test_rehashed_forged_plan_rejected(self):
        record = self.prepare_delete()
        plan = self.plan(record)["plan"]
        plan.pop("plan_id")
        plan["steps"][0]["new_state"] = "COMPLETED"
        forged = self.planner._seal_plan(plan)
        self.assertTrue(
            self.planner.verify_plan_integrity(
                forged
            )
        )
        result = (
            self.planner.revalidate_recovery_plan(
                forged
            )
        )
        self.assertFalse(result["valid"])
        self.assertFalse(result["execution_authorized"])
    def test_invalid_plan_revalidation(self):
        result = (
            self.planner.revalidate_recovery_plan(
                {"plan_id": "invalid"}
            )
        )
        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "invalid_plan_integrity"
        )
    def test_terminal_plan_revalidation(self):
        record = self.prepare_delete()
        record = self.advance(
            record,
            "ROLLED_BACK"
        )
        plan = self.plan(record)["plan"]
        result = (
            self.planner.revalidate_recovery_plan(
                plan
            )
        )
        self.assertTrue(result["valid"])
        self.assertTrue(result["fresh"])
        self.assertFalse(result["actionable"])
        self.assertFalse(result["execution_authorized"])
    # ======================================
    # 4. SECURITY AND DATA PRESERVATION
    # ======================================
    def test_both_paths_missing_blocked(self):
        record = self.prepare_delete()
        self.source.unlink()
        plan = self.assert_strategy(
            self.plan(record),
            "BLOCKED",
            actionable=False
        )
        self.assertEqual(
            plan["steps"],
            []
        )
    def test_corrupted_journal_blocked(self):
        record = self.prepare_delete()
        path = self.journal._record_path(
            record["transaction_id"]
        )
        path.write_text(
            "{invalid json",
            encoding="utf-8"
        )
        result = self.plan(record)
        self.assertFalse(result["success"])
        self.assertFalse(result["actionable"])
        self.assertIsNone(result["plan"])
    def test_corrupted_metadata_blocked(self):
        record = self.prepare_delete()
        path = (
            self.fs._get_quarantine_metadata_path()
        )
        path.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        path.write_text(
            "{invalid json",
            encoding="utf-8"
        )
        result = self.plan(record)
        self.assertFalse(result["success"])
        self.assertFalse(result["actionable"])
        self.assertIsNone(result["plan"])
    def test_planning_preserves_persistent_data(self):
        record = self.prepare_delete()
        self.source.rename(self.target)
        record = self.advance(
            record,
            "FILE_MOVED"
        )
        self.commit_delete_metadata()
        journal_path = (
            self.journal._record_path(
                record["transaction_id"]
            )
        )
        metadata_path = (
            self.fs._get_quarantine_metadata_path()
        )
        journal_before = journal_path.read_bytes()
        metadata_before = metadata_path.read_bytes()
        file_before = self.target.read_bytes()
        result = self.plan(record)
        self.assertTrue(result["success"])
        checked = (
            self.planner.revalidate_recovery_plan(
                result["plan"]
            )
        )
        self.assertTrue(checked["valid"])
        self.assertEqual(
            journal_path.read_bytes(),
            journal_before
        )
        self.assertEqual(
            metadata_path.read_bytes(),
            metadata_before
        )
        self.assertEqual(
            self.target.read_bytes(),
            file_before
        )
        self.assertFalse(
            self.source.exists()
        )
    def test_no_mutating_operations(self):
        record = self.prepare_delete()
        self.source.rename(self.target)
        with (
            patch.object(
                self.journal,
                "transition_transaction",
                side_effect=AssertionError(
                    "Journal mutation forbidden"
                )
            ) as transition,
            patch.object(
                self.journal,
                "_write_record",
                side_effect=AssertionError(
                    "Journal write forbidden"
                )
            ) as journal_write,
            patch.object(
                self.fs,
                "_save_validated_quarantine_metadata",
                side_effect=AssertionError(
                    "Metadata mutation forbidden"
                )
            ) as metadata_write,
            patch.object(
                Path,
                "rename",
                side_effect=AssertionError(
                    "File movement forbidden"
                )
            ) as rename,
            patch.object(
                Path,
                "unlink",
                side_effect=AssertionError(
                    "File removal forbidden"
                )
            ) as unlink
        ):
            result = self.plan(record)
            self.assertTrue(
                result["success"],
                result
            )
            checked = (
                self.planner.revalidate_recovery_plan(
                    result["plan"]
                )
            )
            self.assertTrue(
                checked["valid"],
                checked
            )
            for mocked in (
                transition,
                journal_write,
                metadata_write,
                rename,
                unlink,
            ):
                mocked.assert_not_called()
if __name__ == "__main__":
    unittest.main()
