
"""Atomic permission filtering with isolated SQLite storage."""
import importlib.util
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4
SERVER_ROOT = Path(__file__).resolve().parents[1]
MANAGER_SOURCE = (
    SERVER_ROOT
    / "permissions"
    / "permission_manager.py"
)
RECOVERY = "execute_recovery_plan"
NORMAL = "create_file"
class AtomicPermissionGuardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(
            prefix="jarvis-permission-guard-"
        )
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.server = self.root / "server"
        directory = self.server / "permissions"
        directory.mkdir(parents=True)
        module_file = directory / "permission_manager.py"
        shutil.copyfile(
            MANAGER_SOURCE,
            module_file,
        )
        name = (
            "_jarvis_permission_guard_"
            + uuid4().hex
        )
        spec = importlib.util.spec_from_file_location(
            name,
            module_file,
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        self.addCleanup(
            sys.modules.pop,
            name,
            None,
        )
        spec.loader.exec_module(module)
        self.module = module
        self.manager = module.PermissionManager()
        self.database = Path(
            self.manager.database_path
        ).resolve()
        self.assertTrue(
            self.database.is_relative_to(
                self.root
            )
        )
        self.assertEqual(
            self.database.parent,
            self.server / "data",
        )
        self.assertTrue(
            self.database.is_file()
        )
        self.assertNotEqual(
            self.database,
            SERVER_ROOT / "data/jarvis_memory.db",
        )
    def create(self, tool=RECOVERY):
        action = self.manager.create_pending_action(
            tool_name=tool,
            arguments={
                "synthetic": True,
                "value": "test-only",
            },
            description="Synthetic permission action",
        )
        return action.action_id
    def status(self, identifier):
        return self.manager.get_action_status(
            identifier
        )
    def interrupted(self, tool=RECOVERY):
        identifier = self.create(tool)
        self.assertIsNotNone(
            self.manager.claim_action(
                identifier
            )
        )
        self.assertTrue(
            self.manager.mark_action_interrupted(
                identifier
            )
        )
        return identifier
    def database_rows(self):
        with closing(
            sqlite3.connect(self.database)
        ) as connection:
            return connection.execute(
                """
                SELECT *
                FROM pending_actions
                ORDER BY action_id
                """
            ).fetchall()
    def race(self, first, second):
        barrier = threading.Barrier(2)
        def invoke(operation):
            barrier.wait(timeout=10)
            return operation()
        with ThreadPoolExecutor(
            max_workers=2
        ) as executor:
            a = executor.submit(
                invoke,
                first,
            )
            b = executor.submit(
                invoke,
                second,
            )
            return (
                a.result(timeout=30),
                b.result(timeout=30),
            )
    # ======================================
    # PENDING ACTION LOOKUP: 4 TESTS
    # ======================================
    def test_lookup_recovery_excluded(self):
        identifier = self.create()
        before = self.database_rows()
        self.assertIsNone(
            self.manager.get_pending_action(
                identifier,
                exclude_recovery=True,
            )
        )
        self.assertEqual(
            self.database_rows(),
            before,
        )
    def test_lookup_normal_allowed(self):
        identifier = self.create(NORMAL)
        action = self.manager.get_pending_action(
            identifier,
            exclude_recovery=True,
        )
        self.assertIsNotNone(action)
        self.assertEqual(
            action.action_id,
            identifier,
        )
        self.assertEqual(
            action.tool_name,
            NORMAL,
        )
    def test_lookup_recovery_default_compatible(self):
        identifier = self.create()
        action = self.manager.get_pending_action(
            identifier
        )
        self.assertIsNotNone(action)
        self.assertEqual(
            action.tool_name,
            RECOVERY,
        )
    def test_lookup_unknown_identifier(self):
        self.assertIsNone(
            self.manager.get_pending_action(
                str(uuid4()),
                exclude_recovery=True,
            )
        )
    # ======================================
    # ATOMIC CLAIM: 5 TESTS
    # ======================================
    def test_claim_recovery_excluded(self):
        identifier = self.create()
        self.assertIsNone(
            self.manager.claim_action(
                identifier,
                exclude_recovery=True,
            )
        )
        self.assertEqual(
            self.status(identifier),
            "pending",
        )
    def test_claim_normal_allowed(self):
        identifier = self.create(NORMAL)
        action = self.manager.claim_action(
            identifier,
            exclude_recovery=True,
        )
        self.assertIsNotNone(action)
        self.assertEqual(
            action.tool_name,
            NORMAL,
        )
        self.assertEqual(
            self.status(identifier),
            "executing",
        )
    def test_claim_recovery_default_compatible(self):
        identifier = self.create()
        action = self.manager.claim_action(
            identifier
        )
        self.assertIsNotNone(action)
        self.assertEqual(
            action.tool_name,
            RECOVERY,
        )
        self.assertEqual(
            self.status(identifier),
            "executing",
        )
    def test_claim_recovery_preserves_full_record(self):
        identifier = self.create()
        before = self.database_rows()
        self.assertIsNone(
            self.manager.claim_action(
                identifier,
                exclude_recovery=True,
            )
        )
        self.assertEqual(
            self.database_rows(),
            before,
        )
    def test_claim_normal_replay_denied(self):
        identifier = self.create(NORMAL)
        self.assertIsNotNone(
            self.manager.claim_action(
                identifier,
                exclude_recovery=True,
            )
        )
        self.assertIsNone(
            self.manager.claim_action(
                identifier,
                exclude_recovery=True,
            )
        )
        self.assertEqual(
            self.status(identifier),
            "executing",
        )
    # ======================================
    # CANCELLATION: 4 TESTS
    # ======================================
    def test_cancel_recovery_excluded(self):
        identifier = self.create()
        before = self.database_rows()
        self.assertFalse(
            self.manager.cancel_action(
                identifier,
                exclude_recovery=True,
            )
        )
        self.assertEqual(
            self.database_rows(),
            before,
        )
    def test_cancel_normal_allowed(self):
        identifier = self.create(NORMAL)
        self.assertTrue(
            self.manager.cancel_action(
                identifier,
                exclude_recovery=True,
            )
        )
        self.assertIsNone(
            self.status(identifier)
        )
    def test_cancel_recovery_default_compatible(self):
        identifier = self.create()
        self.assertTrue(
            self.manager.cancel_action(
                identifier
            )
        )
        self.assertIsNone(
            self.status(identifier)
        )
    def test_cancel_executing_normal_denied(self):
        identifier = self.create(NORMAL)
        self.manager.claim_action(
            identifier,
            exclude_recovery=True,
        )
        self.assertFalse(
            self.manager.cancel_action(
                identifier,
                exclude_recovery=True,
            )
        )
        self.assertEqual(
            self.status(identifier),
            "executing",
        )
    # ======================================
    # INTERRUPTED ACTIONS: 4 TESTS
    # ======================================
    def test_discard_recovery_excluded(self):
        identifier = self.interrupted()
        before = self.database_rows()
        self.assertFalse(
            self.manager.discard_interrupted_action(
                identifier,
                exclude_recovery=True,
            )
        )
        self.assertEqual(
            self.database_rows(),
            before,
        )
    def test_discard_normal_allowed(self):
        identifier = self.interrupted(NORMAL)
        self.assertTrue(
            self.manager.discard_interrupted_action(
                identifier,
                exclude_recovery=True,
            )
        )
        self.assertIsNone(
            self.status(identifier)
        )
    def test_discard_recovery_default_compatible(self):
        identifier = self.interrupted()
        self.assertTrue(
            self.manager.discard_interrupted_action(
                identifier
            )
        )
        self.assertIsNone(
            self.status(identifier)
        )
    def test_discard_pending_normal_denied(self):
        identifier = self.create(NORMAL)
        self.assertFalse(
            self.manager.discard_interrupted_action(
                identifier,
                exclude_recovery=True,
            )
        )
        self.assertEqual(
            self.status(identifier),
            "pending",
        )
    # ======================================
    # LIST FILTERS: 4 TESTS
    # ======================================
    def test_pending_list_hides_recovery(self):
        identifier = self.create()
        before = self.database_rows()
        self.assertEqual(
            self.manager.list_pending_actions(
                exclude_recovery=True
            ),
            [],
        )
        unfiltered = (
            self.manager.list_pending_actions()
        )
        self.assertEqual(
            len(unfiltered),
            1,
        )
        self.assertEqual(
            unfiltered[0]["action_id"],
            identifier,
        )
        self.assertEqual(
            self.database_rows(),
            before,
        )
    def test_pending_list_preserves_normal(self):
        identifier = self.create(NORMAL)
        filtered = (
            self.manager.list_pending_actions(
                exclude_recovery=True
            )
        )
        self.assertEqual(
            filtered,
            self.manager.list_pending_actions(),
        )
        self.assertEqual(
            len(filtered),
            1,
        )
        self.assertEqual(
            filtered[0]["action_id"],
            identifier,
        )
    def test_interrupted_list_hides_recovery(self):
        identifier = self.interrupted()
        before = self.database_rows()
        self.assertEqual(
            self.manager.list_interrupted_actions(
                exclude_recovery=True
            ),
            [],
        )
        unfiltered = (
            self.manager.list_interrupted_actions()
        )
        self.assertEqual(
            len(unfiltered),
            1,
        )
        self.assertEqual(
            unfiltered[0]["action_id"],
            identifier,
        )
        self.assertEqual(
            self.database_rows(),
            before,
        )
    def test_interrupted_list_preserves_normal(self):
        identifier = self.interrupted(NORMAL)
        filtered = (
            self.manager.list_interrupted_actions(
                exclude_recovery=True
            )
        )
        self.assertEqual(
            filtered,
            self.manager.list_interrupted_actions(),
        )
        self.assertEqual(
            len(filtered),
            1,
        )
        self.assertEqual(
            filtered[0]["action_id"],
            identifier,
        )
    # ======================================
    # STRICT FILTER VALIDATION: 6 TESTS
    # ======================================
    def assert_invalid_filter(self, operation):
        invalid = (
            None,
            0,
            1,
            -1,
            "true",
            "false",
            "",
            [],
            {},
            1.0,
            object(),
        )
        with patch.object(
            self.manager,
            "_connect",
            side_effect=AssertionError(
                "Invalid filter reached database"
            ),
        ) as connection:
            for value in invalid:
                with self.subTest(
                    value=repr(value)
                ):
                    with self.assertRaisesRegex(
                        TypeError,
                        "invalid_recovery_filter",
                    ):
                        operation(value)
            connection.assert_not_called()
    def test_lookup_invalid_filter(self):
        identifier = self.create()
        self.assert_invalid_filter(
            lambda value:
                self.manager.get_pending_action(
                    identifier,
                    exclude_recovery=value,
                )
        )
    def test_claim_invalid_filter(self):
        identifier = self.create()
        self.assert_invalid_filter(
            lambda value:
                self.manager.claim_action(
                    identifier,
                    exclude_recovery=value,
                )
        )
    def test_cancel_invalid_filter(self):
        identifier = self.create()
        self.assert_invalid_filter(
            lambda value:
                self.manager.cancel_action(
                    identifier,
                    exclude_recovery=value,
                )
        )
    def test_discard_invalid_filter(self):
        identifier = self.interrupted()
        self.assert_invalid_filter(
            lambda value:
                self.manager.discard_interrupted_action(
                    identifier,
                    exclude_recovery=value,
                )
        )
    def test_pending_list_invalid_filter(self):
        self.assert_invalid_filter(
            lambda value:
                self.manager.list_pending_actions(
                    exclude_recovery=value
                )
        )
    def test_interrupted_list_invalid_filter(self):
        self.assert_invalid_filter(
            lambda value:
                self.manager.list_interrupted_actions(
                    exclude_recovery=value
                )
        )
    # ======================================
    # CONCURRENT OPERATIONS: 3 TESTS
    # ======================================
    def test_concurrent_recovery_claim(self):
        identifier = self.create()
        generic, trusted = self.race(
            lambda:
                self.manager.claim_action(
                    identifier,
                    exclude_recovery=True,
                ),
            lambda:
                self.manager.claim_action(
                    identifier
                ),
        )
        self.assertIsNone(generic)
        self.assertIsNotNone(trusted)
        self.assertEqual(
            trusted.tool_name,
            RECOVERY,
        )
        self.assertEqual(
            self.status(identifier),
            "executing",
        )
    def test_concurrent_recovery_cancellation(self):
        identifier = self.create()
        generic, trusted = self.race(
            lambda:
                self.manager.cancel_action(
                    identifier,
                    exclude_recovery=True,
                ),
            lambda:
                self.manager.cancel_action(
                    identifier
                ),
        )
        self.assertIs(generic, False)
        self.assertIs(trusted, True)
        self.assertIsNone(
            self.status(identifier)
        )
    def test_concurrent_recovery_discard(self):
        identifier = self.interrupted()
        generic, trusted = self.race(
            lambda:
                self.manager.discard_interrupted_action(
                    identifier,
                    exclude_recovery=True,
                ),
            lambda:
                self.manager.discard_interrupted_action(
                    identifier
                ),
        )
        self.assertIs(generic, False)
        self.assertIs(trusted, True)
        self.assertIsNone(
            self.status(identifier)
        )
if __name__ == "__main__":
    unittest.main()
