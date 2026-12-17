"""Permanent security tests for exact authorization revocation."""
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from system_tools import recovery_authorization as auth
PLAN_ID = "a" * 64
TRANSACTION_ID = "b" * 32
OTHER_PLAN = "c" * 64
OTHER_TRANSACTION = "d" * 32
START_TIME = 1000000
class AuthorizationRevocationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.database = (
            self.root
            / "authorization_test.sqlite3"
        )
        self.now = START_TIME
        self.plan = {
            "plan_id": PLAN_ID,
            "transaction_id": TRANSACTION_ID,
            "actionable": True,
        }
        storage = patch.object(
            auth,
            "_database_path",
            return_value=self.database,
        )
        storage.start()
        self.addCleanup(storage.stop)
        clock = patch.object(
            auth,
            "_now",
            side_effect=lambda: self.now,
        )
        clock.start()
        self.addCleanup(clock.stop)
        fresh = patch.object(
            auth,
            "_require_fresh_plan",
            side_effect=lambda plan: dict(plan),
        )
        fresh.start()
        self.addCleanup(fresh.stop)
        self.manager = (
            auth.RecoveryAuthorizationManager()
        )
        self.assertTrue(
            self.database.is_file()
        )
        self.assertEqual(
            auth._database_path(),
            self.database,
        )
    def create(
        self,
        approved=False,
        plan=None,
        ttl=300,
    ):
        submitted = (
            self.plan
            if plan is None
            else plan
        )
        record = (
            self.manager.create_authorization(
                submitted,
                ttl_seconds=ttl,
            )
        )
        identifier = record[
            "authorization_id"
        ]
        if approved:
            self.assertTrue(
                self.manager.approve_authorization(
                    identifier,
                    submitted,
                )
            )
        return identifier
    def revoke(
        self,
        identifier,
        plan_id=PLAN_ID,
        transaction_id=TRANSACTION_ID,
    ):
        return (
            self.manager.revoke_authorization(
                identifier,
                plan_id,
                transaction_id,
            )
        )
    def consume(self, identifier):
        return (
            self.manager.consume_authorization(
                identifier,
                PLAN_ID,
                TRANSACTION_ID,
            )
        )
    def read_record(self, identifier):
        with closing(
            sqlite3.connect(
                self.database
            )
        ) as connection:
            connection.row_factory = (
                sqlite3.Row
            )
            row = connection.execute("""
                SELECT *
                FROM recovery_authorizations
                WHERE authorization_id = ?
            """, (
                identifier,
            )).fetchone()
            return (
                dict(row)
                if row is not None
                else None
            )
    def state(self, identifier):
        return self.read_record(
            identifier
        )["state"]
    def all_records(self):
        with closing(
            sqlite3.connect(
                self.database
            )
        ) as connection:
            connection.row_factory = (
                sqlite3.Row
            )
            return [
                dict(row)
                for row in connection.execute("""
                    SELECT *
                    FROM recovery_authorizations
                    ORDER BY authorization_id
                """).fetchall()
            ]
    def clock_guard(self):
        with closing(
            sqlite3.connect(
                self.database
            )
        ) as connection:
            return connection.execute("""
                SELECT
                    max_observed_at,
                    rollback_count
                FROM recovery_clock_guard
                WHERE singleton = 1
            """).fetchone()
    # =========================================
    # STATES AND TRANSITIONS: 8
    # =========================================
    def test_01_revoke_pending(self):
        identifier = self.create()
        self.assertTrue(
            self.revoke(identifier)
        )
        self.assertEqual(
            self.state(identifier),
            "CANCELLED",
        )
    def test_02_revoke_approved(self):
        identifier = self.create(
            approved=True
        )
        self.assertTrue(
            self.revoke(identifier)
        )
        self.assertEqual(
            self.state(identifier),
            "CANCELLED",
        )
    def test_03_consumed_preserved(self):
        identifier = self.create(
            approved=True
        )
        self.assertTrue(
            self.consume(identifier)
        )
        before = self.read_record(
            identifier
        )
        self.assertFalse(
            self.revoke(identifier)
        )
        self.assertEqual(
            self.read_record(identifier),
            before,
        )
    def test_04_cancelled_preserved(self):
        identifier = self.create()
        self.assertTrue(
            self.manager.cancel_authorization(
                identifier
            )
        )
        before = self.read_record(
            identifier
        )
        self.assertFalse(
            self.revoke(identifier)
        )
        self.assertEqual(
            self.read_record(identifier),
            before,
        )
    def test_05_expired_preserved(self):
        identifier = self.create(ttl=30)
        self.now += 31000
        self.manager.expire_authorizations()
        before = self.read_record(
            identifier
        )
        self.assertEqual(
            before["state"],
            "EXPIRED",
        )
        self.assertFalse(
            self.revoke(identifier)
        )
        self.assertEqual(
            self.read_record(identifier),
            before,
        )
    def test_06_repeated_revocation_denied(self):
        identifier = self.create()
        self.assertTrue(
            self.revoke(identifier)
        )
        self.assertFalse(
            self.revoke(identifier)
        )
    def test_07_revoked_cannot_be_approved(self):
        identifier = self.create()
        self.assertTrue(
            self.revoke(identifier)
        )
        self.assertFalse(
            self.manager.approve_authorization(
                identifier,
                self.plan,
            )
        )
        self.assertEqual(
            self.state(identifier),
            "CANCELLED",
        )
    def test_08_revoked_cannot_be_consumed(self):
        identifier = self.create(
            approved=True
        )
        self.assertTrue(
            self.revoke(identifier)
        )
        self.assertFalse(
            self.consume(identifier)
        )
    # =========================================
    # IDENTIFIER VALIDATION: 12
    # =========================================
    def test_09_invalid_authorization_types(self):
        for value in (
            None, True, 123, [], {}, b"a"
        ):
            with self.subTest(value=value):
                self.assertFalse(
                    self.revoke(value)
                )
    def test_10_invalid_plan_types(self):
        identifier = self.create()
        for value in (
            None, True, 123, [], {}, b"a"
        ):
            with self.subTest(value=value):
                self.assertFalse(
                    self.revoke(
                        identifier,
                        plan_id=value,
                    )
                )
    def test_11_invalid_transaction_types(self):
        identifier = self.create()
        for value in (
            None, True, 123, [], {}, b"a"
        ):
            with self.subTest(value=value):
                self.assertFalse(
                    self.revoke(
                        identifier,
                        transaction_id=value,
                    )
                )
    def test_12_invalid_authorization_lengths(self):
        for value in (
            "", "a" * 63, "a" * 65
        ):
            self.assertFalse(
                self.revoke(value)
            )
    def test_13_invalid_plan_lengths(self):
        identifier = self.create()
        for value in (
            "", "a" * 63, "a" * 65
        ):
            self.assertFalse(
                self.revoke(
                    identifier,
                    plan_id=value,
                )
            )
    def test_14_invalid_transaction_lengths(self):
        identifier = self.create()
        for value in (
            "", "a" * 31, "a" * 33
        ):
            self.assertFalse(
                self.revoke(
                    identifier,
                    transaction_id=value,
                )
            )
    def test_15_invalid_hexadecimal(self):
        identifier = self.create()
        for value in (
            "g" * 64,
            "a" * 63 + "\n",
            "a" * 63 + " ",
            "a" * 63 + "\x00",
        ):
            self.assertFalse(
                self.revoke(value)
            )
            self.assertFalse(
                self.revoke(
                    identifier,
                    plan_id=value,
                )
            )
    def test_16_uppercase_identifiers(self):
        identifier = self.create()
        self.assertFalse(
            self.revoke(
                "A" * 64
            )
        )
        self.assertFalse(
            self.revoke(
                identifier,
                plan_id=PLAN_ID.upper(),
            )
        )
        self.assertFalse(
            self.revoke(
                identifier,
                transaction_id=(
                    TRANSACTION_ID.upper()
                ),
            )
        )
    def test_17_unknown_authorization(self):
        identifier = self.create()
        unknown = (
            "f" * 64
            if identifier != "f" * 64
            else "e" * 64
        )
        self.assertFalse(
            self.revoke(unknown)
        )
        self.assertEqual(
            self.state(identifier),
            "PENDING",
        )
    def test_18_wrong_plan_binding(self):
        identifier = self.create()
        before = self.read_record(
            identifier
        )
        self.assertFalse(
            self.revoke(
                identifier,
                plan_id=OTHER_PLAN,
            )
        )
        self.assertEqual(
            self.read_record(identifier),
            before,
        )
    def test_19_wrong_transaction_binding(self):
        identifier = self.create()
        before = self.read_record(
            identifier
        )
        self.assertFalse(
            self.revoke(
                identifier,
                transaction_id=OTHER_TRANSACTION,
            )
        )
        self.assertEqual(
            self.read_record(identifier),
            before,
        )
    def test_20_sql_injection_and_no_database_access(self):
        identifier = self.create()
        with patch.object(
            self.manager,
            "_connect",
            side_effect=AssertionError(
                "Unexpected database access"
            ),
        ) as connect:
            self.assertFalse(
                self.revoke(
                    "' OR 1=1 --"
                )
            )
            self.assertFalse(
                self.revoke(
                    identifier,
                    plan_id="' OR 1=1 --",
                )
            )
            self.assertFalse(
                self.revoke(
                    identifier,
                    transaction_id="' OR 1=1 --",
                )
            )
            connect.assert_not_called()
    # =========================================
    # ISOLATION AND PERSISTENCE: 6
    # =========================================
    def test_21_other_transaction_preserved(self):
        first = self.create()
        second = self.create(
            plan={
                "plan_id": OTHER_PLAN,
                "transaction_id": OTHER_TRANSACTION,
                "actionable": True,
            }
        )
        before = self.read_record(second)
        self.assertTrue(
            self.revoke(first)
        )
        self.assertEqual(
            self.read_record(second),
            before,
        )
    def test_22_historical_authorization_preserved(self):
        old = self.create(
            approved=True
        )
        self.assertTrue(
            self.consume(old)
        )
        before = self.read_record(old)
        current = self.create()
        self.assertTrue(
            self.revoke(current)
        )
        self.assertEqual(
            self.read_record(old),
            before,
        )
    def test_23_persistence_after_restart(self):
        identifier = self.create(
            approved=True
        )
        self.assertTrue(
            self.revoke(identifier)
        )
        restarted = (
            auth.RecoveryAuthorizationManager()
        )
        record = restarted.get_authorization(
            identifier
        )
        self.assertEqual(
            record["state"],
            "CANCELLED",
        )
        self.assertFalse(
            restarted.consume_authorization(
                identifier,
                PLAN_ID,
                TRANSACTION_ID,
            )
        )
    def test_24_history_not_deleted(self):
        identifier = self.create()
        before = len(
            self.all_records()
        )
        self.assertTrue(
            self.revoke(identifier)
        )
        self.assertEqual(
            len(self.all_records()),
            before,
        )
    def test_25_immutable_fields_preserved(self):
        identifier = self.create(
            approved=True
        )
        before = self.read_record(
            identifier
        )
        self.now += 1000
        self.assertTrue(
            self.revoke(identifier)
        )
        after = self.read_record(
            identifier
        )
        for field in before:
            if field not in (
                "state",
                "updated_at",
            ):
                self.assertEqual(
                    after[field],
                    before[field],
                    field,
                )
        self.assertEqual(
            after["updated_at"],
            self.now,
        )
    def test_26_no_fresh_plan_required(self):
        identifier = self.create()
        with patch.object(
            auth,
            "_require_fresh_plan",
            side_effect=RuntimeError(
                "Stale plan"
            ),
        ) as validation:
            self.assertTrue(
                self.revoke(identifier)
            )
            validation.assert_not_called()
    # =========================================
    # TEMPORAL SECURITY: 6
    # =========================================
    def test_27_before_expiration(self):
        identifier = self.create(ttl=30)
        self.now += 29999
        self.assertTrue(
            self.revoke(identifier)
        )
    def test_28_exact_expiration(self):
        identifier = self.create(ttl=30)
        self.now += 30000
        self.assertFalse(
            self.revoke(identifier)
        )
        self.assertEqual(
            self.state(identifier),
            "EXPIRED",
        )
    def test_29_after_expiration(self):
        identifier = self.create(
            approved=True,
            ttl=30,
        )
        self.now += 30001
        self.assertFalse(
            self.revoke(identifier)
        )
        self.assertEqual(
            self.state(identifier),
            "EXPIRED",
        )
    def test_30_clock_rollback(self):
        identifier = self.create(
            approved=True
        )
        self.now -= 1
        self.assertFalse(
            self.revoke(identifier)
        )
        self.assertEqual(
            self.state(identifier),
            "EXPIRED",
        )
        maximum, count = (
            self.clock_guard()
        )
        self.assertEqual(
            maximum,
            START_TIME,
        )
        self.assertEqual(count, 1)
    def test_31_clock_rollback_persists(self):
        identifier = self.create()
        self.now -= 1000
        self.assertFalse(
            self.revoke(identifier)
        )
        restarted = (
            auth.RecoveryAuthorizationManager()
        )
        self.now = START_TIME + 1000
        self.assertFalse(
            restarted.approve_authorization(
                identifier,
                self.plan,
            )
        )
        self.assertEqual(
            self.state(identifier),
            "EXPIRED",
        )
    def test_32_invalid_system_clock(self):
        identifier = self.create()
        before = self.read_record(
            identifier
        )
        for value in (
            -1,
            True,
            "invalid",
            9223372036854775808,
        ):
            self.now = value
            self.assertFalse(
                self.revoke(identifier)
            )
            self.assertEqual(
                self.read_record(identifier),
                before,
            )
    # =========================================
    # CONCURRENCY: 4
    # =========================================
    def race(self, functions):
        barrier = threading.Barrier(
            len(functions)
        )
        def invoke(function):
            barrier.wait(timeout=10)
            return function()
        with ThreadPoolExecutor(
            max_workers=len(functions)
        ) as executor:
            futures = [
                executor.submit(
                    invoke,
                    function,
                )
                for function in functions
            ]
            return [
                future.result(timeout=30)
                for future in futures
            ]
    def test_33_concurrent_revocations(self):
        identifier = self.create(
            approved=True
        )
        results = self.race([
            lambda: self.revoke(identifier)
            for _ in range(8)
        ])
        self.assertEqual(
            results.count(True),
            1,
        )
        self.assertEqual(
            results.count(False),
            7,
        )
        self.assertEqual(
            self.state(identifier),
            "CANCELLED",
        )
    def test_34_revocation_vs_consumption(self):
        identifier = self.create(
            approved=True
        )
        revoked, consumed = self.race([
            lambda: self.revoke(identifier),
            lambda: self.consume(identifier),
        ])
        self.assertEqual(
            int(revoked) + int(consumed),
            1,
        )
        self.assertEqual(
            self.state(identifier),
            (
                "CANCELLED"
                if revoked
                else "CONSUMED"
            ),
        )
    def test_35_revocation_vs_approval(self):
        identifier = self.create()
        revoked, approved = self.race([
            lambda: self.revoke(identifier),
            lambda: (
                self.manager.approve_authorization(
                    identifier,
                    self.plan,
                )
            ),
        ])
        self.assertTrue(revoked)
        self.assertIs(
            type(approved),
            bool,
        )
        self.assertEqual(
            self.state(identifier),
            "CANCELLED",
        )
        self.assertFalse(
            self.consume(identifier)
        )
    def test_36_multiple_manager_instances(self):
        identifier = self.create(
            approved=True
        )
        managers = [
            auth.RecoveryAuthorizationManager()
            for _ in range(4)
        ]
        results = self.race([
            lambda manager=manager: (
                manager.revoke_authorization(
                    identifier,
                    PLAN_ID,
                    TRANSACTION_ID,
                )
            )
            for manager in managers
        ])
        self.assertEqual(
            results.count(True),
            1,
        )
        self.assertEqual(
            self.state(identifier),
            "CANCELLED",
        )
    # =========================================
    # FAILURES AND ATOMICITY: 4
    # =========================================
    def test_37_connection_failure(self):
        identifier = self.create()
        before = self.read_record(
            identifier
        )
        with patch.object(
            self.manager,
            "_connect",
            side_effect=sqlite3.OperationalError(
                "Synthetic connection failure"
            ),
        ):
            self.assertFalse(
                self.revoke(identifier)
            )
        self.assertEqual(
            self.read_record(identifier),
            before,
        )
    def test_38_readback_failure_rolls_back(self):
        identifier = self.create(
            approved=True
        )
        before = self.read_record(
            identifier
        )
        with patch.object(
            self.manager,
            "_get_record",
            return_value=None,
        ):
            self.assertFalse(
                self.revoke(identifier)
            )
        self.assertEqual(
            self.read_record(identifier),
            before,
        )
        self.assertTrue(
            self.consume(identifier)
        )
    def test_39_invalid_readback_binding_rolls_back(self):
        identifier = self.create()
        before = self.read_record(
            identifier
        )
        incorrect = dict(
            before,
            state="CANCELLED",
            plan_id=OTHER_PLAN,
        )
        with patch.object(
            self.manager,
            "_get_record",
            return_value=incorrect,
        ):
            self.assertFalse(
                self.revoke(identifier)
            )
        self.assertEqual(
            self.read_record(identifier),
            before,
        )
    def test_40_sql_failure_rolls_back(self):
        identifier = self.create(
            approved=True
        )
        before = self.read_record(
            identifier
        )
        guard_before = self.clock_guard()
        self.now += 1000
        with closing(
            sqlite3.connect(
                self.database
            )
        ) as connection, connection:
            connection.execute("""
                CREATE TRIGGER synthetic_revoke_failure
                BEFORE UPDATE OF state
                ON recovery_authorizations
                WHEN NEW.state = 'CANCELLED'
                BEGIN
                    SELECT RAISE(
                        ABORT,
                        'synthetic_revocation_failure'
                    );
                END
            """)
        self.assertFalse(
            self.revoke(identifier)
        )
        self.assertEqual(
            self.read_record(identifier),
            before,
        )
        self.assertEqual(
            self.clock_guard(),
            guard_before,
        )
if __name__ == "__main__":
    unittest.main()
