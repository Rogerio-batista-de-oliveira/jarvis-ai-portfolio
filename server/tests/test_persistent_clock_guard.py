
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier
from unittest.mock import patch
import test_recovery_authorization as fixture
class PersistentClockGuardTests(unittest.TestCase):
    def setUp(self):
        fixture.RecoveryAuthorizationTests.setUp(self)
        self.assertEqual(
            self.database.resolve(),
            self.auth._database_path().resolve()
        )
        self.assertEqual(
            self.database.parent.resolve(),
            self.fs._get_quarantine_metadata_path()
                .parent.resolve()
        )
        self.base = self.auth._now() + 10000
    def issue(self, ttl=300):
        return self.manager.create_authorization(
            self.plan,
            ttl_seconds=ttl
        )
    def approve(self, record):
        return self.manager.approve_authorization(
            record["authorization_id"],
            self.plan
        )
    def consume(self, record, manager=None):
        manager = manager or self.manager
        return manager.consume_authorization(
            record["authorization_id"],
            record["plan_id"],
            record["transaction_id"]
        )
    def status(self, record):
        return self.manager.get_authorization(
            record["authorization_id"]
        )["state"]
    def clock(self, value):
        return patch.object(
            self.auth,
            "_now",
            return_value=value
        )
    def read_guard(self):
        with closing(
            sqlite3.connect(str(self.database))
        ) as connection:
            row = connection.execute("""
                SELECT
                    max_observed_at,
                    rollback_count
                FROM recovery_clock_guard
                WHERE singleton = 1
            """).fetchone()
        self.assertIsNotNone(row)
        return row
    def schema_version(self):
        with closing(
            sqlite3.connect(str(self.database))
        ) as connection:
            return connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
    def downgrade_fixture_to_v1(self):
        # Synthetic isolated database only.
        # Never operates on the original project.
        with closing(
            sqlite3.connect(str(self.database))
        ) as connection:
            with connection:
                connection.execute(
                    "DROP TABLE recovery_clock_guard"
                )
                connection.execute(
                    "PRAGMA user_version = 1"
                )
        self.assertEqual(
            self.schema_version(),
            1
        )
    def migrate_fixture(self):
        self.manager = (
            self.auth.RecoveryAuthorizationManager()
        )
        self.assertEqual(
            self.schema_version(),
            2
        )
    def raw_record(self, record):
        with closing(
            sqlite3.connect(str(self.database))
        ) as connection:
            connection.row_factory = sqlite3.Row
            row = connection.execute("""
                SELECT *
                FROM recovery_authorizations
                WHERE authorization_id = ?
            """, (
                record["authorization_id"],
            )).fetchone()
        self.assertIsNotNone(row)
        return dict(row)
    # ======================================
    # GROUP 1 - DATABASE MIGRATION
    # ======================================
    def test_v2_schema_on_new_database(self):
        self.assertEqual(
            self.schema_version(),
            2
        )
        self.assertEqual(
            self.read_guard(),
            (0, 0)
        )
    def test_v1_empty_database_migration(self):
        self.downgrade_fixture_to_v1()
        self.migrate_fixture()
        self.assertEqual(
            self.read_guard(),
            (0, 0)
        )
    def test_v1_pending_authorization_invalidated(self):
        with self.clock(self.base):
            record = self.issue()
        self.downgrade_fixture_to_v1()
        self.migrate_fixture()
        self.assertEqual(
            self.raw_record(record)["state"],
            "EXPIRED"
        )
        self.assertEqual(
            self.read_guard()[0],
            self.base
        )
    def test_v1_approved_authorization_invalidated(self):
        with self.clock(self.base):
            record = self.issue()
        with self.clock(self.base + 1000):
            self.assertTrue(
                self.approve(record)
            )
        self.downgrade_fixture_to_v1()
        self.migrate_fixture()
        stored = self.raw_record(record)
        self.assertEqual(
            stored["state"],
            "EXPIRED"
        )
        self.assertEqual(
            stored["approved_at"],
            self.base + 1000
        )
        self.assertEqual(
            self.read_guard()[0],
            self.base + 1000
        )
    def test_v1_consumed_history_preserved(self):
        with self.clock(self.base):
            record = self.issue()
            self.assertTrue(
                self.approve(record)
            )
            self.assertTrue(
                self.consume(record)
            )
        before = self.raw_record(record)
        self.downgrade_fixture_to_v1()
        self.migrate_fixture()
        self.assertEqual(
            self.raw_record(record),
            before
        )
        self.assertEqual(
            self.read_guard()[0],
            self.base
        )
    # ======================================
    # GROUP 2 - CLOCK PERSISTENCE
    # ======================================
    def test_clock_creation_updates_watermark(self):
        with self.clock(self.base):
            self.issue()
        self.assertEqual(
            self.read_guard(),
            (self.base, 0)
        )
    def test_clock_query_advances_watermark(self):
        with self.clock(self.base):
            record = self.issue()
        with self.clock(self.base + 5000):
            self.assertEqual(
                self.status(record),
                "PENDING"
            )
        self.assertEqual(
            self.read_guard()[0],
            self.base + 5000
        )
    def test_clock_watermark_survives_restart(self):
        with self.clock(self.base):
            self.issue()
        self.manager = (
            self.auth.RecoveryAuthorizationManager()
        )
        self.assertEqual(
            self.read_guard(),
            (self.base, 0)
        )
    def test_clock_equal_timestamp_is_valid(self):
        with self.clock(self.base):
            record = self.issue()
            self.assertTrue(
                self.approve(record)
            )
            self.assertTrue(
                self.consume(record)
            )
        self.assertEqual(
            self.read_guard(),
            (self.base, 0)
        )
    def test_clock_duplicate_denial_commits_observation(self):
        with self.clock(self.base):
            self.issue()
        with self.clock(self.base + 1000):
            with self.assertRaisesRegex(
                RuntimeError,
                "active_authorization_exists"
            ):
                self.issue()
        self.assertEqual(
            self.read_guard()[0],
            self.base + 1000
        )
    # ======================================
    # GROUP 3 - ROLLBACK DETECTION
    # ======================================
    def test_rollback_after_read_only_observation(self):
        with self.clock(self.base):
            record = self.issue()
        with self.clock(self.base + 5000):
            self.assertEqual(
                self.status(record),
                "PENDING"
            )
        # This timestamp is later than creation,
        # but earlier than the last observation.
        with self.clock(self.base + 2000):
            self.assertFalse(
                self.approve(record)
            )
        self.assertEqual(
            self.raw_record(record)["state"],
            "EXPIRED"
        )
        self.assertEqual(
            self.read_guard()[0],
            self.base + 5000
        )
    def test_rollback_creation_denial_is_persistent(self):
        with self.clock(self.base):
            record = self.issue()
        with self.clock(self.base - 1):
            with self.assertRaisesRegex(
                RuntimeError,
                "system_clock_rollback"
            ):
                self.issue()
        self.assertEqual(
            self.raw_record(record)["state"],
            "EXPIRED"
        )
        self.assertEqual(
            self.read_guard(),
            (self.base, 1)
        )
    def test_rollback_blocks_new_authorization_until_catchup(self):
        with self.clock(self.base):
            first = self.issue()
        with self.clock(self.base - 1000):
            with self.assertRaisesRegex(
                RuntimeError,
                "system_clock_rollback"
            ):
                self.issue()
        with self.clock(self.base - 1):
            with self.assertRaisesRegex(
                RuntimeError,
                "system_clock_rollback"
            ):
                self.issue()
        with self.clock(self.base):
            second = self.issue()
        self.assertNotEqual(
            first["authorization_id"],
            second["authorization_id"]
        )
        self.assertEqual(
            self.raw_record(first)["state"],
            "EXPIRED"
        )
        self.assertEqual(
            self.raw_record(second)["state"],
            "PENDING"
        )
    def test_rollback_after_approval_blocks_consumption(self):
        with self.clock(self.base):
            record = self.issue()
            self.assertTrue(
                self.approve(record)
            )
        with self.clock(self.base + 5000):
            self.assertEqual(
                self.status(record),
                "APPROVED"
            )
        with self.clock(self.base + 1000):
            self.assertFalse(
                self.consume(record)
            )
        with self.clock(self.base + 6000):
            self.assertFalse(
                self.consume(record)
            )
            self.assertEqual(
                self.status(record),
                "EXPIRED"
            )
    def test_rollback_preserves_monotonic_updated_at(self):
        with self.clock(self.base):
            record = self.issue()
        with self.clock(self.base + 5000):
            self.status(record)
        with self.clock(self.base + 1000):
            self.status(record)
        stored = self.raw_record(record)
        self.assertEqual(
            stored["state"],
            "EXPIRED"
        )
        self.assertGreaterEqual(
            stored["updated_at"],
            self.base + 5000
        )
        self.assertEqual(
            self.read_guard()[0],
            self.base + 5000
        )
    # ======================================
    # GROUP 4 - CONCURRENT MANAGERS
    # ======================================
    def test_concurrent_single_authorization_creation(self):
        barrier = Barrier(4, timeout=15)
        def worker():
            manager = (
                self.auth.RecoveryAuthorizationManager()
            )
            barrier.wait()
            try:
                manager.create_authorization(
                    self.plan
                )
                return True
            except RuntimeError as error:
                if str(error) != (
                    "active_authorization_exists"
                ):
                    raise
                return False
        with self.clock(self.base):
            with ThreadPoolExecutor(
                max_workers=4
            ) as pool:
                results = list(
                    pool.map(
                        lambda _: worker(),
                        range(4)
                    )
                )
        self.assertEqual(
            results.count(True),
            1
        )
        self.assertEqual(
            self.read_guard(),
            (self.base, 0)
        )
    def test_concurrent_single_consumption(self):
        with self.clock(self.base):
            record = self.issue()
            self.assertTrue(
                self.approve(record)
            )
        barrier = Barrier(4, timeout=15)
        def worker():
            manager = (
                self.auth.RecoveryAuthorizationManager()
            )
            barrier.wait()
            return self.consume(
                record,
                manager=manager
            )
        with self.clock(self.base + 1000):
            with ThreadPoolExecutor(
                max_workers=4
            ) as pool:
                results = list(
                    pool.map(
                        lambda _: worker(),
                        range(4)
                    )
                )
        self.assertEqual(
            results.count(True),
            1
        )
        self.assertEqual(
            self.raw_record(record)["state"],
            "CONSUMED"
        )
    def test_concurrent_rollback_invalidates_authorization(self):
        with self.clock(self.base):
            record = self.issue()
            self.assertTrue(
                self.approve(record)
            )
        barrier = Barrier(4, timeout=15)
        def worker():
            manager = (
                self.auth.RecoveryAuthorizationManager()
            )
            barrier.wait()
            return self.consume(
                record,
                manager=manager
            )
        with self.clock(self.base - 1):
            with ThreadPoolExecutor(
                max_workers=4
            ) as pool:
                results = list(
                    pool.map(
                        lambda _: worker(),
                        range(4)
                    )
                )
        self.assertEqual(
            results,
            [False] * 4
        )
        self.assertEqual(
            self.raw_record(record)["state"],
            "EXPIRED"
        )
        self.assertEqual(
            self.read_guard(),
            (self.base, 4)
        )
    def test_concurrent_sweep_counts_expiration_once(self):
        with self.clock(self.base):
            record = self.issue(ttl=30)
        barrier = Barrier(4, timeout=15)
        def worker():
            manager = (
                self.auth.RecoveryAuthorizationManager()
            )
            barrier.wait()
            return manager.expire_authorizations()
        with self.clock(self.base + 30000):
            with ThreadPoolExecutor(
                max_workers=4
            ) as pool:
                results = list(
                    pool.map(
                        lambda _: worker(),
                        range(4)
                    )
                )
        self.assertEqual(
            sum(results),
            1
        )
        self.assertEqual(
            self.raw_record(record)["state"],
            "EXPIRED"
        )
    # ======================================
    # GROUP 5 - DATABASE INTEGRITY
    # ======================================
    def test_missing_guard_row_denies_consumption(self):
        with self.clock(self.base):
            record = self.issue()
            self.assertTrue(
                self.approve(record)
            )
        with closing(
            sqlite3.connect(str(self.database))
        ) as connection:
            with connection:
                connection.execute(
                    "DELETE FROM recovery_clock_guard"
                )
        with self.clock(self.base + 1000):
            self.assertFalse(
                self.consume(record)
            )
        self.assertEqual(
            self.raw_record(record)["state"],
            "APPROVED"
        )
        with self.assertRaisesRegex(
            RuntimeError,
            "invalid_clock_guard"
        ):
            self.auth.RecoveryAuthorizationManager()
    def test_missing_guard_table_denies_consumption(self):
        with self.clock(self.base):
            record = self.issue()
            self.assertTrue(
                self.approve(record)
            )
        with closing(
            sqlite3.connect(str(self.database))
        ) as connection:
            with connection:
                connection.execute(
                    "DROP TABLE recovery_clock_guard"
                )
        with self.clock(self.base + 1000):
            self.assertFalse(
                self.consume(record)
            )
        self.assertEqual(
            self.raw_record(record)["state"],
            "APPROVED"
        )
    def test_unsupported_schema_denies_consumption(self):
        with self.clock(self.base):
            record = self.issue()
            self.assertTrue(
                self.approve(record)
            )
        with closing(
            sqlite3.connect(str(self.database))
        ) as connection:
            with connection:
                connection.execute(
                    "PRAGMA user_version = 999"
                )
        with self.clock(self.base + 1000):
            self.assertFalse(
                self.consume(record)
            )
        with self.assertRaisesRegex(
            RuntimeError,
            "unsupported_authorization_schema"
        ):
            self.auth.RecoveryAuthorizationManager()
    def test_invalid_clock_values_fail_closed(self):
        with self.clock(self.base):
            record = self.issue()
            self.assertTrue(
                self.approve(record)
            )
        before = self.read_guard()
        for value in (
            -1,
            True,
            None,
            "invalid",
            1.5,
            9223372036854775808,
        ):
            with self.subTest(value=value):
                with self.clock(value):
                    self.assertFalse(
                        self.consume(record)
                    )
        self.assertEqual(
            self.read_guard(),
            before
        )
        self.assertEqual(
            self.raw_record(record)["state"],
            "APPROVED"
        )
    # ======================================
    # GROUP 6 - EXPIRATION COUNTERS
    # ======================================
    def test_empty_sweep_excludes_clock_updates(self):
        with self.clock(self.base):
            self.assertEqual(
                self.manager.expire_authorizations(),
                0
            )
        self.assertEqual(
            self.read_guard()[0],
            self.base
        )
        with self.clock(self.base + 1000):
            self.assertEqual(
                self.manager.expire_authorizations(),
                0
            )
        self.assertEqual(
            self.read_guard()[0],
            self.base + 1000
        )
    def test_rollback_sweep_counts_only_expired_records(self):
        with self.clock(self.base):
            record = self.issue()
        with self.clock(self.base - 1):
            self.assertEqual(
                self.manager.expire_authorizations(),
                1
            )
            self.assertEqual(
                self.manager.expire_authorizations(),
                0
            )
        self.assertEqual(
            self.raw_record(record)["state"],
            "EXPIRED"
        )
        self.assertEqual(
            self.read_guard(),
            (self.base, 2)
        )
if __name__ == "__main__":
    unittest.main()
