"""Internal persistent recovery authorization storage.
This module is a trusted-backend component.
Approval must only be invoked after authenticated,
explicit user confirmation.
Never expose approval or consumption directly
as AI-callable tools.
No database is opened during module import.
"""
import copy
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from system_tools import file_system as fs
from system_tools import transaction_journal as journal
from system_tools import recovery_planner as planner
AUTHORIZATION_VERSION = 2
DEFAULT_TTL_SECONDS = 300
MIN_TTL_SECONDS = 30
MAX_TTL_SECONDS = 900
DATABASE_FILENAME = "recovery_authorizations.sqlite3"
STATES = frozenset({
    "PENDING",
    "APPROVED",
    "CANCELLED",
    "EXPIRED",
    "CONSUMED",
})
TERMINAL_STATES = frozenset({
    "CANCELLED",
    "EXPIRED",
    "CONSUMED",
})
def _database_path() -> Path:
    return (
        journal._journal_root().parent
        / DATABASE_FILENAME
    )
def _valid_hex(value, length: int) -> bool:
    return (
        type(value) is str
        and len(value) == length
        and re.fullmatch(
            r"[0-9a-f]+",
            value
        ) is not None
    )
def _now() -> int:
    return time.time_ns() // 1_000_000
def _validate_ttl(ttl_seconds: int) -> None:
    if (
        type(ttl_seconds) is not int
        or not MIN_TTL_SECONDS
        <= ttl_seconds
        <= MAX_TTL_SECONDS
    ):
        raise ValueError(
            "invalid_authorization_ttl"
        )
def _validate_database_storage() -> Path:
    path = _database_path()
    journal._validate_storage_path(
        path.parent
    )
    journal._validate_storage_path(path)
    if path.exists() and not path.is_file():
        raise RuntimeError(
            "invalid_authorization_database"
        )
    for suffix in (
        "-journal",
        "-wal",
        "-shm",
    ):
        sidecar = path.with_name(
            path.name + suffix
        )
        journal._validate_storage_path(
            sidecar
        )
        if (
            sidecar.exists()
            and not sidecar.is_file()
        ):
            raise RuntimeError(
                "invalid_database_sidecar"
            )
    return path
def _require_fresh_plan(plan: dict) -> dict:
    submitted = copy.deepcopy(plan)
    if not planner.verify_plan_integrity(
        submitted
    ):
        raise ValueError(
            "invalid_plan_integrity"
        )
    if submitted.get("actionable") is not True:
        raise ValueError(
            "plan_not_actionable"
        )
    checked = planner.revalidate_recovery_plan(
        submitted
    )
    if not all(
        checked.get(field) is True
        for field in (
            "success",
            "valid",
            "fresh",
            "actionable",
        )
    ):
        raise RuntimeError(
            "plan_revalidation_failed"
        )
    if not _valid_hex(
        submitted.get("plan_id"),
        64
    ):
        raise ValueError(
            "invalid_plan_identifier"
        )
    if not _valid_hex(
        submitted.get("transaction_id"),
        32
    ):
        raise ValueError(
            "invalid_transaction_identifier"
        )
    return submitted
class RecoveryAuthorizationManager:
    def __init__(self):
        self._initialize_database()
    def _connect(self):
        path = _validate_database_storage()
        connection = sqlite3.connect(
            str(path),
            timeout=5.0,
            isolation_level=None
        )
        try:
            connection.row_factory = sqlite3.Row
            connection.execute(
                "PRAGMA busy_timeout = 5000"
            )
            connection.execute(
                "PRAGMA synchronous = FULL"
            )
            connection.execute(
                "PRAGMA trusted_schema = OFF"
            )
            connection.execute(
                "PRAGMA foreign_keys = ON"
            )
            return connection
        except BaseException:
            connection.close()
            raise
    @contextmanager
    def _transaction(self):
        connection = self._connect()
        try:
            connection.execute(
                "BEGIN IMMEDIATE"
            )
            yield connection
            connection.execute("COMMIT")
        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        finally:
            connection.close()
    def _initialize_database(self):
        path = _validate_database_storage()
        path.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        _validate_database_storage()
        with self._transaction() as connection:
            version = connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
            if version not in (0, 1, 2):
                raise RuntimeError(
                    "unsupported_authorization_schema"
                )
            if version == 0:
                connection.execute("""
                    CREATE TABLE recovery_authorizations (
                        authorization_id TEXT
                            PRIMARY KEY NOT NULL,
                        plan_id TEXT NOT NULL,
                        transaction_id TEXT NOT NULL,
                        state TEXT NOT NULL CHECK (
                            state IN (
                                'PENDING',
                                'APPROVED',
                                'CANCELLED',
                                'EXPIRED',
                                'CONSUMED'
                            )
                        ),
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL,
                        approved_at INTEGER,
                        consumed_at INTEGER,
                        CHECK (
                            expires_at > created_at
                        ),
                        CHECK (
                            updated_at >= created_at
                        ),
                        CHECK (
                            state NOT IN (
                                'APPROVED',
                                'CONSUMED'
                            )
                            OR approved_at IS NOT NULL
                        ),
                        CHECK (
                            state != 'CONSUMED'
                            OR consumed_at IS NOT NULL
                        )
                    )
                """)
                connection.execute("""
                    CREATE UNIQUE INDEX
                    recovery_one_active_transaction
                    ON recovery_authorizations (
                        transaction_id
                    )
                    WHERE state IN (
                        'PENDING',
                        'APPROVED'
                    )
                """)
            if version in (0, 1):
                connection.execute("""
                    CREATE TABLE recovery_clock_guard (
                        singleton INTEGER PRIMARY KEY
                            CHECK (singleton = 1),
                        max_observed_at INTEGER NOT NULL
                            CHECK (
                                typeof(max_observed_at)
                                    = 'integer'
                                AND max_observed_at >= 0
                            ),
                        rollback_count INTEGER NOT NULL
                            DEFAULT 0
                            CHECK (
                                typeof(rollback_count)
                                    = 'integer'
                                AND rollback_count >= 0
                            )
                    )
                """)
                historical = connection.execute("""
                    SELECT MAX(
                        MAX(
                            created_at,
                            updated_at,
                            COALESCE(approved_at, 0),
                            COALESCE(consumed_at, 0)
                        )
                    )
                    FROM recovery_authorizations
                """).fetchone()[0]
                if historical is None:
                    historical = 0
                if (
                    type(historical) is not int
                    or historical < 0
                ):
                    raise RuntimeError(
                        "invalid_historical_timestamp"
                    )
                connection.execute("""
                    INSERT INTO recovery_clock_guard (
                        singleton,
                        max_observed_at,
                        rollback_count
                    )
                    VALUES (1, ?, 0)
                """, (historical,))
                connection.execute("""
                    UPDATE recovery_authorizations
                    SET state = 'EXPIRED'
                    WHERE state IN (
                        'PENDING',
                        'APPROVED'
                    )
                """)
                connection.execute(
                    "PRAGMA user_version = 2"
                )
            rows = connection.execute("""
                SELECT
                    singleton,
                    max_observed_at,
                    rollback_count
                FROM recovery_clock_guard
            """).fetchall()
            if len(rows) != 1:
                raise RuntimeError(
                    "invalid_clock_guard"
                )
            row = rows[0]
            if (
                row["singleton"] != 1
                or type(row["max_observed_at"]) is not int
                or row["max_observed_at"] < 0
                or type(row["rollback_count"]) is not int
                or row["rollback_count"] < 0
            ):
                raise RuntimeError(
                    "invalid_clock_guard"
                )


    def _observe_clock(self, connection, now):
        if (
            type(now) is not int
            or now < 0
            or now > 9223372036854775807
        ):
            raise RuntimeError(
                "invalid_system_clock"
            )
        version = connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0]
        if version != 2:
            raise RuntimeError(
                "unsupported_authorization_schema"
            )
        rows = connection.execute("""
            SELECT
                singleton,
                max_observed_at,
                rollback_count
            FROM recovery_clock_guard
        """).fetchall()
        if len(rows) != 1:
            raise RuntimeError(
                "invalid_clock_guard"
            )
        row = rows[0]
        maximum = row["max_observed_at"]
        count = row["rollback_count"]
        if (
            row["singleton"] != 1
            or type(maximum) is not int
            or maximum < 0
            or type(count) is not int
            or count < 0
        ):
            raise RuntimeError(
                "invalid_clock_guard"
            )
        if now < maximum:
            cursor = connection.execute("""
                UPDATE recovery_clock_guard
                SET rollback_count = CASE
                    WHEN rollback_count <
                        9223372036854775807
                    THEN rollback_count + 1
                    ELSE rollback_count
                END
                WHERE singleton = 1
            """)
            if cursor.rowcount != 1:
                raise RuntimeError(
                    "clock_guard_update_failed"
                )
            connection.execute("""
                UPDATE recovery_authorizations
                SET state = 'EXPIRED',
                    updated_at = MAX(
                        updated_at,
                        created_at,
                        ?
                    )
                WHERE state IN (
                    'PENDING',
                    'APPROVED'
                )
            """, (maximum,))
            return False
        cursor = connection.execute("""
            UPDATE recovery_clock_guard
            SET max_observed_at = ?
            WHERE singleton = 1
        """, (now,))
        if cursor.rowcount != 1:
            raise RuntimeError(
                "clock_guard_update_failed"
            )
        return True
    def _expire(self, connection, now):
        clock_valid = self._observe_clock(
            connection,
            now
        )
        connection.execute("""
            UPDATE recovery_authorizations
            SET state = 'EXPIRED',
                updated_at = MAX(
                    updated_at,
                    created_at,
                    ?
                )
            WHERE state IN (
                'PENDING',
                'APPROVED'
            )
            AND (
                expires_at <= ?
                OR created_at > ?
                OR updated_at > ?
            )
        """, (
            now,
            now,
            now,
            now,
        ))
        return clock_valid
    def _get_record(
        self,
        connection,
        authorization_id
    ):
        row = connection.execute("""
            SELECT *
            FROM recovery_authorizations
            WHERE authorization_id = ?
        """, (
            authorization_id,
        )).fetchone()
        return dict(row) if row else None
    @fs._synchronized_quarantine
    def create_authorization(
        self,
        plan: dict,
        ttl_seconds: int = DEFAULT_TTL_SECONDS
    ) -> dict:
        _validate_ttl(ttl_seconds)
        submitted = _require_fresh_plan(plan)
        identifier = secrets.token_hex(32)
        result = None
        denial = None
        with self._transaction() as connection:
            now = _now()
            clock_valid = self._expire(
                connection,
                now
            )
            if not clock_valid:
                denial = "system_clock_rollback"
            elif now > (
                9223372036854775807
                - ttl_seconds * 1000
            ):
                denial = "invalid_expiration_timestamp"
            else:
                existing = connection.execute("""
                    SELECT authorization_id
                    FROM recovery_authorizations
                    WHERE transaction_id = ?
                    AND state IN (
                        'PENDING',
                        'APPROVED'
                    )
                """, (
                    submitted["transaction_id"],
                )).fetchone()
                if existing is not None:
                    denial = "active_authorization_exists"
                else:
                    connection.execute("""
                        INSERT INTO recovery_authorizations (
                            authorization_id,
                            plan_id,
                            transaction_id,
                            state,
                            created_at,
                            expires_at,
                            updated_at
                        )
                        VALUES (
                            ?, ?, ?, 'PENDING',
                            ?, ?, ?
                        )
                    """, (
                        identifier,
                        submitted["plan_id"],
                        submitted["transaction_id"],
                        now,
                        now + ttl_seconds * 1000,
                        now,
                    ))
                    result = self._get_record(
                        connection,
                        identifier
                    )
                    if result is None:
                        raise RuntimeError(
                            "authorization_creation_failed"
                        )
        # Denials are raised only after COMMIT.
        # Clock observations and expirations survive.
        if denial is not None:
            raise RuntimeError(denial)
        if result is None:
            raise RuntimeError(
                "authorization_creation_failed"
            )
        return result
    @fs._synchronized_quarantine
    def approve_authorization(
        self,
        authorization_id: str,
        plan: dict
    ) -> bool:
        """Trusted UI/backend approval only."""
        if not _valid_hex(
            authorization_id,
            64
        ):
            return False
        try:
            submitted = _require_fresh_plan(
                plan
            )
            with self._transaction() as connection:
                now = _now()
                self._expire(
                    connection,
                    now
                )
                cursor = connection.execute("""
                    UPDATE recovery_authorizations
                    SET state = 'APPROVED',
                        approved_at = ?,
                        updated_at = ?
                    WHERE authorization_id = ?
                    AND plan_id = ?
                    AND transaction_id = ?
                    AND state = 'PENDING'
                    AND expires_at > ?
                    AND created_at <= ?
                    AND updated_at <= ?
                """, (
                    now,
                    now,
                    authorization_id,
                    submitted["plan_id"],
                    submitted["transaction_id"],
                    now,
                    now,
                    now,
                ))
                approved = cursor.rowcount == 1
            return approved
        except Exception:
            return False
    def cancel_authorization(
        self,
        authorization_id: str
    ) -> bool:
        if not _valid_hex(
            authorization_id,
            64
        ):
            return False
        try:
            with self._transaction() as connection:
                now = _now()
                self._expire(
                    connection,
                    now
                )
                cursor = connection.execute("""
                    UPDATE recovery_authorizations
                    SET state = 'CANCELLED',
                        updated_at = ?
                    WHERE authorization_id = ?
                    AND state IN (
                        'PENDING',
                        'APPROVED'
                    )
                """, (
                    now,
                    authorization_id,
                ))
                cancelled = cursor.rowcount == 1
            return cancelled
        except Exception:
            return False
    def consume_authorization(
        self,
        authorization_id: str,
        plan_id: str,
        transaction_id: str
    ) -> bool:
        """Atomic, single-use Executor callback.
        Returns True only after a successful commit.
        Never renews a consumed authorization.
        """
        if not _valid_hex(
            authorization_id,
            64
        ):
            return False
        if not _valid_hex(
            plan_id,
            64
        ):
            return False
        if not _valid_hex(
            transaction_id,
            32
        ):
            return False
        try:
            with self._transaction() as connection:
                now = _now()
                self._expire(
                    connection,
                    now
                )
                cursor = connection.execute("""
                    UPDATE recovery_authorizations
                    SET state = 'CONSUMED',
                        consumed_at = ?,
                        updated_at = ?
                    WHERE authorization_id = ?
                    AND plan_id = ?
                    AND transaction_id = ?
                    AND state = 'APPROVED'
                    AND approved_at IS NOT NULL
                    AND approved_at >= created_at
                    AND approved_at <= ?
                    AND expires_at > ?
                    AND created_at <= ?
                    AND updated_at <= ?
                """, (
                    now,
                    now,
                    authorization_id,
                    plan_id,
                    transaction_id,
                    now,
                    now,
                    now,
                    now,
                ))
                consumed = cursor.rowcount == 1
            return consumed
        except Exception:
            return False
    def get_authorization(
        self,
        authorization_id: str
    ) -> dict | None:
        if not _valid_hex(
            authorization_id,
            64
        ):
            return None
        with self._transaction() as connection:
            self._expire(
                connection,
                _now()
            )
            result = self._get_record(
                connection,
                authorization_id
            )
        return result
    def expire_authorizations(self) -> int:
        with self._transaction() as connection:
            before = connection.execute("""
                SELECT COUNT(*)
                FROM recovery_authorizations
                WHERE state IN (
                    'PENDING',
                    'APPROVED'
                )
            """).fetchone()[0]
            self._expire(
                connection,
                _now()
            )
            after = connection.execute("""
                SELECT COUNT(*)
                FROM recovery_authorizations
                WHERE state IN (
                    'PENDING',
                    'APPROVED'
                )
            """).fetchone()[0]
            count = before - after
            if count < 0:
                raise RuntimeError(
                    "invalid_expiration_count"
                )
        return count

    @fs._synchronized_quarantine
    def revoke_authorization(
        self,
        authorization_id: str,
        plan_id: str,
        transaction_id: str,
    ) -> bool:
        """Trusted backend revocation of an exact authorization.
        Never executes recovery or deletes authorization history.
        A successful result requires a committed cancellation.
        Terminal authorizations cannot be revoked again.
        """
        if not _valid_hex(
            authorization_id,
            64,
        ):
            return False
        if not _valid_hex(
            plan_id,
            64,
        ):
            return False
        if not _valid_hex(
            transaction_id,
            32,
        ):
            return False
        try:
            with self._transaction() as connection:
                now = _now()
                clock_valid = self._expire(
                    connection,
                    now,
                )
                revoked = False
                if clock_valid:
                    cursor = connection.execute("""
                        UPDATE recovery_authorizations
                        SET state = 'CANCELLED',
                            updated_at = MAX(
                                updated_at,
                                created_at,
                                ?
                            )
                        WHERE authorization_id
                            COLLATE BINARY = ?
                        AND plan_id
                            COLLATE BINARY = ?
                        AND transaction_id
                            COLLATE BINARY = ?
                        AND state IN (
                            'PENDING',
                            'APPROVED'
                        )
                        AND expires_at > ?
                        AND created_at <= ?
                        AND updated_at <= ?
                        AND consumed_at IS NULL
                    """, (
                        now,
                        authorization_id,
                        plan_id,
                        transaction_id,
                        now,
                        now,
                        now,
                    ))
                    if cursor.rowcount not in (0, 1):
                        raise RuntimeError(
                            "invalid_revocation_count"
                        )
                    revoked = cursor.rowcount == 1
                    if revoked:
                        record = self._get_record(
                            connection,
                            authorization_id,
                        )
                        if (
                            type(record) is not dict
                            or record.get("state")
                                != "CANCELLED"
                            or record.get("authorization_id")
                                != authorization_id
                            or record.get("plan_id")
                                != plan_id
                            or record.get("transaction_id")
                                != transaction_id
                            or record.get("consumed_at")
                                is not None
                        ):
                            raise RuntimeError(
                                "revocation_verification_failed"
                            )
            return revoked
        except Exception:
            return False

