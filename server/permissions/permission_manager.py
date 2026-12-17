import json
import sqlite3
from contextlib import closing
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from security.tool_policy import CONFIRMATION_TOOLS

_GENERIC_PERMISSION_TOOLS = tuple(sorted(CONFIRMATION_TOOLS))

if len(_GENERIC_PERMISSION_TOOLS) != 8:
    raise RuntimeError('invalid_generic_permission_policy')



@dataclass
class PendingAction:
    action_id: str
    tool_name: str
    arguments: dict[str, Any]
    description: str
    created_at: str



class PendingActionConflictError(RuntimeError):
    """An unresolved protected action already exists."""
    def __init__(self, action_id: str):
        self.action_id = action_id
        super().__init__(
            "An unresolved protected action already exists."
        )
class PermissionManager:
    def __init__(self):
        server_dir = Path(__file__).resolve().parent.parent
        data_dir = server_dir / "data"
        data_dir.mkdir(exist_ok=True)

        self.database_path = data_dir / "jarvis_memory.db"
        self._initialize_database()
        self._recover_interrupted_actions()

    def _connect(self):
        connection = sqlite3.connect(
            self.database_path,
            timeout=10.0,
        )
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize_database(self):
        with closing(self._connect()) as connection, connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS pending_actions (
                    action_id TEXT PRIMARY KEY,
                    tool_name TEXT NOT NULL,
                    arguments TEXT NOT NULL,
                    description TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """)

            columns = {row["name"] for row in connection.execute("""
                    PRAGMA table_info(pending_actions)
                    """).fetchall()}

            if "status" not in columns:
                connection.execute("""
                    ALTER TABLE pending_actions
                    ADD COLUMN status TEXT NOT NULL
                    DEFAULT 'pending'
                    """)

            if "claimed_at" not in columns:
                connection.execute("""
                    ALTER TABLE pending_actions
                    ADD COLUMN claimed_at TEXT
                    """)

            connection.commit()

    def _recover_interrupted_actions(self) -> int:
        """
        Any action still marked 'executing' during process startup is
        ambiguous: the external effect may already have happened.

        Fail closed. Never retry it automatically.
        """
        connection = self._connect()

        try:
            connection.execute("BEGIN IMMEDIATE")

            cursor = connection.execute("""
                UPDATE pending_actions
                SET status = 'interrupted'
                WHERE status = 'executing'
                """)

            connection.commit()
            return cursor.rowcount

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

    def requires_confirmation(
        self,
        tool_name: str,
    ) -> bool:
        protected_tools = {
            "memory_delete",
            "create_file",
            "edit_file",
            "create_directory",
            "move_path",
            "delete_path",
            "restore_path",
            "restore_original_path",
        }

        return tool_name in protected_tools

    def has_pending_actions(self) -> bool:
        with closing(self._connect()) as connection, connection:
            row = connection.execute("""
                SELECT 1
                FROM pending_actions
                WHERE status IN (
                    'pending',
                    'executing',
                    'interrupted'
                )
                LIMIT 1
                """).fetchone()

        return row is not None

    def get_first_pending_action(
        self,
    ) -> PendingAction | None:
        with closing(self._connect()) as connection, connection:
            row = connection.execute("""
                SELECT
                    action_id,
                    tool_name,
                    arguments,
                    description,
                    created_at
                FROM pending_actions
                WHERE status = 'pending'
                ORDER BY created_at ASC
                LIMIT 1
                """).fetchone()

        if row is None:
            return None

        return self._row_to_action(row)

    def find_matching_pending_action(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> PendingAction | None:
        arguments_json = self._serialize_arguments(arguments)

        with closing(self._connect()) as connection, connection:
            row = connection.execute(
                """
                SELECT
                    action_id,
                    tool_name,
                    arguments,
                    description,
                    created_at
                FROM pending_actions
                WHERE tool_name = ?
                  AND arguments = ?
                  AND status = 'pending'
                ORDER BY created_at ASC
                LIMIT 1
                """,
                (
                    tool_name,
                    arguments_json,
                ),
            ).fetchone()

        if row is None:
            return None

        return self._row_to_action(row)

    def create_pending_action(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        description: str,
    ) -> PendingAction:
        arguments_json = self._serialize_arguments(arguments)

        action_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).isoformat()

        connection = self._connect()

        try:
            connection.execute("BEGIN IMMEDIATE")

            existing_row = connection.execute("""
                SELECT
                    action_id,
                    tool_name,
                    arguments,
                    description,
                    created_at
                FROM pending_actions
                WHERE status IN (
                    'pending',
                    'executing',
                    'interrupted'
                )
                ORDER BY created_at ASC
                LIMIT 1
                """).fetchone()

            if existing_row is not None:
                raise PendingActionConflictError(
                    existing_row["action_id"]
                )

            connection.execute(
                """
                INSERT INTO pending_actions (
                    action_id,
                    tool_name,
                    arguments,
                    description,
                    created_at,
                    status,
                    claimed_at
                )
                VALUES (?, ?, ?, ?, ?, 'pending', NULL)
                """,
                (
                    action_id,
                    tool_name,
                    arguments_json,
                    description,
                    created_at,
                ),
            )

            connection.commit()

            return PendingAction(
                action_id=action_id,
                tool_name=tool_name,
                arguments=arguments,
                description=description,
                created_at=created_at,
            )

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

    def get_pending_action(
        self,
        action_id: str,
        *,
        exclude_recovery: bool = False,
    ) -> PendingAction | None:
        self._validate_recovery_filter(exclude_recovery)

        with closing(self._connect()) as connection, connection:
            row = connection.execute("\n                SELECT\n                    action_id,\n                    tool_name,\n                    arguments,\n                    description,\n                    created_at\n                FROM pending_actions\n                WHERE action_id = ?\n                  AND status = 'pending'\n AND (? = 0 OR tool_name COLLATE BINARY IN (?, ?, ?, ?, ?, ?, ?, ?))\n", (action_id, int(exclude_recovery), *_GENERIC_PERMISSION_TOOLS,)).fetchone()

        if row is None:
            return None

        return self._row_to_action(row)

    def get_action_status(
        self,
        action_id: str,
        *,
        exclude_recovery: bool = False,
    ) -> str | None:
        self._validate_recovery_filter(exclude_recovery)
        with closing(self._connect()) as connection, connection:
            row = connection.execute(
                '\n                SELECT status\n                FROM pending_actions\n                WHERE action_id = ?\n                  AND (? = 0 OR tool_name COLLATE BINARY IN (?, ?, ?, ?, ?, ?, ?, ?))\n                ',
                (
                    action_id,
                    int(exclude_recovery), *_GENERIC_PERMISSION_TOOLS,
                ),
            ).fetchone()
        if row is None:
            return None
        return str(row["status"])

    def get_first_executing_action(
        self,
    ) -> PendingAction | None:
        with closing(self._connect()) as connection, connection:
            row = connection.execute("""
                SELECT
                    action_id,
                    tool_name,
                    arguments,
                    description,
                    created_at
                FROM pending_actions
                WHERE status = 'executing'
                ORDER BY created_at ASC
                LIMIT 1
                """).fetchone()

        if row is None:
            return None

        return self._row_to_action(row)

    def get_first_interrupted_action(
        self,
    ) -> PendingAction | None:
        with closing(self._connect()) as connection, connection:
            row = connection.execute("""
                SELECT
                    action_id,
                    tool_name,
                    arguments,
                    description,
                    created_at
                FROM pending_actions
                WHERE status = 'interrupted'
                ORDER BY created_at ASC
                LIMIT 1
                """).fetchone()

        if row is None:
            return None

        return self._row_to_action(row)

    def claim_action(
        self,
        action_id: str,
        *,
        exclude_recovery: bool = False,
    ) -> PendingAction | None:
        self._validate_recovery_filter(exclude_recovery)

        connection = self._connect()

        try:
            connection.execute("BEGIN IMMEDIATE")

            row = connection.execute("\n                SELECT\n                    action_id,\n                    tool_name,\n                    arguments,\n                    description,\n                    created_at\n                FROM pending_actions\n                WHERE action_id = ?\n                  AND status = 'pending'\n AND (? = 0 OR tool_name COLLATE BINARY IN (?, ?, ?, ?, ?, ?, ?, ?))\n", (action_id, int(exclude_recovery), *_GENERIC_PERMISSION_TOOLS,)).fetchone()

            if row is None:
                connection.rollback()
                return None

            claimed_at = datetime.now(timezone.utc).isoformat()

            cursor = connection.execute("\n                UPDATE pending_actions\n                SET status = 'executing',\n                    claimed_at = ?\n                WHERE action_id = ?\n                  AND status = 'pending'\n AND (? = 0 OR tool_name COLLATE BINARY IN (?, ?, ?, ?, ?, ?, ?, ?))\n", (claimed_at, action_id, int(exclude_recovery), *_GENERIC_PERMISSION_TOOLS,))

            if cursor.rowcount != 1:
                connection.rollback()
                return None

            connection.commit()
            return self._row_to_action(row)

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

    def mark_action_interrupted(
        self,
        action_id: str,
    ) -> bool:
        """
        Mark an executing action as interrupted when its
        external execution outcome cannot be determined.
        Never retry an ambiguous action automatically.
        """
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                """
                UPDATE pending_actions
                SET status = 'interrupted'
                WHERE action_id = ?
                  AND status = 'executing'
                """,
                (action_id,),
            )
            connection.commit()
            return cursor.rowcount == 1
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
    def release_action(
        self,
        action_id: str,
    ) -> bool:
        connection = self._connect()

        try:
            connection.execute("BEGIN IMMEDIATE")

            cursor = connection.execute(
                """
                UPDATE pending_actions
                SET status = 'pending',
                    claimed_at = NULL
                WHERE action_id = ?
                  AND status = 'executing'
                """,
                (action_id,),
            )

            connection.commit()
            return cursor.rowcount > 0

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

    def complete_action(
        self,
        action_id: str,
    ) -> bool:
        connection = self._connect()

        try:
            connection.execute("BEGIN IMMEDIATE")

            cursor = connection.execute(
                """
                DELETE FROM pending_actions
                WHERE action_id = ?
                  AND status = 'executing'
                """,
                (action_id,),
            )

            connection.commit()
            return cursor.rowcount > 0

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

    def cancel_action(
        self,
        action_id: str,
        *,
        exclude_recovery: bool = False,
    ) -> bool:
        self._validate_recovery_filter(exclude_recovery)

        connection = self._connect()

        try:
            connection.execute("BEGIN IMMEDIATE")

            cursor = connection.execute("\n                DELETE FROM pending_actions\n                WHERE action_id = ?\n                  AND status = 'pending'\n AND (? = 0 OR tool_name COLLATE BINARY IN (?, ?, ?, ?, ?, ?, ?, ?))\n", (action_id, int(exclude_recovery), *_GENERIC_PERMISSION_TOOLS,))

            connection.commit()
            return cursor.rowcount > 0

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

    def discard_interrupted_action(
        self,
        action_id: str,
        *,
        exclude_recovery: bool = False,
    ) -> bool:
        """
        Removes an interrupted authorization record without executing
        its tool. This is the safe resolution for an ambiguous action.
        """
        self._validate_recovery_filter(exclude_recovery)

        connection = self._connect()

        try:
            connection.execute("BEGIN IMMEDIATE")

            cursor = connection.execute("\n                DELETE FROM pending_actions\n                WHERE action_id = ?\n                  AND status = 'interrupted'\n AND (? = 0 OR tool_name COLLATE BINARY IN (?, ?, ?, ?, ?, ?, ?, ?))\n", (action_id, int(exclude_recovery), *_GENERIC_PERMISSION_TOOLS,))

            connection.commit()
            return cursor.rowcount > 0

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

    def list_pending_actions(self, *, exclude_recovery: bool = False) -> list[dict]:
        self._validate_recovery_filter(exclude_recovery)

        with closing(self._connect()) as connection, connection:
            rows = connection.execute("\n                SELECT\n                    action_id,\n                    tool_name,\n                    arguments,\n                    description,\n                    created_at\n                FROM pending_actions\n                WHERE status = 'pending'\n                \n AND (? = 0 OR tool_name COLLATE BINARY IN (?, ?, ?, ?, ?, ?, ?, ?))\n ORDER BY created_at ASC\n                ", (int(exclude_recovery), *_GENERIC_PERMISSION_TOOLS,)).fetchall()

        actions = []

        for row in rows:
            action = self._row_to_action(row)

            actions.append(
                {
                    "action_id": action.action_id,
                    "tool_name": action.tool_name,
                    "arguments": action.arguments,
                    "description": action.description,
                    "created_at": action.created_at,
                }
            )

        return actions

    def list_interrupted_actions(self, *, exclude_recovery: bool = False) -> list[dict]:
        self._validate_recovery_filter(exclude_recovery)

        with closing(self._connect()) as connection, connection:
            rows = connection.execute("\n                SELECT\n                    action_id,\n                    tool_name,\n                    arguments,\n                    description,\n                    created_at,\n                    claimed_at\n                FROM pending_actions\n                WHERE status = 'interrupted'\n                \n AND (? = 0 OR tool_name COLLATE BINARY IN (?, ?, ?, ?, ?, ?, ?, ?))\n ORDER BY created_at ASC\n                ", (int(exclude_recovery), *_GENERIC_PERMISSION_TOOLS,)).fetchall()

        return [
            {
                "action_id": row["action_id"],
                "tool_name": row["tool_name"],
                "arguments": self._deserialize_arguments(row["arguments"]),
                "description": row["description"],
                "created_at": row["created_at"],
                "claimed_at": row["claimed_at"],
                "status": "interrupted",
            }
            for row in rows
        ]

    def _serialize_arguments(
        self,
        arguments: dict[str, Any],
    ) -> str:
        return json.dumps(
            arguments,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )

    def _deserialize_arguments(
        self,
        value: str,
    ) -> dict[str, Any]:
        try:
            arguments = json.loads(value)

            if isinstance(arguments, dict):
                return arguments

        except (
            json.JSONDecodeError,
            TypeError,
        ):
            pass

        return {}

    def _row_to_action(
        self,
        row: sqlite3.Row,
    ) -> PendingAction:
        return PendingAction(
            action_id=row["action_id"],
            tool_name=row["tool_name"],
            arguments=self._deserialize_arguments(row["arguments"]),
            description=row["description"],
            created_at=row["created_at"],
        )

    @staticmethod
    def _validate_recovery_filter(
        exclude_recovery: bool,
    ) -> None:
        """Reject ambiguous permission filter values."""
        if type(exclude_recovery) is not bool:
            raise TypeError(
                "invalid_recovery_filter"
            )
