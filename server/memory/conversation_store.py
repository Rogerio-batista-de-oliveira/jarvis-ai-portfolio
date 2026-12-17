import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class ConversationStore:
    def __init__(self):
        server_dir = Path(__file__).resolve().parent.parent
        data_dir = server_dir / "data"
        data_dir.mkdir(exist_ok=True)

        self.database_path = data_dir / "jarvis_memory.db"

        self._initialize_database()

    def _connect(self):
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize_database(self):
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS app_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            connection.commit()

    def get_conversation_id(self) -> str | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT value
                FROM app_state
                WHERE key = ?
                """,
                ("conversation_id",),
            ).fetchone()

        if row is None:
            return None

        conversation_id = row["value"].strip()

        if not conversation_id:
            return None

        return conversation_id

    def save_conversation_id(
        self,
        conversation_id: str,
    ) -> None:
        clean_id = conversation_id.strip()

        if not clean_id:
            raise ValueError(
                "conversation_id não pode estar vazio."
            )

        now = datetime.now(timezone.utc).isoformat()

        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO app_state (
                    key,
                    value,
                    updated_at
                )
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at
                """,
                (
                    "conversation_id",
                    clean_id,
                    now,
                ),
            )
            connection.commit()

    def clear_conversation_id(self) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                """
                DELETE FROM app_state
                WHERE key = ?
                """,
                ("conversation_id",),
            )
            connection.commit()

        return cursor.rowcount > 0