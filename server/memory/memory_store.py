import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class MemoryStore:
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
                CREATE TABLE IF NOT EXISTS memories (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    category TEXT NOT NULL,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

            connection.commit()

    def add_memory(
        self,
        content: str,
        category: str = "general",
    ) -> int:
        clean_content = content.strip()
        clean_category = category.strip() or "general"

        if not clean_content:
            raise ValueError("A memória não pode estar vazia.")

        now = datetime.now(timezone.utc).isoformat()

        with self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO memories (
                    category,
                    content,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    clean_category,
                    clean_content,
                    now,
                    now,
                ),
            )

            connection.commit()

            return int(cursor.lastrowid)

    def get_memories(
        self,
        limit: int = 20,
    ) -> list[dict]:
        safe_limit = max(1, min(limit, 100))

        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT
                    id,
                    category,
                    content,
                    created_at,
                    updated_at
                FROM memories
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()

        return [dict(row) for row in rows]

    def search_memories(
        self,
        query: str,
        limit: int = 20,
    ) -> list[dict]:
        clean_query = query.strip()

        if not clean_query:
            return self.get_memories(limit=limit)

        safe_limit = max(1, min(limit, 100))
        search_pattern = f"%{clean_query}%"

        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT
                    id,
                    category,
                    content,
                    created_at,
                    updated_at
                FROM memories
                WHERE content LIKE ?
                   OR category LIKE ?
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (
                    search_pattern,
                    search_pattern,
                    safe_limit,
                ),
            ).fetchall()

        return [dict(row) for row in rows]

    def update_memory(
        self,
        memory_id: int,
        content: str,
        category: str | None = None,
    ) -> bool:
        clean_content = content.strip()

        if not clean_content:
            raise ValueError("A memória não pode estar vazia.")

        now = datetime.now(timezone.utc).isoformat()

        with self._connect() as connection:
            if category is None:
                cursor = connection.execute(
                    """
                    UPDATE memories
                    SET content = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        clean_content,
                        now,
                        memory_id,
                    ),
                )
            else:
                clean_category = category.strip() or "general"

                cursor = connection.execute(
                    """
                    UPDATE memories
                    SET content = ?,
                        category = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        clean_content,
                        clean_category,
                        now,
                        memory_id,
                    ),
                )

            connection.commit()

            return cursor.rowcount > 0

    def delete_memory(
        self,
        memory_id: int,
    ) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                """
                DELETE FROM memories
                WHERE id = ?
                """,
                (memory_id,),
            )

            connection.commit()

            return cursor.rowcount > 0