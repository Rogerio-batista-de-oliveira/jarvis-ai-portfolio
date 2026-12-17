from memory.memory_store import MemoryStore


class MemoryTools:
    def __init__(self, memory_store: MemoryStore):
        self.memory_store = memory_store

    def save(
        self,
        content: str,
        category: str = "general",
    ) -> dict:
        memory_id = self.memory_store.add_memory(
            content=content,
            category=category,
        )

        return {
            "success": True,
            "action": "memory_save",
            "memory_id": memory_id,
            "content": content,
            "category": category,
        }

    def search(
        self,
        query: str,
        limit: int = 10,
    ) -> dict:
        memories = self.memory_store.search_memories(
            query=query,
            limit=limit,
        )

        return {
            "success": True,
            "action": "memory_search",
            "query": query,
            "memories": memories,
        }

    def update(
        self,
        memory_id: int,
        content: str,
        category: str | None = None,
    ) -> dict:
        updated = self.memory_store.update_memory(
            memory_id=memory_id,
            content=content,
            category=category,
        )

        return {
            "success": updated,
            "action": "memory_update",
            "memory_id": memory_id,
            "content": content,
            "category": category,
        }

    def delete(
        self,
        memory_id: int,
    ) -> dict:
        deleted = self.memory_store.delete_memory(
            memory_id=memory_id,
        )

        return {
            "success": deleted,
            "action": "memory_delete",
            "memory_id": memory_id,
        }