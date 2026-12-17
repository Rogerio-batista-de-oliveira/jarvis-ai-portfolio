
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from pathlib import Path
import test_quarantine as fixture
class ConcurrencyTests(unittest.TestCase):
    setUp = fixture.QuarantineTests.setUp
    def assert_success(self, result):
        self.assertTrue(
            result.get("success"),
            result
        )
    def assert_one_success(self, results):
        successes = [
            result
            for result in results
            if result.get("success")
        ]
        self.assertEqual(
            len(successes),
            1,
            results
        )
        return successes[0]
    def make_document(self, name="document.txt"):
        path = self.workspace / name
        path.write_bytes(b"Original content")
        return path
    def run_parallel(self, operations):
        barrier = threading.Barrier(
            len(operations),
            timeout=10
        )
        def execute(operation):
            barrier.wait()
            return operation()
        with ThreadPoolExecutor(
            max_workers=len(operations)
        ) as executor:
            futures = [
                executor.submit(execute, operation)
                for operation in operations
            ]
            return [
                future.result(timeout=20)
                for future in futures
            ]
    def quarantine_document(self):
        original = self.make_document()
        result = self.fs.delete_path(str(original))
        self.assert_success(result)
        return (
            original,
            Path(result["quarantine_path"])
        )
    # ==============================================
    # CONCURRENT CREATION
    # ==============================================
    def test_concurrent_same_file_creation(self):
        target = self.workspace / "shared.txt"
        results = self.run_parallel([
            lambda: self.fs.create_file(
                str(target),
                "Content A"
            ),
            lambda: self.fs.create_file(
                str(target),
                "Content B"
            )
        ])
        self.assert_one_success(results)
        self.assertIn(
            target.read_bytes(),
            (b"Content A", b"Content B")
        )
        self.assertEqual(
            target.stat().st_nlink,
            1
        )
    def test_concurrent_distinct_file_creation(self):
        targets = [
            self.workspace / f"document_{index}.txt"
            for index in range(8)
        ]
        results = self.run_parallel([
            lambda path=path: self.fs.create_file(
                str(path),
                path.name
            )
            for path in targets
        ])
        for result in results:
            self.assert_success(result)
        for path in targets:
            self.assertEqual(
                path.read_text(encoding="utf-8"),
                path.name
            )
        self.assertEqual(
            list(self.workspace.rglob(".jarvis-*.tmp")),
            []
        )
    # ==============================================
    # CONCURRENT EDITING
    # ==============================================
    def test_concurrent_editing(self):
        target = self.make_document()
        backup = target.with_name(
            target.name + ".jarvis.bak"
        )
        results = self.run_parallel([
            lambda: self.fs.edit_file(
                str(target),
                "Version A"
            ),
            lambda: self.fs.edit_file(
                str(target),
                "Version B"
            )
        ])
        self.assert_one_success(results)
        self.assertIn(
            target.read_bytes(),
            (b"Version A", b"Version B")
        )
        self.assertEqual(
            backup.read_bytes(),
            b"Original content"
        )
    # ==============================================
    # CONCURRENT DIRECTORY CREATION
    # ==============================================
    def test_concurrent_directory_creation(self):
        target = self.workspace / "shared_directory"
        results = self.run_parallel([
            lambda: self.fs.create_directory(
                str(target)
            ),
            lambda: self.fs.create_directory(
                str(target)
            )
        ])
        self.assert_one_success(results)
        self.assertTrue(target.is_dir())
    # ==============================================
    # CONCURRENT QUARANTINE OPERATIONS
    # ==============================================
    def test_concurrent_same_file_deletion(self):
        target = self.make_document()
        results = self.run_parallel([
            lambda: self.fs.delete_path(str(target)),
            lambda: self.fs.delete_path(str(target))
        ])
        successful = self.assert_one_success(results)
        self.assertFalse(target.exists())
        item = Path(
            successful["quarantine_path"]
        )
        self.assertEqual(
            item.read_bytes(),
            b"Original content"
        )
        metadata = self.fs._load_quarantine_metadata()
        self.assertEqual(len(metadata), 1)
        self.assertIn(item.name, metadata)
    def test_concurrent_distinct_file_deletion(self):
        targets = [
            self.make_document(f"file_{index}.txt")
            for index in range(8)
        ]
        results = self.run_parallel([
            lambda path=path: self.fs.delete_path(
                str(path)
            )
            for path in targets
        ])
        metadata = self.fs._load_quarantine_metadata()
        self.assertEqual(len(metadata), len(targets))
        for target, result in zip(targets, results):
            self.assert_success(result)
            self.assertFalse(target.exists())
            item = Path(result["quarantine_path"])
            self.assertEqual(
                item.read_bytes(),
                b"Original content"
            )
            self.assertEqual(
                metadata[item.name]["original_path"],
                str(target)
            )
    def test_concurrent_original_restoration(self):
        original, item = self.quarantine_document()
        results = self.run_parallel([
            lambda: self.fs.restore_original_path(
                str(item)
            ),
            lambda: self.fs.restore_original_path(
                str(item)
            )
        ])
        self.assert_one_success(results)
        self.assertFalse(item.exists())
        self.assertEqual(
            original.read_bytes(),
            b"Original content"
        )
        self.assertEqual(
            self.fs._load_quarantine_metadata(),
            {}
        )
    # ==============================================
    # CONCURRENT MOVEMENT
    # ==============================================
    def test_concurrent_movement(self):
        source = self.make_document()
        destination_a = self.workspace / "a.txt"
        destination_b = self.workspace / "b.txt"
        results = self.run_parallel([
            lambda: self.fs.move_path(
                str(source),
                str(destination_a)
            ),
            lambda: self.fs.move_path(
                str(source),
                str(destination_b)
            )
        ])
        self.assert_one_success(results)
        self.assertFalse(source.exists())
        destinations = [
            path
            for path in (
                destination_a,
                destination_b
            )
            if path.exists()
        ]
        self.assertEqual(len(destinations), 1)
        self.assertEqual(
            destinations[0].read_bytes(),
            b"Original content"
        )
    def test_concurrent_move_and_delete(self):
        source = self.make_document()
        destination = self.workspace / "moved.txt"
        results = self.run_parallel([
            lambda: self.fs.move_path(
                str(source),
                str(destination)
            ),
            lambda: self.fs.delete_path(
                str(source)
            )
        ])
        successful = self.assert_one_success(results)
        self.assertFalse(source.exists())
        metadata = self.fs._load_quarantine_metadata()
        if results[0].get("success"):
            self.assertEqual(
                destination.read_bytes(),
                b"Original content"
            )
            self.assertEqual(metadata, {})
        else:
            self.assertFalse(destination.exists())
            item = Path(
                successful["quarantine_path"]
            )
            self.assertEqual(
                item.read_bytes(),
                b"Original content"
            )
            self.assertEqual(len(metadata), 1)
            self.assertIn(item.name, metadata)
    # ==============================================
    # LOCK BEHAVIOR
    # ==============================================
    def test_reentrant_lock(self):
        original, item = self.quarantine_document()
        lock = self.fs._QUARANTINE_METADATA_LOCK
        def restore_with_lock():
            with lock:
                return self.fs.restore_original_path(
                    str(item)
                )
        with ThreadPoolExecutor(
            max_workers=1
        ) as executor:
            result = executor.submit(
                restore_with_lock
            ).result(timeout=10)
        self.assert_success(result)
        self.assertEqual(
            original.read_bytes(),
            b"Original content"
        )
    def test_lock_released_after_exception(self):
        def failing_operation():
            raise RuntimeError(
                "Synthetic transaction failure"
            )
        protected_operation = (
            self.fs._synchronized_quarantine(
                failing_operation
            )
        )
        with self.assertRaises(RuntimeError):
            protected_operation()
        target = self.workspace / "after_failure.txt"
        with ThreadPoolExecutor(
            max_workers=1
        ) as executor:
            result = executor.submit(
                self.fs.create_file,
                str(target),
                "Recovered"
            ).result(timeout=10)
        self.assert_success(result)
        self.assertEqual(
            target.read_bytes(),
            b"Recovered"
        )
    def test_query_waits_for_transaction(self):
        original = self.make_document()
        transaction_entered = threading.Event()
        release_transaction = threading.Event()
        query_attempted = threading.Event()
        query_entered = threading.Event()
        real_save = self.fs._save_quarantine_metadata
        real_inspect = self.fs._inspect_visible_entry
        def paused_save(metadata):
            transaction_entered.set()
            if not release_transaction.wait(10):
                raise RuntimeError(
                    "Transaction test timeout"
                )
            return real_save(metadata)
        def observed_inspection(path):
            query_entered.set()
            return real_inspect(path)
        def query():
            query_attempted.set()
            return self.fs.path_exists(str(original))
        with patch.object(
            self.fs,
            "_save_quarantine_metadata",
            side_effect=paused_save
        ), patch.object(
            self.fs,
            "_inspect_visible_entry",
            side_effect=observed_inspection
        ):
            with ThreadPoolExecutor(
                max_workers=2
            ) as executor:
                deletion = executor.submit(
                    self.fs.delete_path,
                    str(original)
                )
                try:
                    self.assertTrue(
                        transaction_entered.wait(5)
                    )
                    consultation = executor.submit(query)
                    self.assertTrue(
                        query_attempted.wait(5)
                    )
                    self.assertFalse(
                        query_entered.wait(0.25),
                        "Query entered during transaction"
                    )
                    self.assertFalse(
                        consultation.done(),
                        "Query completed during transaction"
                    )
                finally:
                    release_transaction.set()
                self.assert_success(
                    deletion.result(timeout=10)
                )
                result = consultation.result(
                    timeout=10
                )
                self.assert_success(result)
                self.assertFalse(result.get("exists"))
                self.assertTrue(query_entered.is_set())
        self.assertFalse(original.exists())
if __name__ == "__main__":
    unittest.main()
