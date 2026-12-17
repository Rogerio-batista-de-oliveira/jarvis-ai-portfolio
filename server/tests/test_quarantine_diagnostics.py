
import os
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch
import test_quarantine as fixture
class QuarantineDiagnosticTests(unittest.TestCase):
    setUp = fixture.QuarantineTests.setUp
    make_hardlink = fixture.QuarantineTests.make_hardlink
    make_symlink = fixture.QuarantineTests.make_symlink
    # ==============================================
    # HELPERS
    # ==============================================
    def metadata_path(self):
        return self.fs._get_quarantine_metadata_path()
    def quarantine_root(self):
        root = self.metadata_path().parent / "quarantine"
        root.mkdir(parents=True, exist_ok=True)
        return root
    def make_document(self, name="document.txt"):
        path = self.workspace / name
        path.write_bytes(b"Synthetic content")
        return path
    def quarantine_document(self, name="document.txt"):
        original = self.make_document(name)
        result = self.fs.delete_path(str(original))
        self.assertTrue(result.get("success"), result)
        item = Path(result["quarantine_path"])
        self.assertTrue(item.is_file())
        return original, item
    def diagnose(self, limit=100):
        result = self.fs.diagnose_quarantine(limit)
        self.assertIsInstance(result, dict)
        self.assertEqual(
            result.get("tool_name"),
            "diagnose_quarantine"
        )
        self.assertTrue(result.get("read_only"), result)
        return result
    def assert_issue(self, result, code, count=1):
        self.assertEqual(
            result["counts"].get(code, 0),
            count,
            result
        )
    def assert_consistent(self, result):
        self.assertTrue(result["success"], result)
        self.assertTrue(result["complete"], result)
        self.assertTrue(result["consistent"], result)
        self.assertEqual(result["error_count"], 0)
    def update_metadata(self, item, **changes):
        metadata = self.fs._load_quarantine_metadata()
        self.assertIn(item.name, metadata)
        metadata[item.name].update(changes)
        self.fs._save_quarantine_metadata(metadata)
    # ==============================================
    # 1. NORMAL OPERATION
    # ==============================================
    def test_empty_storage(self):
        result = self.diagnose()
        self.assert_consistent(result)
        self.assertEqual(result["metadata_count"], 0)
        self.assertEqual(result["physical_count"], 0)
        self.assertEqual(result["issue_count"], 0)
    def test_empty_quarantine_directory(self):
        self.quarantine_root()
        result = self.diagnose()
        self.assert_consistent(result)
        self.assertEqual(result["physical_count"], 0)
    def test_normal_file(self):
        self.quarantine_document()
        result = self.diagnose()
        self.assert_consistent(result)
        self.assertEqual(result["metadata_count"], 1)
        self.assertEqual(result["physical_count"], 1)
        self.assertEqual(result["issue_count"], 0)
    def test_normal_directory(self):
        directory = self.workspace / "documents"
        directory.mkdir()
        (directory / "child.txt").write_text(
            "Synthetic child",
            encoding="utf-8"
        )
        result = self.fs.delete_path(str(directory))
        self.assertTrue(result.get("success"), result)
        diagnostic = self.diagnose()
        self.assert_consistent(diagnostic)
        self.assertEqual(diagnostic["metadata_count"], 1)
        self.assertEqual(diagnostic["physical_count"], 1)
    def test_multiple_valid_items(self):
        for index in range(5):
            self.quarantine_document(
                f"document_{index}.txt"
            )
        result = self.diagnose()
        self.assert_consistent(result)
        self.assertEqual(result["metadata_count"], 5)
        self.assertEqual(result["physical_count"], 5)
    # ==============================================
    # 2. METADATA INCONSISTENCIES
    # ==============================================
    def test_orphaned_item(self):
        item = self.quarantine_root() / "orphan.txt"
        item.write_bytes(b"Orphan content")
        result = self.diagnose()
        self.assertTrue(result["complete"])
        self.assertFalse(result["consistent"])
        self.assert_issue(result, "orphaned_item")
        self.assertTrue(item.exists())
    def test_missing_item(self):
        original, item = self.quarantine_document()
        item.unlink()
        result = self.diagnose()
        self.assertTrue(result["complete"])
        self.assertFalse(result["consistent"])
        self.assert_issue(result, "missing_item")
        self.assertEqual(result["physical_count"], 0)
        self.assertEqual(result["metadata_count"], 1)
    def test_missing_quarantine_root(self):
        original, item = self.quarantine_document()
        root = item.parent
        item.unlink()
        root.rmdir()
        result = self.diagnose()
        self.assertTrue(result["complete"])
        self.assertFalse(result["consistent"])
        self.assert_issue(result, "missing_item")
    def test_type_mismatch(self):
        original, item = self.quarantine_document()
        self.update_metadata(
            item,
            type="directory"
        )
        result = self.diagnose()
        self.assertFalse(result["consistent"])
        self.assert_issue(result, "type_mismatch")
    def test_invalid_record(self):
        original, item = self.quarantine_document()
        self.update_metadata(
            item,
            type="invalid"
        )
        result = self.diagnose()
        self.assertTrue(result["complete"])
        self.assertFalse(result["consistent"])
        self.assert_issue(result, "invalid_record")
        self.assertEqual(
            result["counts"].get("orphaned_item", 0),
            0
        )
    def test_corrupted_metadata(self):
        self.quarantine_document()
        self.metadata_path().write_bytes(
            b"{invalid json"
        )
        result = self.diagnose()
        self.assertFalse(result["success"])
        self.assertFalse(result["complete"])
        self.assertIsNone(result["consistent"])
        self.assert_issue(
            result,
            "metadata_unreadable"
        )
        self.assertEqual(
            result["counts"].get("orphaned_item", 0),
            0
        )
    # ==============================================
    # 3. FILE SECURITY
    # ==============================================
    def test_symbolic_link(self):
        external = self.external / "protected.txt"
        external.write_bytes(b"Protected")
        link = self.quarantine_root() / "symbolic.txt"
        self.make_symlink(
            external,
            link,
            directory=False
        )
        result = self.diagnose()
        self.assertFalse(result["consistent"])
        self.assert_issue(result, "unsafe_item")
        self.assertEqual(
            external.read_bytes(),
            b"Protected"
        )
    def test_broken_symbolic_link(self):
        missing = self.external / "missing.txt"
        link = self.quarantine_root() / "broken.txt"
        self.make_symlink(
            missing,
            link,
            directory=False
        )
        result = self.diagnose()
        self.assert_issue(result, "unsafe_item")
        self.assertFalse(result["consistent"])
    def test_hardlink(self):
        external = self.external / "protected.txt"
        external.write_bytes(b"Protected")
        link = self.quarantine_root() / "hardlink.txt"
        self.make_hardlink(external, link)
        result = self.diagnose()
        self.assert_issue(
            result,
            "unsafe_hardlink"
        )
        self.assertFalse(result["consistent"])
        self.assertEqual(
            external.read_bytes(),
            b"Protected"
        )
    def test_windows_junction(self):
        if os.name != "nt":
            self.skipTest("Windows required")
        target = self.external / "protected_directory"
        target.mkdir()
        (target / "protected.txt").write_bytes(
            b"Protected"
        )
        junction = self.quarantine_root() / "junction"
        command = subprocess.run(
            [
                "cmd.exe",
                "/d",
                "/c",
                "mklink",
                "/J",
                str(junction),
                str(target)
            ],
            capture_output=True,
            timeout=15
        )
        if command.returncode != 0:
            self.skipTest("Junction unavailable")
        self.addCleanup(
            lambda: (
                os.rmdir(junction)
                if junction.is_junction()
                else None
            )
        )
        result = self.diagnose()
        self.assert_issue(result, "unsafe_item")
        self.assertFalse(result["consistent"])
        self.assertEqual(
            (target / "protected.txt").read_bytes(),
            b"Protected"
        )
    def test_unsafe_quarantine_root(self):
        root = self.quarantine_root()
        root.rmdir()
        target = self.external / "protected_directory"
        target.mkdir()
        self.make_symlink(
            target,
            root,
            directory=True
        )
        result = self.diagnose()
        self.assertFalse(result["complete"])
        self.assertIsNone(result["consistent"])
        self.assert_issue(
            result,
            "unsafe_quarantine_root"
        )
    # ==============================================
    # 4. WARNINGS AND TEMPORARY FILES
    # ==============================================
    def test_restore_conflict(self):
        original, item = self.quarantine_document()
        original.write_bytes(b"New content")
        result = self.diagnose()
        self.assert_consistent(result)
        self.assert_issue(result, "restore_conflict")
        self.assertEqual(result["warning_count"], 1)
        self.assertEqual(
            original.read_bytes(),
            b"New content"
        )
        self.assertEqual(
            item.read_bytes(),
            b"Synthetic content"
        )
    def test_abandoned_temporary(self):
        metadata = self.metadata_path()
        metadata.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        temporary = metadata.with_name(
            metadata.name + "." + "a" * 32 + ".tmp"
        )
        temporary.write_bytes(b"Temporary content")
        result = self.diagnose()
        self.assert_consistent(result)
        self.assert_issue(
            result,
            "abandoned_temporary"
        )
        self.assertEqual(result["warning_count"], 1)
        self.assertTrue(temporary.exists())
    def test_unsafe_temporary(self):
        metadata = self.metadata_path()
        metadata.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        temporary = metadata.with_name(
            metadata.name + "." + "b" * 32 + ".tmp"
        )
        external = self.external / "protected.txt"
        external.write_bytes(b"Protected")
        self.make_hardlink(external, temporary)
        result = self.diagnose()
        self.assertFalse(result["consistent"])
        self.assert_issue(
            result,
            "unsafe_temporary"
        )
        self.assertEqual(
            external.read_bytes(),
            b"Protected"
        )
    # ==============================================
    # 5. LIMITS AND FAILURE HANDLING
    # ==============================================
    def test_invalid_limit(self):
        for value in (0, -1, 1001, True, None, "10"):
            with self.subTest(value=value):
                result = self.fs.diagnose_quarantine(
                    value
                )
                self.assertFalse(result["success"])
                self.assertEqual(
                    result["error"],
                    "invalid_limit"
                )
    def test_truncated_report(self):
        root = self.quarantine_root()
        for index in range(7):
            (root / f"orphan_{index}.txt").write_bytes(
                b"Orphan"
            )
        result = self.diagnose(limit=2)
        self.assertTrue(result["complete"])
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["issues"]), 2)
        self.assertEqual(result["issue_count"], 7)
        self.assert_issue(result, "orphaned_item", 7)
    def test_scan_failure(self):
        self.quarantine_document()
        root = self.quarantine_root()
        original_scandir = os.scandir
        def failing_scandir(path):
            if Path(path) == root:
                raise PermissionError("Synthetic failure")
            return original_scandir(path)
        with patch(
            "os.scandir",
            side_effect=failing_scandir
        ):
            result = self.diagnose()
        self.assertFalse(result["complete"])
        self.assertIsNone(result["consistent"])
        self.assert_issue(
            result,
            "quarantine_scan_failed"
        )
        self.assertEqual(
            result["counts"].get("missing_item", 0),
            0
        )
    def test_disappearing_item(self):
        original, item = self.quarantine_document()
        classify = self.fs._diagnostic_entry_type
        def disappearing(path):
            if path == item:
                raise FileNotFoundError(
                    "Synthetic disappearance"
                )
            return classify(path)
        with patch.object(
            self.fs,
            "_diagnostic_entry_type",
            side_effect=disappearing
        ):
            result = self.diagnose()
        self.assertFalse(result["complete"])
        self.assert_issue(
            result,
            "item_disappeared"
        )
        self.assertTrue(item.exists())
    # ==============================================
    # 6. READ-ONLY AND DATA INTEGRITY
    # ==============================================
    def test_data_integrity(self):
        original, item = self.quarantine_document()
        metadata = self.metadata_path()
        before_metadata = metadata.read_bytes()
        before_content = item.read_bytes()
        before_entries = sorted(
            path.name
            for path in item.parent.iterdir()
        )
        first = self.diagnose()
        second = self.diagnose()
        self.assertEqual(first, second)
        self.assertEqual(
            metadata.read_bytes(),
            before_metadata
        )
        self.assertEqual(
            item.read_bytes(),
            before_content
        )
        self.assertEqual(
            sorted(
                path.name
                for path in item.parent.iterdir()
            ),
            before_entries
        )
        self.assertFalse(original.exists())
    def test_no_mutating_operations(self):
        self.quarantine_document()
        from contextlib import ExitStack
        forbidden = (
            "write_bytes",
            "write_text",
            "rename",
            "replace",
            "unlink",
            "mkdir",
            "rmdir"
        )
        original_open = Path.open
        def read_only_open(path, mode="r", *args, **kwargs):
            if any(
                flag in mode
                for flag in ("w", "a", "x", "+")
            ):
                raise AssertionError(
                    "Unexpected writable open"
                )
            return original_open(
                path,
                mode,
                *args,
                **kwargs
            )
        with ExitStack() as stack:
            for method in forbidden:
                stack.enter_context(
                    patch.object(
                        Path,
                        method,
                        side_effect=AssertionError(
                            "Unexpected mutation: " + method
                        )
                    )
                )
            stack.enter_context(
                patch.object(
                    Path,
                    "open",
                    read_only_open
                )
            )
            result = self.diagnose()
        self.assert_consistent(result)
if __name__ == "__main__":
    unittest.main()
