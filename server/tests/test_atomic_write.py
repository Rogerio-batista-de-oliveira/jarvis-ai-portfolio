
import os
import unittest
from pathlib import Path
from unittest.mock import patch
import test_quarantine as fixture
class AtomicWriteTests(unittest.TestCase):
    setUp = fixture.QuarantineTests.setUp
    def assert_success(self, result):
        self.assertTrue(result.get("success"), result)
    def assert_rejected(self, result):
        self.assertFalse(result.get("success"), result)
    def assert_no_temporary_files(self):
        self.assertEqual(
            list(self.workspace.rglob(".jarvis-*.tmp")),
            []
        )
    def make_document(self):
        path = self.workspace / "document.txt"
        path.write_bytes(b"Original")
        return path
    def backup_path(self, path):
        return path.with_name(path.name + ".jarvis.bak")
    def test_partial_write_failure(self):
        destination = self.workspace / "new.txt"
        real_open = Path.open
        class FailingWriter:
            def __init__(self, file):
                self.file = file
            def __enter__(self):
                self.file.__enter__()
                return self
            def __exit__(self, *args):
                return self.file.__exit__(*args)
            def write(self, content):
                self.file.write(content[:3])
                raise OSError("simulated_write_failure")
        def failing_open(path, *args, **kwargs):
            file = real_open(path, *args, **kwargs)
            if path.name.startswith(".jarvis-"):
                return FailingWriter(file)
            return file
        with patch.object(
            Path, "open", new=failing_open
        ):
            result = self.fs.create_file(
                str(destination), "New content"
            )
        self.assert_rejected(result)
        self.assertFalse(destination.exists())
        self.assert_no_temporary_files()
    def test_create_fsync_failure(self):
        destination = self.workspace / "new.txt"
        with patch(
            "os.fsync",
            side_effect=OSError("simulated_fsync_failure")
        ):
            result = self.fs.create_file(
                str(destination), "New content"
            )
        self.assert_rejected(result)
        self.assertFalse(destination.exists())
        self.assert_no_temporary_files()
    def test_create_link_failure(self):
        destination = self.workspace / "new.txt"
        with patch(
            "os.link",
            side_effect=OSError("simulated_link_failure")
        ):
            result = self.fs.create_file(
                str(destination), "New content"
            )
        self.assert_rejected(result)
        self.assertFalse(destination.exists())
        self.assert_no_temporary_files()
    def test_backup_creation_failure(self):
        path = self.make_document()
        with patch(
            "os.link",
            side_effect=OSError("simulated_backup_failure")
        ):
            result = self.fs.edit_file(
                str(path), "Updated"
            )
        self.assert_rejected(result)
        self.assertEqual(path.read_bytes(), b"Original")
        self.assertFalse(self.backup_path(path).exists())
        self.assert_no_temporary_files()
    def test_edit_fsync_failure(self):
        path = self.make_document()
        real_fsync = os.fsync
        calls = []
        def failing_fsync(fd):
            calls.append(fd)
            if len(calls) == 2:
                raise OSError("simulated_edit_fsync_failure")
            return real_fsync(fd)
        with patch(
            "os.fsync",
            side_effect=failing_fsync
        ):
            result = self.fs.edit_file(
                str(path), "Updated"
            )
        self.assert_rejected(result)
        self.assertEqual(len(calls), 2)
        self.assertEqual(path.read_bytes(), b"Original")
        self.assertEqual(
            self.backup_path(path).read_bytes(),
            b"Original"
        )
        self.assert_no_temporary_files()
    def test_replace_failure(self):
        path = self.make_document()
        with patch(
            "os.replace",
            side_effect=OSError("simulated_replace_failure")
        ):
            result = self.fs.edit_file(
                str(path), "Updated"
            )
        self.assert_rejected(result)
        self.assertEqual(path.read_bytes(), b"Original")
        self.assertEqual(
            self.backup_path(path).read_bytes(),
            b"Original"
        )
        self.assert_no_temporary_files()
    def test_concurrent_content_change(self):
        path = self.make_document()
        real_fsync = os.fsync
        calls = []
        def changing_fsync(fd):
            result = real_fsync(fd)
            calls.append(fd)
            if len(calls) == 2:
                path.write_bytes(b"External change")
            return result
        with patch(
            "os.fsync",
            side_effect=changing_fsync
        ):
            result = self.fs.edit_file(
                str(path), "Updated"
            )
        self.assert_rejected(result)
        self.assertEqual(result["error"], "file_changed")
        self.assertEqual(
            path.read_bytes(), b"External change"
        )
        self.assertEqual(
            self.backup_path(path).read_bytes(),
            b"Original"
        )
        self.assert_no_temporary_files()
    def test_concurrent_destination_creation(self):
        destination = self.workspace / "new.txt"
        real_link = os.link
        def competing_link(source, target, *args, **kwargs):
            destination.write_bytes(b"Protected")
            return real_link(
                source, target, *args, **kwargs
            )
        with patch(
            "os.link",
            side_effect=competing_link
        ):
            result = self.fs.create_file(
                str(destination), "Updated"
            )
        self.assert_rejected(result)
        self.assertEqual(
            destination.read_bytes(), b"Protected"
        )
        self.assert_no_temporary_files()
    def test_unicode_creation(self):
        destination = self.workspace / "unicode.txt"
        content = (
            "Ol\u00e1, Espa\u00f1a, "
            "\u65e5\u672c\u8a9e, \U0001f680\n"
        )
        result = self.fs.create_file(
            str(destination), content
        )
        self.assert_success(result)
        self.assertEqual(
            destination.read_bytes(),
            content.encode("utf-8")
        )
        self.assertEqual(
            result["bytes_written"],
            len(content.encode("utf-8"))
        )
        self.assert_no_temporary_files()
    def test_unicode_edit(self):
        path = self.make_document()
        content = "Atualiza\u00e7\u00e3o \U0001f680\n"
        result = self.fs.edit_file(
            str(path), content
        )
        self.assert_success(result)
        self.assertEqual(
            path.read_bytes(),
            content.encode("utf-8")
        )
        self.assertEqual(
            self.backup_path(path).read_bytes(),
            b"Original"
        )
        self.assert_no_temporary_files()
    def test_final_link_count(self):
        path = self.workspace / "new.txt"
        self.assert_success(
            self.fs.create_file(str(path), "Original")
        )
        self.assertEqual(path.stat().st_nlink, 1)
        self.assert_success(
            self.fs.edit_file(str(path), "Updated")
        )
        self.assertEqual(path.stat().st_nlink, 1)
        self.assertEqual(
            self.backup_path(path).stat().st_nlink,
            1
        )
        self.assert_no_temporary_files()
    def test_metadata_fsync_failure(self):
        previous = {"synthetic": {"version": 1}}
        updated = {"synthetic": {"version": 2}}
        self.fs._save_quarantine_metadata(previous)
        metadata_path = (
            self.fs._get_quarantine_metadata_path()
        )
        original_bytes = metadata_path.read_bytes()
        with patch(
            "os.fsync",
            side_effect=OSError("simulated_metadata_failure")
        ):
            with self.assertRaises(OSError):
                self.fs._save_quarantine_metadata(updated)
        self.assertEqual(
            metadata_path.read_bytes(),
            original_bytes
        )
        self.assertEqual(
            self.fs._load_quarantine_metadata(),
            previous
        )
        self.assertEqual(
            list(metadata_path.parent.glob(
                metadata_path.name + ".*.tmp"
            )),
            []
        )
if __name__ == "__main__":
    unittest.main()
