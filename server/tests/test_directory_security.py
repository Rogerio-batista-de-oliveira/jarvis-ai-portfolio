
import os
import stat
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import test_quarantine as fixture
class DirectorySecurityTests(unittest.TestCase):
    setUp = fixture.QuarantineTests.setUp
    make_hardlink = fixture.QuarantineTests.make_hardlink
    make_symlink = fixture.QuarantineTests.make_symlink
    def make_document(self, name, directory=None):
        root = self.workspace if directory is None else directory
        path = root / name
        path.write_bytes(b"Synthetic content")
        return path
    def listing(self, limit=100):
        result = self.fs.list_directory(
            str(self.workspace), limit
        )
        self.assertTrue(result.get("success"), result)
        return result
    def names(self, limit=100):
        return [
            entry["name"]
            for entry in self.listing(limit)["entries"]
        ]
    def assert_hidden(self, path):
        self.assertNotIn(path.name, self.names())
    def assert_query_rejected(self, path):
        result = self.fs.path_exists(str(path))
        self.assertFalse(result.get("success"), result)
    def test_internal_symlink(self):
        document = self.make_document("normal.txt")
        link = self.workspace / "symbolic.txt"
        self.make_symlink(
            document, link, directory=False
        )
        self.assert_hidden(link)
        self.assertIn(document.name, self.names())
    def test_external_symlink(self):
        document = self.make_document(
            "external.txt", self.external
        )
        link = self.workspace / "external-link.txt"
        self.make_symlink(
            document, link, directory=False
        )
        self.assert_hidden(link)
        self.assert_query_rejected(link)
    def test_broken_symlink(self):
        missing = self.external / "missing.txt"
        link = self.workspace / "broken.txt"
        self.make_symlink(
            missing, link, directory=False
        )
        self.assert_hidden(link)
    def test_internal_hardlink(self):
        document = self.make_document("normal.txt")
        link = self.workspace / "hardlink.txt"
        self.make_hardlink(document, link)
        names = self.names()
        self.assertNotIn(link.name, names)
        self.assertNotIn(document.name, names)
    def test_external_hardlink(self):
        document = self.make_document(
            "external.txt", self.external
        )
        link = self.workspace / "hardlink.txt"
        self.make_hardlink(document, link)
        self.assert_hidden(link)
        self.assert_query_rejected(link)
        self.assertEqual(
            document.read_bytes(),
            b"Synthetic content"
        )
    @unittest.skipUnless(
        os.name == "nt", "Windows junction required"
    )
    def test_windows_junction(self):
        link = self.workspace / "junction"
        result = subprocess.run(
            [
                "cmd.exe", "/d", "/c", "mklink",
                "/J", str(link), str(self.external)
            ],
            capture_output=True,
            text=True,
            timeout=15
        )
        if result.returncode != 0:
            self.skipTest("Junction creation unavailable")
        self.addCleanup(
            lambda: link.rmdir() if link.is_junction() else None
        )
        self.assert_hidden(link)
        self.assert_query_rejected(link)
    def test_temporary_file_hidden(self):
        path = self.make_document(
            ".jarvis-synthetic.tmp"
        )
        self.assert_hidden(path)
    def test_backup_hidden(self):
        path = self.make_document(
            "document.txt.jarvis.bak"
        )
        self.assert_hidden(path)
    def test_uppercase_backup_hidden(self):
        path = self.make_document(
            "document.txt.JARVIS.BAK"
        )
        self.assert_hidden(path)
    def test_direct_backup_query(self):
        path = self.make_document(
            "document.txt.jarvis.bak"
        )
        self.assert_query_rejected(path)
    def test_direct_temporary_query(self):
        path = self.make_document(
            ".jarvis-synthetic.tmp"
        )
        self.assert_query_rejected(path)
    def test_reserved_directory(self):
        directory = self.workspace / "hidden.jarvis.bak"
        directory.mkdir()
        document = self.make_document(
            "normal.txt", directory
        )
        self.assert_hidden(directory)
        self.assert_query_rejected(directory)
        self.assert_query_rejected(document)
        result = self.fs.list_directory(str(directory))
        self.assertFalse(result.get("success"), result)
    def test_maximum_limit(self):
        for number in range(220):
            self.make_document(
                f"file-{number:03d}.txt"
            )
        result = self.listing(10000)
        self.assertEqual(result["limit"], 200)
        self.assertEqual(result["count"], 200)
        self.assertTrue(result["truncated"])
        self.assertEqual(
            result["entries"][0]["name"],
            "file-000.txt"
        )
        self.assertEqual(
            result["entries"][-1]["name"],
            "file-199.txt"
        )
    def test_minimum_limit(self):
        self.make_document("a.txt")
        self.make_document("b.txt")
        result = self.listing(0)
        self.assertEqual(result["limit"], 1)
        self.assertEqual(result["count"], 1)
        self.assertTrue(result["truncated"])
    def test_alphabetical_order(self):
        for name in (
            "Zulu.txt", "beta.txt",
            "Alpha.txt", "gamma.txt"
        ):
            self.make_document(name)
        self.assertEqual(
            self.names(),
            [
                "Alpha.txt",
                "beta.txt",
                "gamma.txt",
                "Zulu.txt"
            ]
        )
    def test_hidden_entries_not_counted(self):
        self.make_document("normal.txt")
        for number in range(10):
            self.make_document(
                f".jarvis-{number}.tmp"
            )
        result = self.listing(1)
        self.assertEqual(result["count"], 1)
        self.assertFalse(result["truncated"])
        self.assertEqual(
            result["entries"][0]["name"],
            "normal.txt"
        )
    def test_disappearing_entry(self):
        document = self.make_document("removed.txt")
        self.make_document("normal.txt")
        real_lstat = Path.lstat
        def disappearing_lstat(path, *args, **kwargs):
            if path == document:
                raise FileNotFoundError(
                    "simulated_disappearance"
                )
            return real_lstat(
                path, *args, **kwargs
            )
        with patch.object(
            Path, "lstat", new=disappearing_lstat
        ):
            names = self.names()
        self.assertNotIn("removed.txt", names)
        self.assertIn("normal.txt", names)
    def test_simulated_reparse_point(self):
        document = self.make_document("reparse.txt")
        real_lstat = Path.lstat
        def reparse_lstat(path, *args, **kwargs):
            if path == document:
                return SimpleNamespace(
                    st_mode=stat.S_IFREG,
                    st_nlink=1,
                    st_file_attributes=getattr(
                        stat,
                        "FILE_ATTRIBUTE_REPARSE_POINT",
                        0x400
                    )
                )
            return real_lstat(
                path, *args, **kwargs
            )
        with patch.object(
            Path, "lstat", new=reparse_lstat
        ):
            self.assert_hidden(document)
if __name__ == "__main__":
    unittest.main()
