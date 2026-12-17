
import os
import subprocess
import unittest
import test_quarantine as fixture
class MovePathTests(unittest.TestCase):
    setUp = fixture.QuarantineTests.setUp
    make_file = fixture.QuarantineTests.make_file
    make_hardlink = fixture.QuarantineTests.make_hardlink
    make_symlink = fixture.QuarantineTests.make_symlink
    def move(self, source, destination):
        return self.fs.move_path(
            str(source),
            str(destination)
        )
    def assert_rejected(self, source, destination):
        result = self.move(source, destination)
        self.assertFalse(result["success"], result)
        return result
    def test_normal_file(self):
        source = self.make_file()
        destination = self.workspace / "renamed.txt"
        result = self.move(source, destination)
        self.assertTrue(result["success"], result)
        self.assertFalse(source.exists())
        self.assertEqual(
            destination.read_text(),
            "Synthetic data"
        )
    def test_normal_directory(self):
        source = self.workspace / "folder"
        source.mkdir()
        (source / "content.txt").write_text("Data")
        destination = self.workspace / "moved"
        result = self.move(source, destination)
        self.assertTrue(result["success"], result)
        self.assertFalse(source.exists())
        self.assertEqual(
            (destination / "content.txt").read_text(),
            "Data"
        )
    def test_existing_destination(self):
        source = self.make_file()
        destination = self.workspace / "occupied.txt"
        destination.write_text("Protected")
        self.assert_rejected(source, destination)
        self.assertTrue(source.exists())
        self.assertEqual(
            destination.read_text(),
            "Protected"
        )
    def test_external_destination(self):
        source = self.make_file()
        destination = self.external / "blocked.txt"
        self.assert_rejected(source, destination)
        self.assertTrue(source.exists())
        self.assertFalse(destination.exists())
    def test_external_source(self):
        source = self.external / "protected.txt"
        source.write_text("Protected")
        destination = self.workspace / "imported.txt"
        self.assert_rejected(source, destination)
        self.assertEqual(source.read_text(), "Protected")
        self.assertFalse(destination.exists())
    def test_missing_source(self):
        self.assert_rejected(
            self.workspace / "missing.txt",
            self.workspace / "new.txt"
        )
    def test_missing_destination_parent(self):
        source = self.make_file()
        self.assert_rejected(
            source,
            self.workspace / "missing" / "new.txt"
        )
        self.assertTrue(source.exists())
    def test_direct_hardlink(self):
        protected = self.external / "protected.txt"
        protected.write_text("Protected")
        source = self.workspace / "link.txt"
        self.make_hardlink(protected, source)
        destination = self.workspace / "moved.txt"
        self.assert_rejected(source, destination)
        self.assertTrue(source.exists())
        self.assertFalse(destination.exists())
        self.assertEqual(
            protected.read_text(),
            "Protected"
        )
    def test_nested_hardlink(self):
        protected = self.external / "protected.txt"
        protected.write_text("Protected")
        source = self.workspace / "folder"
        source.mkdir()
        self.make_hardlink(
            protected,
            source / "link.txt"
        )
        destination = self.workspace / "moved"
        self.assert_rejected(source, destination)
        self.assertTrue(source.exists())
        self.assertFalse(destination.exists())
        self.assertEqual(
            protected.read_text(),
            "Protected"
        )
    def test_nested_symlink(self):
        source = self.workspace / "folder"
        source.mkdir()
        self.make_symlink(
            self.external,
            source / "link",
            directory=True
        )
        destination = self.workspace / "moved"
        self.assert_rejected(source, destination)
        self.assertTrue(source.exists())
        self.assertFalse(destination.exists())
    def test_workspace_root(self):
        result = self.assert_rejected(
            self.workspace,
            self.workspace / "moved"
        )
        self.assertEqual(
            result.get("error"),
            "protected_root"
        )
        self.assertTrue(self.workspace.is_dir())
    def test_directory_inside_itself(self):
        source = self.workspace / "folder"
        source.mkdir()
        destination = source / "child"
        self.assert_rejected(source, destination)
        self.assertTrue(source.exists())
        self.assertFalse(destination.exists())
    def create_internal_alias(self):
        internal = self.workspace / "internal"
        internal.mkdir()
        (internal / "safe.txt").write_text("Safe")
        alias = self.workspace / "alias"
        self.make_symlink(
            internal,
            alias,
            directory=True
        )
        return internal, alias
    def test_direct_internal_symlink(self):
        internal, alias = self.create_internal_alias()
        self.assert_rejected(
            alias,
            self.workspace / "moved"
        )
        self.assertTrue(alias.is_symlink())
        self.assertTrue(internal.exists())
    def test_symbolic_source_ancestor(self):
        internal, alias = self.create_internal_alias()
        destination = self.workspace / "moved.txt"
        self.assert_rejected(
            alias / "safe.txt",
            destination
        )
        self.assertTrue(
            (internal / "safe.txt").exists()
        )
        self.assertFalse(destination.exists())
    def test_symbolic_destination_ancestor(self):
        internal, alias = self.create_internal_alias()
        source = self.make_file()
        self.assert_rejected(
            source,
            alias / "redirected.txt"
        )
        self.assertTrue(source.exists())
        self.assertFalse(
            (internal / "redirected.txt").exists()
        )
    def create_junction(self):
        if os.name != "nt":
            self.skipTest("Windows junction test")
        internal = self.workspace / "internal"
        internal.mkdir()
        junction = self.workspace / "junction"
        result = subprocess.run(
            [
                "cmd.exe", "/d", "/c", "mklink",
                "/J", str(junction), str(internal)
            ],
            capture_output=True,
            text=True
        )
        if result.returncode != 0:
            self.skipTest("Junction unavailable")
        def cleanup():
            if junction.is_junction():
                os.rmdir(junction)
        self.addCleanup(cleanup)
        return internal, junction
    def test_direct_junction(self):
        internal, junction = self.create_junction()
        destination = self.workspace / "moved"
        self.assert_rejected(junction, destination)
        self.assertTrue(junction.is_junction())
        self.assertTrue(internal.exists())
        self.assertFalse(destination.exists())
    def test_junction_destination_ancestor(self):
        internal, junction = self.create_junction()
        source = self.make_file()
        self.assert_rejected(
            source,
            junction / "redirected.txt"
        )
        self.assertTrue(source.exists())
        self.assertFalse(
            (internal / "redirected.txt").exists()
        )
    def test_external_data_integrity(self):
        protected = self.external / "protected.txt"
        protected.write_text("Protected external data")
        source = self.make_file()
        self.assert_rejected(
            source,
            self.external / "blocked.txt"
        )
        self.assert_rejected(
            protected,
            self.workspace / "imported.txt"
        )
        self.assertEqual(
            protected.read_text(),
            "Protected external data"
        )
        self.assertEqual(
            set(self.external.iterdir()),
            {protected}
        )
if __name__ == "__main__":
    unittest.main()
