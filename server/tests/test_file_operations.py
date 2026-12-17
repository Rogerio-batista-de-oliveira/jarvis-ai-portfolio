
import unittest
import test_quarantine as fixture
class FileOperationsTests(unittest.TestCase):
    setUp = fixture.QuarantineTests.setUp
    make_hardlink = fixture.QuarantineTests.make_hardlink
    make_symlink = fixture.QuarantineTests.make_symlink
    def assert_success(self, result):
        self.assertTrue(result.get("success"), result)
    def assert_rejected(self, result):
        self.assertFalse(result.get("success"), result)
    def test_path_exists_normal(self):
        path = self.workspace / "normal.txt"
        path.write_text("Data")
        result = self.fs.path_exists(str(path))
        self.assert_success(result)
        self.assertTrue(result["exists"])
        self.assertEqual(result["type"], "file")
    def test_path_exists_missing(self):
        result = self.fs.path_exists(
            str(self.workspace / "missing.txt")
        )
        self.assert_success(result)
        self.assertFalse(result["exists"])
    def test_path_exists_invalid(self):
        for value in (None, "", "   ", 123):
            with self.subTest(value=value):
                self.assert_rejected(
                    self.fs.path_exists(value)
                )
    def test_path_exists_external(self):
        path = self.external / "protected.txt"
        path.write_text("Protected")
        self.assert_rejected(
            self.fs.path_exists(str(path))
        )
    def test_list_directory_normal(self):
        (self.workspace / "file.txt").write_text("Data")
        (self.workspace / "folder").mkdir()
        result = self.fs.list_directory(
            str(self.workspace)
        )
        self.assert_success(result)
        self.assertEqual(
            {item["name"] for item in result["entries"]},
            {"file.txt", "folder"}
        )
    def test_list_directory_limit(self):
        for index in range(5):
            path = self.workspace / f"{index}.txt"
            path.write_text("Data")
        result = self.fs.list_directory(
            str(self.workspace), limit=2
        )
        self.assert_success(result)
        self.assertEqual(result["count"], 2)
        self.assertTrue(result["truncated"])
    def test_list_directory_invalid_limit(self):
        for value in (None, True, "10", 1.5):
            with self.subTest(value=value):
                self.assert_rejected(
                    self.fs.list_directory(
                        str(self.workspace), value
                    )
                )
    def test_list_directory_invalid_path(self):
        for value in (None, "", "   ", 123):
            with self.subTest(value=value):
                self.assert_rejected(
                    self.fs.list_directory(value)
                )
    def test_list_directory_external(self):
        self.assert_rejected(
            self.fs.list_directory(str(self.external))
        )
    def test_create_file_normal(self):
        path = self.workspace / "new.txt"
        result = self.fs.create_file(
            str(path), "Synthetic data"
        )
        self.assert_success(result)
        self.assertEqual(
            path.read_text(), "Synthetic data"
        )
    def test_create_file_existing(self):
        path = self.workspace / "existing.txt"
        path.write_text("Protected")
        self.assert_rejected(
            self.fs.create_file(str(path), "Modified")
        )
        self.assertEqual(path.read_text(), "Protected")
    def test_create_file_external(self):
        path = self.external / "new.txt"
        self.assert_rejected(
            self.fs.create_file(str(path), "Data")
        )
        self.assertFalse(path.exists())
    def test_create_file_missing_parent(self):
        path = self.workspace / "missing" / "new.txt"
        self.assert_rejected(
            self.fs.create_file(str(path), "Data")
        )
        self.assertFalse(path.parent.exists())
    def test_create_file_invalid_content(self):
        path = self.workspace / "new.txt"
        self.assert_rejected(
            self.fs.create_file(str(path), 123)
        )
        self.assertFalse(path.exists())
    def test_create_file_size_limit(self):
        path = self.workspace / "large.txt"
        content = "x" * (
            self.fs.MAX_CREATE_FILE_BYTES + 1
        )
        self.assert_rejected(
            self.fs.create_file(str(path), content)
        )
        self.assertFalse(path.exists())
    def test_edit_file_normal_and_backup(self):
        path = self.workspace / "document.txt"
        path.write_text("Original")
        result = self.fs.edit_file(
            str(path), "Updated"
        )
        self.assert_success(result)
        self.assertEqual(path.read_text(), "Updated")
        backup = path.with_name(
            path.name + ".jarvis.bak"
        )
        self.assertEqual(
            backup.read_text(), "Original"
        )
    def test_edit_file_existing_backup(self):
        path = self.workspace / "document.txt"
        path.write_text("Original")
        backup = path.with_name(
            path.name + ".jarvis.bak"
        )
        backup.write_text("Protected backup")
        self.assert_rejected(
            self.fs.edit_file(str(path), "Updated")
        )
        self.assertEqual(path.read_text(), "Original")
        self.assertEqual(
            backup.read_text(), "Protected backup"
        )
    def test_edit_file_missing(self):
        path = self.workspace / "missing.txt"
        self.assert_rejected(
            self.fs.edit_file(str(path), "Updated")
        )
        self.assertFalse(path.exists())
    def test_edit_file_external(self):
        path = self.external / "protected.txt"
        path.write_text("Protected")
        self.assert_rejected(
            self.fs.edit_file(str(path), "Updated")
        )
        self.assertEqual(path.read_text(), "Protected")
    def test_edit_file_hardlink(self):
        protected = self.external / "protected.txt"
        protected.write_text("Protected")
        link = self.workspace / "link.txt"
        self.make_hardlink(protected, link)
        self.assert_rejected(
            self.fs.edit_file(str(link), "Updated")
        )
        self.assertEqual(
            protected.read_text(), "Protected"
        )
    def test_edit_file_size_limit(self):
        path = self.workspace / "document.txt"
        path.write_text("Original")
        content = "x" * (
            self.fs.MAX_EDIT_FILE_BYTES + 1
        )
        self.assert_rejected(
            self.fs.edit_file(str(path), content)
        )
        self.assertEqual(path.read_text(), "Original")
    def test_create_directory_normal(self):
        path = self.workspace / "new_folder"
        self.assert_success(
            self.fs.create_directory(str(path))
        )
        self.assertTrue(path.is_dir())
    def test_create_directory_existing(self):
        path = self.workspace / "folder"
        path.mkdir()
        self.assert_rejected(
            self.fs.create_directory(str(path))
        )
        self.assertTrue(path.is_dir())
    def test_create_directory_external(self):
        path = self.external / "new_folder"
        self.assert_rejected(
            self.fs.create_directory(str(path))
        )
        self.assertFalse(path.exists())
    def test_create_directory_missing_parent(self):
        path = self.workspace / "missing" / "folder"
        self.assert_rejected(
            self.fs.create_directory(str(path))
        )
        self.assertFalse(path.parent.exists())
    def test_all_operations_symbolic_ancestor(self):
        internal = self.workspace / "internal"
        internal.mkdir()
        protected = internal / "protected.txt"
        protected.write_text("Protected")
        alias = self.workspace / "alias"
        self.make_symlink(
            internal, alias, directory=True
        )
        operations = (
            (
                "path_exists",
                lambda: self.fs.path_exists(
                    str(alias / "protected.txt")
                )
            ),
            (
                "list_directory",
                lambda: self.fs.list_directory(str(alias))
            ),
            (
                "create_file",
                lambda: self.fs.create_file(
                    str(alias / "new.txt"), "Data"
                )
            ),
            (
                "edit_file",
                lambda: self.fs.edit_file(
                    str(alias / "protected.txt"), "Updated"
                )
            ),
            (
                "create_directory",
                lambda: self.fs.create_directory(
                    str(alias / "new_folder")
                )
            )
        )
        for name, operation in operations:
            with self.subTest(operation=name):
                self.assert_rejected(operation())
        self.assertEqual(
            protected.read_text(), "Protected"
        )
        self.assertEqual(
            set(internal.iterdir()), {protected}
        )
    def test_create_file_broken_symlink(self):
        destination = self.workspace / "missing.txt"
        link = self.workspace / "link.txt"
        self.make_symlink(
            destination, link, directory=False
        )
        self.assert_rejected(
            self.fs.create_file(str(link), "Data")
        )
        self.assertTrue(link.is_symlink())
        self.assertFalse(destination.exists())
if __name__ == "__main__":
    unittest.main()
