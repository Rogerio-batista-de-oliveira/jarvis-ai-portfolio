
import os
import unittest
from pathlib import Path
from unittest.mock import patch
import test_quarantine as fixture
class WindowsPathSecurityTests(unittest.TestCase):
    setUp = fixture.QuarantineTests.setUp
    def assert_windows_blocked(self, values):
        for value in values:
            with self.subTest(path=ascii(value)):
                self.assertFalse(
                    self.fs.is_safe_path_syntax(
                        value,
                        windows=True
                    ),
                    ascii(value)
                )
    def assert_windows_allowed(self, values):
        for value in values:
            with self.subTest(path=ascii(value)):
                self.assertTrue(
                    self.fs.is_safe_path_syntax(
                        value,
                        windows=True
                    ),
                    ascii(value)
                )
    # ==============================================
    # WINDOWS LEXICAL SECURITY
    # ==============================================
    def test_reserved_device_names(self):
        prefix = "F:\\workspace\\"
        self.assert_windows_blocked([
            prefix + name
            for name in (
                "CON",
                "PRN",
                "AUX",
                "NUL",
                "CONIN$",
                "CONOUT$"
            )
        ])
    def test_serial_and_parallel_devices(self):
        prefix = "F:\\workspace\\"
        self.assert_windows_blocked([
            prefix + device + str(number)
            for device in ("COM", "LPT")
            for number in range(10)
        ])
    def test_superscript_device_names(self):
        prefix = "F:\\workspace\\"
        self.assert_windows_blocked([
            prefix + device + number
            for device in ("COM", "LPT")
            for number in (
                "\u00b9",
                "\u00b2",
                "\u00b3"
            )
        ])
    def test_reserved_names_with_extensions(self):
        prefix = "F:\\workspace\\"
        self.assert_windows_blocked([
            prefix + name
            for name in (
                "NUL.txt",
                "con.pdf",
                "Aux.json",
                "COM1.log",
                "LPT9.csv"
            )
        ])
    def test_alternate_data_streams(self):
        prefix = "F:\\workspace\\"
        self.assert_windows_blocked([
            prefix + name
            for name in (
                "file.txt:stream",
                "file.txt::$DATA",
                "file.txt:",
                "directory:stream\\file.txt"
            )
        ])
    def test_device_namespaces(self):
        self.assert_windows_blocked([
            r"\\.\NUL",
            r"\\.\PhysicalDrive0",
            r"\\?\F:\workspace\file.txt",
            r"\\?\UNC\server\share\file.txt",
            "//?/F:/workspace/file.txt"
        ])
    def test_unc_paths(self):
        self.assert_windows_blocked([
            r"\\server\share\file.txt",
            "//server/share/file.txt"
        ])
    def test_relative_paths(self):
        self.assert_windows_blocked([
            "file.txt",
            r"F:file.txt",
            r"\workspace\file.txt",
            r".\file.txt",
            r"..\file.txt",
            r"F:\workspace\..\file.txt",
            r"F:\workspace\.\file.txt"
        ])
    def test_trailing_dots_and_spaces(self):
        self.assert_windows_blocked([
            "F:\\workspace\\file.txt ",
            "F:\\workspace\\file.",
            "F:\\workspace\\file..",
            "F:\\workspace\\folder.\\file.txt",
            "F:\\workspace\\folder \\file.txt"
        ])
    def test_control_characters(self):
        prefix = "F:\\workspace\\"
        self.assert_windows_blocked([
            prefix + "file" + chr(number) + ".txt"
            for number in range(32)
        ])
    def test_invalid_windows_characters(self):
        prefix = "F:\\workspace\\"
        self.assert_windows_blocked([
            prefix + "file" + character + ".txt"
            for character in (
                "<", ">", '"', "|", "?", "*"
            )
        ])
    def test_valid_windows_paths(self):
        self.assert_windows_allowed([
            r"F:\workspace",
            r"F:\workspace\document.txt",
            r"F:\workspace\normal file.txt",
            r"F:\workspace\.gitignore",
            r"F:\workspace\COM10.txt",
            r"F:\workspace\LPT10.txt",
            r"F:\workspace\NUL_backup.txt",
            "F:\\workspace\\relat\u00f3rio.txt",
            "F:/workspace/document.txt"
        ])
    # ==============================================
    # POSIX LEXICAL COMPATIBILITY
    # ==============================================
    def test_posix_absolute_paths(self):
        for value in (
            "/home/user/workspace/file.txt",
            "/home/user/workspace/normal file.txt",
            "/home/user/workspace/relat\u00f3rio.txt",
            "/home/user/workspace/.gitignore"
        ):
            with self.subTest(path=value):
                self.assertTrue(
                    self.fs.is_safe_path_syntax(
                        value,
                        windows=False
                    )
                )
    def test_posix_relative_and_traversal_paths(self):
        for value in (
            "file.txt",
            "../file.txt",
            "/workspace/../file.txt",
            "/workspace/./file.txt",
            "//server/share/file.txt"
        ):
            with self.subTest(path=value):
                self.assertFalse(
                    self.fs.is_safe_path_syntax(
                        value,
                        windows=False
                    )
                )
    def test_posix_control_characters(self):
        for number in range(32):
            with self.subTest(character=number):
                self.assertFalse(
                    self.fs.is_safe_path_syntax(
                        "/workspace/file"
                        + chr(number)
                        + ".txt",
                        windows=False
                    )
                )
    # ==============================================
    # APPLICATION INTEGRATION
    # ==============================================
    def test_invalid_input_types(self):
        for value in (
            None,
            123,
            True,
            [],
            {},
            b"document.txt",
            self.workspace
        ):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    self.fs._validated_input_path(
                        value
                    )
    def test_valid_internal_path_object(self):
        target = self.workspace / "document.txt"
        self.assertFalse(
            self.fs.has_symlink_ancestor(target)
        )
        with self.assertRaises(ValueError):
            self.fs.has_symlink_ancestor(
                str(target)
            )
    def test_relative_input_rejected_before_io(self):
        with patch.object(
            Path,
            "resolve",
            side_effect=AssertionError(
                "Unexpected filesystem access"
            )
        ):
            with self.assertRaises(ValueError):
                self.fs._validated_input_path(
                    "relative.txt"
                )
    def test_windows_unsafe_input_before_io(self):
        if os.name != "nt":
            self.skipTest("Native Windows policy required")
        prefix = str(self.workspace) + "\\"
        values = [
            prefix + "NUL.txt",
            prefix + "document.txt:stream",
            prefix + "document.txt::$DATA",
            prefix + "COM1.txt",
            prefix + "document.txt ",
            prefix + "folder.\\document.txt",
            r"\\.\NUL",
            r"\\?\F:\workspace\document.txt"
        ]
        with patch.object(
            Path,
            "resolve",
            side_effect=AssertionError(
                "Unexpected path resolution"
            )
        ), patch.object(
            Path,
            "lstat",
            side_effect=AssertionError(
                "Unexpected filesystem inspection"
            )
        ), patch.object(
            Path,
            "open",
            side_effect=AssertionError(
                "Unexpected file access"
            )
        ):
            for value in values:
                with self.subTest(path=ascii(value)):
                    with self.assertRaises(ValueError):
                        self.fs._validated_input_path(
                            value
                        )
    def test_public_operations_reject_unsafe_paths(self):
        if os.name != "nt":
            self.skipTest("Native Windows policy required")
        original = self.workspace / "document.txt"
        original.write_bytes(b"Original content")
        prefix = str(self.workspace) + "\\"
        invalid_paths = [
            prefix + "NUL.txt",
            prefix + "document.txt:stream",
            prefix + "document.txt::$DATA",
            prefix + "COM1.txt",
            prefix + "document.txt ",
            prefix + "folder.\\document.txt"
        ]
        for value in invalid_paths:
            operations = [
                (
                    "path_exists",
                    (value,)
                ),
                (
                    "list_directory",
                    (value,)
                ),
                (
                    "create_file",
                    (value, "Synthetic content")
                ),
                (
                    "edit_file",
                    (value, "Synthetic content")
                ),
                (
                    "create_directory",
                    (value,)
                ),
                (
                    "delete_path",
                    (value,)
                ),
                (
                    "move_path",
                    (value, str(original))
                ),
                (
                    "move_path",
                    (str(original), value)
                ),
                (
                    "quarantine_info",
                    (value,)
                ),
                (
                    "restore_path",
                    (value, str(original))
                ),
                (
                    "restore_path",
                    (str(original), value)
                ),
                (
                    "restore_original_path",
                    (value,)
                ),
                (
                    "preview_restore_original",
                    (value,)
                )
            ]
            for name, arguments in operations:
                with self.subTest(
                    operation=name,
                    path=ascii(value)
                ):
                    # Stop the test if unsafe input
                    # reaches filesystem operations.
                    with patch.object(
                        Path,
                        "lstat",
                        side_effect=AssertionError(
                            "Unexpected filesystem inspection"
                        )
                    ), patch.object(
                        Path,
                        "resolve",
                        side_effect=AssertionError(
                            "Unexpected path resolution"
                        )
                    ), patch.object(
                        Path,
                        "open",
                        side_effect=AssertionError(
                            "Unexpected file access"
                        )
                    ), patch.object(
                        Path,
                        "stat",
                        side_effect=AssertionError(
                            "Unexpected filesystem inspection"
                        )
                    ), patch.object(
                        Path,
                        "rename",
                        side_effect=AssertionError(
                            "Unexpected file movement"
                        )
                    ), patch.object(
                        Path,
                        "mkdir",
                        side_effect=AssertionError(
                            "Unexpected directory creation"
                        )
                    ):
                        result = getattr(
                            self.fs,
                            name
                        )(*arguments)
                    self.assertFalse(
                        result.get("success"),
                        result
                    )
        self.assertEqual(
            original.read_bytes(),
            b"Original content"
        )
if __name__ == "__main__":
    unittest.main()
