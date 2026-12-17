
import copy
import unittest
from pathlib import Path
from unittest.mock import patch
import test_quarantine as fixture
class MetadataSchemaTests(unittest.TestCase):
    setUp = fixture.QuarantineTests.setUp
    def quarantine_root(self):
        return (
            self.fs._get_quarantine_metadata_path().parent
            / "quarantine"
        )
    def make_record(
        self,
        name="document.txt",
        path_type="file",
        timestamp="20261212T120000123456Z",
        identifier="0123456789abcdef0123456789abcdef"
    ):
        root = self.quarantine_root()
        key = f"{timestamp}_{identifier}_{name}"
        record = {
            "original_path": str(self.workspace / name),
            "quarantine_path": str(root / key),
            "type": path_type,
            "deleted_at": "2026-12-12T12:00:00.123456+00:00"
        }
        return key, record
    def validate(self, key, record):
        return self.fs._validate_quarantine_record(
            key,
            record,
            self.quarantine_root()
        )
    def assert_invalid(self, key, record, reason):
        with self.assertRaisesRegex(
            ValueError,
            "^" + reason + "$"
        ):
            self.validate(key, record)
    def test_valid_file_record(self):
        key, record = self.make_record()
        self.assertIsNone(
            self.validate(key, record)
        )
    def test_valid_directory_record(self):
        key, record = self.make_record(
            name="documents",
            path_type="directory"
        )
        self.assertIsNone(
            self.validate(key, record)
        )
    def test_valid_unicode_filename(self):
        name = "documento_\u00e7\u00e3\u00f3.txt"
        key, record = self.make_record(name=name)
        self.assertIsNone(
            self.validate(key, record)
        )
    def test_valid_empty_index(self):
        self.assertIsNone(
            self.fs._validate_quarantine_index(
                {},
                self.quarantine_root()
            )
        )
    def test_valid_multiple_records(self):
        first_key, first = self.make_record(
            name="first.txt"
        )
        second_key, second = self.make_record(
            name="second.txt"
        )
        metadata = {
            first_key: first,
            second_key: second
        }
        before = copy.deepcopy(metadata)
        self.assertIsNone(
            self.fs._validate_quarantine_index(
                metadata,
                self.quarantine_root()
            )
        )
        self.assertEqual(metadata, before)
    def test_invalid_identifier_type(self):
        _, record = self.make_record()
        for key in (None, 123, True, ""):
            with self.subTest(key=key):
                self.assert_invalid(
                    key,
                    record,
                    "invalid_metadata_identifier"
                )
    def test_identifier_path_separators(self):
        _, record = self.make_record()
        for key in (
            "../document.txt",
            r"..\document.txt",
            "document.txt:stream",
            ".",
            ".."
        ):
            with self.subTest(key=key):
                self.assert_invalid(
                    key,
                    record,
                    "invalid_metadata_identifier"
                )
    def test_invalid_record_type(self):
        key, _ = self.make_record()
        for record in (
            None,
            [],
            "invalid",
            123
        ):
            with self.subTest(record=record):
                self.assert_invalid(
                    key,
                    record,
                    "invalid_metadata_record"
                )
    def test_missing_required_fields(self):
        key, original = self.make_record()
        for field in original:
            with self.subTest(field=field):
                record = original.copy()
                del record[field]
                self.assert_invalid(
                    key,
                    record,
                    "invalid_metadata_fields"
                )
    def test_unknown_fields(self):
        key, record = self.make_record()
        record["unexpected"] = "value"
        self.assert_invalid(
            key,
            record,
            "invalid_metadata_fields"
        )
    def test_invalid_field_types(self):
        key, original = self.make_record()
        for field in original:
            for value in (None, 123, True, [], ""):
                with self.subTest(
                    field=field,
                    value=value
                ):
                    record = original.copy()
                    record[field] = value
                    self.assert_invalid(
                        key,
                        record,
                        "invalid_metadata_field_type"
                    )
    def test_invalid_path_type(self):
        key, record = self.make_record()
        record["type"] = "symlink"
        self.assert_invalid(
            key,
            record,
            "invalid_metadata_path_type"
        )
    def test_relative_original_path(self):
        key, record = self.make_record()
        record["original_path"] = "document.txt"
        self.assert_invalid(
            key,
            record,
            "invalid_metadata_original_path"
        )
    def test_external_original_path(self):
        key, record = self.make_record()
        record["original_path"] = str(
            self.external / "document.txt"
        )
        self.assert_invalid(
            key,
            record,
            "metadata_original_outside_workspace"
        )
    def test_workspace_root_as_original(self):
        key, record = self.make_record()
        record["original_path"] = str(
            self.workspace
        )
        self.assert_invalid(
            key,
            record,
            "metadata_original_outside_workspace"
        )
    def test_relative_quarantine_path(self):
        key, record = self.make_record()
        record["quarantine_path"] = key
        self.assert_invalid(
            key,
            record,
            "invalid_metadata_quarantine_path"
        )
    def test_external_quarantine_path(self):
        key, record = self.make_record()
        record["quarantine_path"] = str(
            self.external / key
        )
        self.assert_invalid(
            key,
            record,
            "metadata_quarantine_outside_root"
        )
    def test_identifier_mismatch(self):
        key, record = self.make_record()
        record["quarantine_path"] = str(
            self.quarantine_root() / "different.txt"
        )
        self.assert_invalid(
            key,
            record,
            "metadata_identifier_mismatch"
        )
    def test_original_name_mismatch(self):
        key, record = self.make_record()
        record["original_path"] = str(
            self.workspace / "different.txt"
        )
        self.assert_invalid(
            key,
            record,
            "metadata_original_name_mismatch"
        )
    def test_invalid_uuid(self):
        for identifier in (
            "invalid",
            "g" * 32,
            "a" * 31,
            "a" * 33
        ):
            with self.subTest(identifier=identifier):
                key, record = self.make_record(
                    identifier=identifier
                )
                self.assert_invalid(
                    key,
                    record,
                    "invalid_metadata_uuid"
                )
    def test_invalid_timestamp(self):
        for timestamp in (
            "invalid",
            "20261312T120000123456Z",
            "20260230T120000123456Z",
            "20261212T250000123456Z",
            "20261212T12000012345Z"
        ):
            with self.subTest(timestamp=timestamp):
                key, record = self.make_record(
                    timestamp=timestamp
                )
                self.assert_invalid(
                    key,
                    record,
                    "invalid_metadata_timestamp"
                )
    def test_invalid_deleted_at(self):
        key, record = self.make_record()
        record["deleted_at"] = "invalid-date"
        self.assert_invalid(
            key,
            record,
            "invalid_metadata_deleted_at"
        )
    def test_deleted_at_without_timezone(self):
        key, record = self.make_record()
        record["deleted_at"] = "2026-12-12T12:00:00"
        self.assert_invalid(
            key,
            record,
            "metadata_timezone_required"
        )
    def test_invalid_index_and_root(self):
        root = self.quarantine_root()
        for metadata in (None, [], "invalid", 123):
            with self.subTest(metadata=metadata):
                with self.assertRaisesRegex(
                    ValueError,
                    "^invalid_quarantine_metadata$"
                ):
                    self.fs._validate_quarantine_index(
                        metadata,
                        root
                    )
        for invalid_root in (
            None,
            str(root),
            Path("relative")
        ):
            with self.subTest(root=invalid_root):
                with self.assertRaisesRegex(
                    ValueError,
                    "^invalid_quarantine_root$"
                ):
                    self.fs._validate_quarantine_index(
                        {},
                        invalid_root
                    )
    def test_validation_without_filesystem_io(self):
        key, record = self.make_record()
        root = self.quarantine_root()
        metadata = {key: record}
        before = copy.deepcopy(metadata)
        blocked = AssertionError(
            "Unexpected filesystem access"
        )
        with (
            patch.object(
                Path, "resolve", side_effect=blocked
            ),
            patch.object(
                Path, "stat", side_effect=blocked
            ),
            patch.object(
                Path, "lstat", side_effect=blocked
            ),
            patch.object(
                Path, "open", side_effect=blocked
            ),
            patch.object(
                Path, "mkdir", side_effect=blocked
            ),
            patch.object(
                Path, "rename", side_effect=blocked
            ),
            patch.object(
                Path, "unlink", side_effect=blocked
            )
        ):
            self.assertIsNone(
                self.fs._validate_quarantine_index(
                    metadata,
                    root
                )
            )
        self.assertEqual(metadata, before)
if __name__ == "__main__":
    unittest.main()
