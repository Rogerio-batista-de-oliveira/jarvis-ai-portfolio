
import copy
import importlib
import json
import shutil
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
import test_quarantine as fixture
class TransactionJournalTests(unittest.TestCase):
    make_hardlink = fixture.QuarantineTests.make_hardlink
    make_symlink = fixture.QuarantineTests.make_symlink
    def setUp(self):
        fixture.QuarantineTests.setUp(self)
        production_module = (
            Path(__file__).resolve().parents[1]
            / "system_tools"
            / "transaction_journal.py"
        )
        isolated_module = (
            Path(self.fs.__file__).parent
            / "transaction_journal.py"
        )
        shutil.copyfile(
            production_module,
            isolated_module
        )
        sys.modules.pop(
            "system_tools.transaction_journal",
            None
        )
        importlib.invalidate_caches()
        self.journal = importlib.import_module(
            "system_tools.transaction_journal"
        )
        self.assertEqual(
            Path(self.journal.__file__).resolve(),
            isolated_module.resolve()
        )
        self.root = self.journal._journal_root()
        self.quarantine = (
            self.journal._quarantine_root()
        )
        self.assertEqual(
            self.root.parent,
            self.fs._get_quarantine_metadata_path().parent
        )
        self.quarantine.mkdir(
            parents=True,
            exist_ok=True
        )
        self.source = self.workspace / "document.txt"
        self.source.write_bytes(
            b"Synthetic journal content"
        )
        self.target = self.quarantine / "document.txt"
    # ==============================================
    # HELPERS
    # ==============================================
    def prepare(self):
        return self.journal.prepare_transaction(
            "delete",
            str(self.source),
            str(self.target)
        )
    def load(self, record):
        return self.journal.load_transaction(
            record["transaction_id"]
        )
    def transition(self, record, new_state):
        return self.journal.transition_transaction(
            record["transaction_id"],
            record["state"],
            new_state
        )
    def record_path(self, record):
        return self.journal._record_path(
            record["transaction_id"]
        )
    def assert_no_temporary_files(self):
        if self.root.exists():
            self.assertEqual(
                list(self.root.glob("*.tmp")),
                []
            )
    def assert_source_preserved(self):
        self.assertEqual(
            self.source.read_bytes(),
            b"Synthetic journal content"
        )
        self.assertFalse(self.target.exists())
    # ==============================================
    # 1. PERSISTENCE AND IDENTITY
    # ==============================================
    def test_prepare_delete(self):
        record = self.prepare()
        self.assertEqual(
            record["operation"],
            "delete"
        )
        self.assertEqual(
            record["state"],
            "PREPARED"
        )
        self.assertEqual(record["revision"], 0)
        self.assertTrue(
            self.record_path(record).is_file()
        )
        self.assert_source_preserved()
    def test_prepare_restore(self):
        self.source.rename(self.target)
        record = self.journal.prepare_transaction(
            "restore",
            str(self.target),
            str(self.source)
        )
        self.assertEqual(
            record["operation"],
            "restore"
        )
        self.assertEqual(
            record["state"],
            "PREPARED"
        )
        self.assertTrue(self.target.exists())
        self.assertFalse(self.source.exists())
    def test_persistent_round_trip(self):
        record = self.prepare()
        self.assertEqual(
            self.load(record),
            record
        )
        self.assertEqual(
            self.record_path(record).stat().st_nlink,
            1
        )
        self.assert_no_temporary_files()
    def test_unique_transaction_identifiers(self):
        first = self.prepare()
        second_source = (
            self.workspace / "second.txt"
        )
        second_source.write_bytes(b"Second")
        second = self.journal.prepare_transaction(
            "delete",
            str(second_source),
            str(self.quarantine / "second.txt")
        )
        self.assertNotEqual(
            first["transaction_id"],
            second["transaction_id"]
        )
        self.assertEqual(
            len(list(self.root.glob("*.json"))),
            2
        )
    def test_file_identity(self):
        record = self.prepare()
        info = self.source.lstat()
        self.assertEqual(
            record["identity"],
            {
                "device": info.st_dev,
                "inode": info.st_ino,
                "type": "file",
            }
        )
    def test_directory_identity(self):
        directory = self.workspace / "documents"
        directory.mkdir()
        record = self.journal.prepare_transaction(
            "delete",
            str(directory),
            str(self.quarantine / "documents")
        )
        self.assertEqual(
            record["identity"]["type"],
            "directory"
        )
        self.assertTrue(directory.is_dir())
    # ==============================================
    # 2. STATE TRANSITIONS
    # ==============================================
    def test_complete_state_sequence(self):
        record = self.prepare()
        for revision, state in enumerate(
            (
                "FILE_MOVED",
                "METADATA_COMMITTED",
                "COMPLETED"
            ),
            start=1
        ):
            record = self.transition(
                record,
                state
            )
            self.assertEqual(
                record["state"],
                state
            )
            self.assertEqual(
                record["revision"],
                revision
            )
            self.assertEqual(
                self.load(record),
                record
            )
        self.assert_source_preserved()
    def test_rollback_from_prepared(self):
        record = self.prepare()
        record = self.transition(
            record,
            "ROLLED_BACK"
        )
        self.assertEqual(
            self.load(record)["state"],
            "ROLLED_BACK"
        )
    def test_rollback_from_file_moved(self):
        record = self.prepare()
        record = self.transition(
            record,
            "FILE_MOVED"
        )
        record = self.transition(
            record,
            "ROLLED_BACK"
        )
        self.assertEqual(
            record["revision"],
            2
        )
    def test_recovery_required(self):
        record = self.prepare()
        record = self.transition(
            record,
            "RECOVERY_REQUIRED"
        )
        self.assertEqual(
            self.load(record)["state"],
            "RECOVERY_REQUIRED"
        )
        record = self.transition(
            record,
            "ROLLED_BACK"
        )
        self.assertEqual(
            record["state"],
            "ROLLED_BACK"
        )
    def test_invalid_transition(self):
        record = self.prepare()
        with self.assertRaisesRegex(
            ValueError,
            "invalid_transaction_transition"
        ):
            self.transition(
                record,
                "COMPLETED"
            )
        self.assertEqual(
            self.load(record),
            record
        )
    def test_stale_expected_state(self):
        record = self.prepare()
        updated = self.transition(
            record,
            "FILE_MOVED"
        )
        with self.assertRaisesRegex(
            RuntimeError,
            "transaction_state_changed"
        ):
            self.transition(
                record,
                "ROLLED_BACK"
            )
        self.assertEqual(
            self.load(record),
            updated
        )
    def test_terminal_state_protected(self):
        record = self.prepare()
        record = self.transition(
            record,
            "ROLLED_BACK"
        )
        for state in self.journal.TRANSITIONS:
            with self.subTest(state=state):
                with self.assertRaises(ValueError):
                    self.transition(
                        record,
                        state
                    )
        self.assertEqual(
            self.load(record),
            record
        )
    # ==============================================
    # 3. PATH SECURITY
    # ==============================================
    def test_external_workspace_path(self):
        external = self.external / "protected.txt"
        external.write_bytes(b"Protected")
        with self.assertRaisesRegex(
            ValueError,
            "transaction_outside_workspace"
        ):
            self.journal.prepare_transaction(
                "delete",
                str(external),
                str(self.target)
            )
        self.assertEqual(
            external.read_bytes(),
            b"Protected"
        )
    def test_external_quarantine_path(self):
        with self.assertRaisesRegex(
            ValueError,
            "transaction_outside_quarantine"
        ):
            self.journal.prepare_transaction(
                "delete",
                str(self.source),
                str(self.external / "destination.txt")
            )
        self.assert_source_preserved()
    def test_relative_path(self):
        with self.assertRaises(ValueError):
            self.journal.prepare_transaction(
                "delete",
                "document.txt",
                str(self.target)
            )
        self.assert_source_preserved()
    def test_existing_destination(self):
        self.target.write_bytes(b"Existing")
        with self.assertRaises(FileExistsError):
            self.prepare()
        self.assertEqual(
            self.target.read_bytes(),
            b"Existing"
        )
        self.assertEqual(
            self.source.read_bytes(),
            b"Synthetic journal content"
        )
    def test_symbolic_source(self):
        external = self.external / "protected.txt"
        external.write_bytes(b"Protected")
        link = self.workspace / "symbolic.txt"
        self.make_symlink(
            external,
            link,
            directory=False
        )
        with self.assertRaises(RuntimeError):
            self.journal.prepare_transaction(
                "delete",
                str(link),
                str(self.target)
            )
        self.assertEqual(
            external.read_bytes(),
            b"Protected"
        )
    def test_hardlinked_source(self):
        external = self.external / "protected.txt"
        external.write_bytes(b"Protected")
        link = self.workspace / "hardlink.txt"
        self.make_hardlink(
            external,
            link
        )
        with self.assertRaises(RuntimeError):
            self.journal.prepare_transaction(
                "delete",
                str(link),
                str(self.target)
            )
        self.assertEqual(
            external.read_bytes(),
            b"Protected"
        )
    def test_unsafe_journal_root(self):
        external = self.external / "journal"
        external.mkdir()
        self.make_symlink(
            external,
            self.root,
            directory=True
        )
        with self.assertRaises(RuntimeError):
            self.prepare()
        self.assertEqual(
            list(external.iterdir()),
            []
        )
        self.assert_source_preserved()
    # ==============================================
    # 4. RECORD VALIDATION
    # ==============================================
    def test_invalid_identifier(self):
        for value in (
            "",
            "../document",
            "A" * 32,
            "x" * 32,
            None,
            123
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.journal.load_transaction(
                        value
                    )
    def test_corrupted_json(self):
        record = self.prepare()
        path = self.record_path(record)
        path.write_bytes(b"{invalid json")
        with self.assertRaises(ValueError):
            self.load(record)
        self.assertEqual(
            path.read_bytes(),
            b"{invalid json"
        )
    def test_duplicate_json_keys(self):
        record = self.prepare()
        path = self.record_path(record)
        path.write_text(
            '{"version": 1, "version": 2}',
            encoding="utf-8"
        )
        with self.assertRaisesRegex(
            ValueError,
            "duplicate_transaction_key"
        ):
            self.load(record)
    def test_invalid_record_fields(self):
        record = self.prepare()
        for field, value in (
            ("version", 2),
            ("revision", -1),
            ("state", "UNKNOWN"),
            ("operation", "UNKNOWN"),
            ("created_at", "2026-12-12"),
            ("identity", {}),
            ("unexpected_field", True)
        ):
            with self.subTest(field=field):
                invalid = copy.deepcopy(record)
                invalid[field] = value
                with self.assertRaises(ValueError):
                    self.journal._validate_record(
                        invalid
                    )
        self.assertEqual(
            self.load(record),
            record
        )
    def test_record_size_limit(self):
        record = self.prepare()
        path = self.record_path(record)
        path.write_bytes(
            b"x" * (
                self.journal.MAX_JOURNAL_RECORD_BYTES + 1
            )
        )
        with self.assertRaisesRegex(
            ValueError,
            "transaction_record_too_large"
        ):
            self.load(record)
    # ==============================================
    # 5. PERSISTENCE FAILURE INJECTION
    # ==============================================
    def test_prepare_fsync_failure(self):
        with patch.object(
            self.journal.os,
            "fsync",
            side_effect=OSError("Synthetic failure")
        ):
            with self.assertRaises(OSError):
                self.prepare()
        self.assertEqual(
            list(self.root.glob("*.json")),
            []
        )
        self.assert_no_temporary_files()
        self.assert_source_preserved()
    def test_prepare_link_failure(self):
        with patch.object(
            self.journal.os,
            "link",
            side_effect=OSError("Synthetic failure")
        ):
            with self.assertRaises(OSError):
                self.prepare()
        self.assertEqual(
            list(self.root.glob("*.json")),
            []
        )
        self.assert_no_temporary_files()
        self.assert_source_preserved()
    def test_transition_fsync_failure(self):
        record = self.prepare()
        path = self.record_path(record)
        before = path.read_bytes()
        with patch.object(
            self.journal.os,
            "fsync",
            side_effect=OSError("Synthetic failure")
        ):
            with self.assertRaises(OSError):
                self.transition(
                    record,
                    "FILE_MOVED"
                )
        self.assertEqual(
            path.read_bytes(),
            before
        )
        self.assertEqual(
            self.load(record),
            record
        )
        self.assert_no_temporary_files()
    def test_transition_replace_failure(self):
        record = self.prepare()
        path = self.record_path(record)
        before = path.read_bytes()
        with patch.object(
            self.journal.os,
            "replace",
            side_effect=OSError("Synthetic failure")
        ):
            with self.assertRaises(OSError):
                self.transition(
                    record,
                    "FILE_MOVED"
                )
        self.assertEqual(
            path.read_bytes(),
            before
        )
        self.assertEqual(
            self.load(record),
            record
        )
        self.assert_no_temporary_files()
    def test_existing_transaction_not_overwritten(self):
        record = self.prepare()
        path = self.record_path(record)
        before = path.read_bytes()
        modified = dict(record)
        modified["revision"] = 10
        with self.assertRaises(FileExistsError):
            self.journal._write_record(
                modified,
                create=True
            )
        self.assertEqual(
            path.read_bytes(),
            before
        )
        self.assertEqual(
            self.load(record),
            record
        )
        self.assert_no_temporary_files()
if __name__ == "__main__":
    unittest.main()
