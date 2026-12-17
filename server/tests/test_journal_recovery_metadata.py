
import copy
import importlib
import json
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4
class JournalRecoveryMetadataTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.server = self.root / "server"
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        package = self.server / "system_tools"
        package.mkdir(parents=True)
        source_package = (
            Path(__file__).resolve().parents[1]
            / "system_tools"
        )
        for name in (
            "__init__.py",
            "path_policy.py",
            "transaction_journal.py",
        ):
            shutil.copy2(
                source_package / name,
                package / name
            )
        module_patch = patch.dict(sys.modules)
        module_patch.start()
        self.addCleanup(module_patch.stop)
        for name in list(sys.modules):
            if (
                name == "system_tools"
                or name.startswith("system_tools.")
            ):
                sys.modules.pop(name, None)
        path_patch = patch.object(
            sys,
            "path",
            [str(self.server)] + sys.path
        )
        path_patch.start()
        self.addCleanup(path_patch.stop)
        self.journal = importlib.import_module(
            "system_tools.transaction_journal"
        )
        policy = importlib.import_module(
            "system_tools.path_policy"
        )
        self.assertEqual(
            policy.WORKSPACE_ROOT,
            self.workspace
        )
        self.assertTrue(
            Path(self.journal.__file__)
            .resolve()
            .is_relative_to(self.root)
        )
        self.quarantine = (
            self.server / "data" / "quarantine"
        )
        self.quarantine.mkdir(parents=True)
        self.assertEqual(
            self.journal._journal_root(),
            self.server / "data" / "transaction_journal"
        )
        self.original = self.workspace / "document.txt"
        self.original.write_bytes(b"Synthetic test data")
        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%dT%H%M%S%fZ")
        name = (
            timestamp
            + "_"
            + uuid4().hex
            + "_"
            + self.original.name
        )
        self.quarantined = self.quarantine / name
        self.entry = {
            "original_path": str(self.original),
            "quarantine_path": str(self.quarantined),
            "type": "file",
            "deleted_at": datetime.now(
                timezone.utc
            ).isoformat(),
        }
        self.recovery = {
            "metadata_key": self.quarantined.name,
            "metadata_before": None,
            "metadata_after": copy.deepcopy(self.entry),
        }
    def prepare_delete(self, recovery=None):
        if recovery is None:
            recovery = self.recovery
        return self.journal.prepare_transaction(
            "delete",
            str(self.original),
            str(self.quarantined),
            recovery=recovery
        )
    def assert_rejected(self, recovery):
        with self.assertRaises(ValueError):
            self.prepare_delete(recovery)
        self.assertTrue(self.original.is_file())
        self.assertFalse(self.quarantined.exists())
        self.assertEqual(
            self.original.read_bytes(),
            b"Synthetic test data"
        )
        self.assertEqual(
            list(
                self.journal._journal_root().glob("*.json")
            ),
            []
        )
    def prepare_restore(self, registered=True):
        self.original.rename(self.quarantined)
        recovery = {
            "metadata_key": self.quarantined.name,
            "metadata_before": (
                copy.deepcopy(self.entry)
                if registered else None
            ),
            "metadata_after": None,
        }
        return self.journal.prepare_transaction(
            "restore",
            str(self.quarantined),
            str(self.original),
            recovery=recovery
        )
    def test_v2_delete_preparation(self):
        record = self.prepare_delete()
        self.assertEqual(record["version"], 2)
        self.assertEqual(record["state"], "PREPARED")
        self.assertEqual(
            record["recovery"],
            self.recovery
        )
        self.assertTrue(self.original.exists())
        self.assertFalse(self.quarantined.exists())
    def test_v2_persistent_round_trip(self):
        record = self.prepare_delete()
        loaded = self.journal.load_transaction(
            record["transaction_id"]
        )
        self.assertEqual(loaded, record)
    def test_v1_compatibility(self):
        record = self.journal.prepare_transaction(
            "delete",
            str(self.original),
            str(self.quarantined)
        )
        self.assertEqual(record["version"], 1)
        self.assertNotIn("recovery", record)
        self.assertEqual(
            self.journal.load_transaction(
                record["transaction_id"]
            ),
            record
        )
    def test_registered_restore(self):
        record = self.prepare_restore()
        self.assertEqual(record["version"], 2)
        self.assertEqual(
            record["recovery"]["metadata_before"],
            self.entry
        )
        self.assertIsNone(
            record["recovery"]["metadata_after"]
        )
        self.assertTrue(self.quarantined.exists())
        self.assertFalse(self.original.exists())
    def test_unregistered_restore(self):
        record = self.prepare_restore(
            registered=False
        )
        self.assertEqual(record["version"], 2)
        self.assertIsNone(
            record["recovery"]["metadata_before"]
        )
        self.assertIsNone(
            record["recovery"]["metadata_after"]
        )
    def test_missing_recovery_field(self):
        recovery = copy.deepcopy(self.recovery)
        del recovery["metadata_after"]
        self.assert_rejected(recovery)
    def test_unknown_recovery_field(self):
        recovery = copy.deepcopy(self.recovery)
        recovery["unexpected"] = True
        self.assert_rejected(recovery)
    def test_invalid_metadata_key(self):
        recovery = copy.deepcopy(self.recovery)
        recovery["metadata_key"] = "wrong.txt"
        self.assert_rejected(recovery)
    def test_invalid_metadata_type(self):
        recovery = copy.deepcopy(self.recovery)
        recovery["metadata_after"]["type"] = "directory"
        self.assert_rejected(recovery)
    def test_external_original_path(self):
        recovery = copy.deepcopy(self.recovery)
        recovery["metadata_after"]["original_path"] = str(
            self.root / "document.txt"
        )
        self.assert_rejected(recovery)
    def test_external_quarantine_path(self):
        recovery = copy.deepcopy(self.recovery)
        recovery["metadata_after"]["quarantine_path"] = str(
            self.root / self.quarantined.name
        )
        self.assert_rejected(recovery)
    def test_relative_original_path(self):
        recovery = copy.deepcopy(self.recovery)
        recovery["metadata_after"]["original_path"] = (
            "document.txt"
        )
        self.assert_rejected(recovery)
    def test_invalid_deleted_at(self):
        recovery = copy.deepcopy(self.recovery)
        recovery["metadata_after"]["deleted_at"] = (
            "invalid-timestamp"
        )
        self.assert_rejected(recovery)
    def test_timestamp_without_timezone(self):
        recovery = copy.deepcopy(self.recovery)
        recovery["metadata_after"]["deleted_at"] = (
            "2026-12-13T10:00:00"
        )
        self.assert_rejected(recovery)
    def test_delete_requires_metadata_after(self):
        recovery = copy.deepcopy(self.recovery)
        recovery["metadata_after"] = None
        self.assert_rejected(recovery)
    def test_delete_rejects_metadata_before(self):
        recovery = copy.deepcopy(self.recovery)
        recovery["metadata_before"] = copy.deepcopy(
            self.entry
        )
        self.assert_rejected(recovery)
    def test_restore_rejects_metadata_after(self):
        self.original.rename(self.quarantined)
        recovery = {
            "metadata_key": self.quarantined.name,
            "metadata_before": copy.deepcopy(self.entry),
            "metadata_after": copy.deepcopy(self.entry),
        }
        with self.assertRaises(ValueError):
            self.journal.prepare_transaction(
                "restore",
                str(self.quarantined),
                str(self.original),
                recovery=recovery
            )
        self.assertTrue(self.quarantined.exists())
        self.assertFalse(self.original.exists())
    def test_recovery_snapshot_is_independent(self):
        recovery = copy.deepcopy(self.recovery)
        record = self.prepare_delete(recovery)
        recovery["metadata_after"]["type"] = "directory"
        self.assertEqual(
            record["recovery"]["metadata_after"]["type"],
            "file"
        )
        loaded = self.journal.load_transaction(
            record["transaction_id"]
        )
        self.assertEqual(
            loaded["recovery"],
            self.recovery
        )
    def test_transitions_preserve_recovery(self):
        record = self.prepare_delete()
        identifier = record["transaction_id"]
        transitions = (
            ("PREPARED", "FILE_MOVED"),
            ("FILE_MOVED", "METADATA_COMMITTED"),
            ("METADATA_COMMITTED", "COMPLETED"),
        )
        for expected, new_state in transitions:
            record = self.journal.transition_transaction(
                identifier,
                expected,
                new_state
            )
            self.assertEqual(
                record["recovery"],
                self.recovery
            )
            self.assertEqual(record["version"], 2)
        self.assertEqual(record["revision"], 3)
        self.assertEqual(record["state"], "COMPLETED")
        self.assertEqual(
            self.journal.load_transaction(identifier),
            record
        )
    def test_corrupted_persisted_recovery(self):
        record = self.prepare_delete()
        identifier = record["transaction_id"]
        path = self.journal._record_path(identifier)
        corrupted = copy.deepcopy(record)
        corrupted["recovery"]["metadata_key"] = "invalid"
        path.write_text(
            json.dumps(corrupted),
            encoding="utf-8"
        )
        with self.assertRaises(ValueError):
            self.journal.load_transaction(identifier)
if __name__ == "__main__":
    unittest.main()
