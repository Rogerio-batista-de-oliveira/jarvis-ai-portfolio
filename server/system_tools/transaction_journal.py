
"""Persistent transaction journal for JARVIS.
This module does not perform recovery or move user files.
"""
import json
import os
import re
import stat
import threading
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from system_tools.path_policy import (
    ALLOWED_ROOTS,
    is_safe_path_syntax,
)
MAX_JOURNAL_RECORD_BYTES = 65536
_JOURNAL_LOCK = threading.RLock()
OPERATIONS = frozenset({
    "delete",
    "restore",
})
TRANSITIONS = {
    "PREPARED": frozenset({
        "FILE_MOVED",
        "ROLLED_BACK",
        "RECOVERY_REQUIRED",
    }),
    "FILE_MOVED": frozenset({
        "METADATA_COMMITTED",
        "ROLLED_BACK",
        "RECOVERY_REQUIRED",
    }),
    "METADATA_COMMITTED": frozenset({
        "COMPLETED",
        "RECOVERY_REQUIRED",
    }),
    "RECOVERY_REQUIRED": frozenset({
        "COMPLETED",
        "ROLLED_BACK",
    }),
    "COMPLETED": frozenset(),
    "ROLLED_BACK": frozenset(),
}
TERMINAL_STATES = frozenset({
    "COMPLETED",
    "ROLLED_BACK",
})
def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
def _journal_root() -> Path:
    return (
        Path(__file__).absolute().parent.parent
        / "data"
        / "transaction_journal"
    )
def _quarantine_root() -> Path:
    return (
        Path(__file__).absolute().parent.parent
        / "data"
        / "quarantine"
    )
def _validate_identifier(identifier: str) -> None:
    if not isinstance(identifier, str):
        raise ValueError("invalid_transaction_id")
    if re.fullmatch(r"[0-9a-f]{32}", identifier) is None:
        raise ValueError("invalid_transaction_id")
def _validate_storage_path(path: Path) -> None:
    if not is_safe_path_syntax(str(path)):
        raise ValueError("unsafe_journal_path")
    chain = [*reversed(path.parents), path]
    for current in chain:
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        attributes = getattr(
            info, "st_file_attributes", 0
        )
        reparse_flag = getattr(
            stat,
            "FILE_ATTRIBUTE_REPARSE_POINT",
            0x400
        )
        if attributes & reparse_flag:
            raise RuntimeError("journal_reparse_point")
        if stat.S_ISLNK(info.st_mode):
            raise RuntimeError("journal_symlink")
        if current != path:
            if not stat.S_ISDIR(info.st_mode):
                raise RuntimeError("invalid_journal_parent")
        elif stat.S_ISREG(info.st_mode):
            if info.st_nlink != 1:
                raise RuntimeError("journal_hardlink")
        elif not stat.S_ISDIR(info.st_mode):
            raise RuntimeError("invalid_journal_file_type")
def _record_path(identifier: str) -> Path:
    _validate_identifier(identifier)
    return _journal_root() / (identifier + ".json")
def _validate_operation_paths(
    operation: str,
    source: str,
    destination: str
) -> None:
    if operation not in OPERATIONS:
        raise ValueError("invalid_transaction_operation")
    if not is_safe_path_syntax(source):
        raise ValueError("invalid_transaction_source")
    if not is_safe_path_syntax(destination):
        raise ValueError("invalid_transaction_destination")
    source_path = Path(source)
    destination_path = Path(destination)
    if source_path == destination_path:
        raise ValueError("identical_transaction_paths")
    if operation == "delete":
        workspace_path = source_path
        quarantine_path = destination_path
    else:
        workspace_path = destination_path
        quarantine_path = source_path
    if not any(
        Path(root) in workspace_path.parents
        for root in ALLOWED_ROOTS
    ):
        raise ValueError("transaction_outside_workspace")
    if quarantine_path.parent != _quarantine_root():
        raise ValueError("transaction_outside_quarantine")
def _validate_timestamp(value: str) -> None:
    if not isinstance(value, str):
        raise ValueError("invalid_transaction_timestamp")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("transaction_timezone_required")

def _validate_recovery_metadata_entry(
    entry,
    quarantine_path: Path,
    path_type: str
) -> None:
    if entry is None:
        return
    if not isinstance(entry, dict):
        raise ValueError("invalid_recovery_metadata")
    required = {
        "original_path",
        "quarantine_path",
        "type",
        "deleted_at",
    }
    if set(entry) != required:
        raise ValueError("invalid_recovery_metadata_fields")
    for field in required:
        value = entry[field]
        if not isinstance(value, str) or not value.strip():
            raise ValueError("invalid_recovery_metadata_value")
    if entry["type"] != path_type:
        raise ValueError("recovery_metadata_type_mismatch")
    if not is_safe_path_syntax(entry["original_path"]):
        raise ValueError("unsafe_recovery_original_path")
    if not is_safe_path_syntax(entry["quarantine_path"]):
        raise ValueError("unsafe_recovery_quarantine_path")
    original_path = Path(entry["original_path"])
    stored_path = Path(entry["quarantine_path"])
    if not any(
        Path(root) in original_path.parents
        for root in ALLOWED_ROOTS
    ):
        raise ValueError("recovery_original_outside_workspace")
    if stored_path.parent != _quarantine_root():
        raise ValueError("recovery_path_outside_quarantine")
    if str(stored_path) != str(quarantine_path):
        raise ValueError("recovery_quarantine_path_mismatch")
    suffix = "_" + original_path.name
    if not stored_path.name.endswith(suffix):
        raise ValueError("recovery_original_name_mismatch")
    prefix = stored_path.name[:-len(suffix)]
    timestamp, separator, identifier = prefix.rpartition("_")
    if not separator:
        raise ValueError("invalid_recovery_identifier")
    if re.fullmatch(r"[0-9a-f]{32}", identifier) is None:
        raise ValueError("invalid_recovery_uuid")
    if re.fullmatch(r"[0-9]{8}T[0-9]{12}Z", timestamp) is None:
        raise ValueError("invalid_recovery_timestamp")
    datetime.strptime(
        timestamp,
        "%Y%m%dT%H%M%S%fZ"
    )
    _validate_timestamp(entry["deleted_at"])
def _validate_recovery_metadata(record: dict) -> None:
    recovery = record["recovery"]
    if not isinstance(recovery, dict):
        raise ValueError("invalid_recovery_record")
    if set(recovery) != {
        "metadata_key",
        "metadata_before",
        "metadata_after",
    }:
        raise ValueError("invalid_recovery_fields")
    operation = record["operation"]
    if operation == "delete":
        quarantine_path = Path(record["destination"])
    else:
        quarantine_path = Path(record["source"])
    if recovery["metadata_key"] != quarantine_path.name:
        raise ValueError("recovery_metadata_key_mismatch")
    before = recovery["metadata_before"]
    after = recovery["metadata_after"]
    path_type = record["identity"]["type"]
    _validate_recovery_metadata_entry(
        before,
        quarantine_path,
        path_type
    )
    _validate_recovery_metadata_entry(
        after,
        quarantine_path,
        path_type
    )
    if operation == "delete":
        if before is not None or after is None:
            raise ValueError("invalid_delete_metadata_change")
        if str(Path(after["original_path"])) != str(
            Path(record["source"])
        ):
            raise ValueError("recovery_source_mismatch")
    else:
        if after is not None:
            raise ValueError("invalid_restore_metadata_change")
        # A restore may refer to an unregistered item.
        # In that case both metadata entries are None.
def _validate_record(record: dict) -> None:
    required = {
        "version",
        "transaction_id",
        "operation",
        "state",
        "source",
        "destination",
        "identity",
        "created_at",
        "updated_at",
        "revision",
    }
    if not isinstance(record, dict):
        raise ValueError("invalid_transaction_record")
    version = record.get("version")
    if type(version) is not int:
        raise ValueError("invalid_transaction_version")
    if version not in (1, 2):
        raise ValueError("unsupported_transaction_version")
    if version == 2:
        required = required | {"recovery"}
    if set(record) != required:
        raise ValueError("invalid_transaction_fields")
    _validate_identifier(record["transaction_id"])
    _validate_operation_paths(
        record["operation"],
        record["source"],
        record["destination"]
    )
    if record["state"] not in TRANSITIONS:
        raise ValueError("invalid_transaction_state")
    revision = record["revision"]
    if type(revision) is not int or revision < 0:
        raise ValueError("invalid_transaction_revision")
    _validate_timestamp(record["created_at"])
    _validate_timestamp(record["updated_at"])
    identity = record["identity"]
    if not isinstance(identity, dict):
        raise ValueError("invalid_transaction_identity")
    if set(identity) != {"device", "inode", "type"}:
        raise ValueError("invalid_identity_fields")
    for field in ("device", "inode"):
        if type(identity[field]) is not int:
            raise ValueError("invalid_identity_value")
        if identity[field] < 0:
            raise ValueError("invalid_identity_value")
    if identity["inode"] == 0:
        raise ValueError("unavailable_file_identity")
    if identity["type"] not in ("file", "directory"):
        raise ValueError("invalid_identity_type")
    if version == 2:
        _validate_recovery_metadata(record)
def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_transaction_key")
        result[key] = value
    return result
def _reject_constant(value):
    raise ValueError("invalid_transaction_constant")
def _capture_identity(path: Path) -> dict:
    _validate_storage_path(path)
    info = path.lstat()
    if stat.S_ISREG(info.st_mode):
        if info.st_nlink != 1:
            raise RuntimeError("transaction_source_hardlink")
        path_type = "file"
    elif stat.S_ISDIR(info.st_mode):
        path_type = "directory"
    else:
        raise RuntimeError("invalid_transaction_source_type")
    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "type": path_type,
    }
def _write_record(record: dict, create: bool) -> None:
    _validate_record(record)
    payload = json.dumps(
        record,
        ensure_ascii=False,
        sort_keys=True,
        allow_nan=False,
        indent=2
    ).encode("utf-8")
    if len(payload) > MAX_JOURNAL_RECORD_BYTES:
        raise ValueError("transaction_record_too_large")
    target = _record_path(record["transaction_id"])
    _validate_storage_path(target.parent)
    target.parent.mkdir(
        parents=True,
        exist_ok=True
    )
    _validate_storage_path(target.parent)
    if not target.parent.is_dir():
        raise RuntimeError("invalid_journal_directory")
    _validate_storage_path(target)
    temporary = target.with_name(
        target.name + "." + uuid4().hex + ".tmp"
    )
    created = False
    try:
        _validate_storage_path(temporary)
        with temporary.open("xb") as file:
            created = True
            if file.write(payload) != len(payload):
                raise OSError("incomplete_journal_write")
            file.flush()
            os.fsync(file.fileno())
        _validate_storage_path(temporary)
        _validate_storage_path(target)
        if create:
            # Exclusive publication: never replace an existing ID.
            os.link(temporary, target)
        else:
            if not target.is_file():
                raise FileNotFoundError(
                    "transaction_record_not_found"
                )
            os.replace(temporary, target)
            created = False
    finally:
        if created:
            _validate_storage_path(temporary.parent)
            temporary.unlink(missing_ok=True)
def load_transaction(identifier: str) -> dict:
    with _JOURNAL_LOCK:
        path = _record_path(identifier)
        _validate_storage_path(path)
        if not path.is_file():
            raise FileNotFoundError(
                "transaction_record_not_found"
            )
        with path.open("rb") as file:
            raw = file.read(
                MAX_JOURNAL_RECORD_BYTES + 1
            )
        if len(raw) > MAX_JOURNAL_RECORD_BYTES:
            raise ValueError("transaction_record_too_large")
        record = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant
        )
        _validate_record(record)
        if record["transaction_id"] != identifier:
            raise ValueError("transaction_identifier_mismatch")
        return record
def prepare_transaction(
    operation: str,
    source: str,
    destination: str,
    *,
    recovery: dict | None = None
) -> dict:
    with _JOURNAL_LOCK:
        _validate_operation_paths(
            operation,
            source,
            destination
        )
        source_path = Path(source)
        destination_path = Path(destination)
        _validate_storage_path(source_path)
        _validate_storage_path(destination_path)
        if destination_path.exists():
            raise FileExistsError(
                "transaction_destination_exists"
            )
        now = _utc_now()
        record = {
            "version": 1,
            "transaction_id": uuid4().hex,
            "operation": operation,
            "state": "PREPARED",
            "source": source,
            "destination": destination,
            "identity": _capture_identity(source_path),
            "created_at": now,
            "updated_at": now,
            "revision": 0,
        }
        if recovery is not None:
            from copy import deepcopy
            record["version"] = 2
            record["recovery"] = deepcopy(recovery)
        _validate_record(record)
        _write_record(record, create=True)
        return record
def transition_transaction(
    identifier: str,
    expected_state: str,
    new_state: str
) -> dict:
    with _JOURNAL_LOCK:
        record = load_transaction(identifier)
        if record["state"] != expected_state:
            raise RuntimeError("transaction_state_changed")
        if new_state not in TRANSITIONS[expected_state]:
            raise ValueError("invalid_transaction_transition")
        updated = dict(record)
        updated["state"] = new_state
        updated["updated_at"] = _utc_now()
        updated["revision"] += 1
        _write_record(updated, create=False)
        return updated
