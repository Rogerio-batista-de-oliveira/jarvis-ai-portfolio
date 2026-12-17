"""Read-only transaction recovery diagnostics.
This module never moves files, modifies metadata,
or changes persistent journal states.
"""
import re
from pathlib import Path
from system_tools import file_system as fs
from system_tools import transaction_journal as journal
from system_tools.path_policy import is_path_allowed
MAX_REPORT_LIMIT = 1000
def _inspect_transaction_path(
    path: Path,
    record: dict
) -> str:
    """Inspect presence, safety and recorded identity."""
    journal._validate_storage_path(path)
    try:
        path.lstat()
    except FileNotFoundError:
        return "MISSING"
    fs._validate_internal_path(path)
    fs._validate_safe_tree(path)
    current = journal._capture_identity(path)
    if current != record["identity"]:
        return "IDENTITY_MISMATCH"
    return "MATCH"
def _inspect_metadata(
    record: dict,
    metadata: dict
) -> str:
    """Compare the current entry with both snapshots."""
    if record["version"] != 2:
        return "UNAVAILABLE"
    recovery = record["recovery"]
    key = recovery["metadata_key"]
    before = recovery["metadata_before"]
    after = recovery["metadata_after"]
    quarantine_path = Path(
        record["destination"]
        if record["operation"] == "delete"
        else record["source"]
    )
    for existing_key, entry in metadata.items():
        if (
            existing_key != key
            and Path(entry["quarantine_path"])
            == quarantine_path
        ):
            return "CONFLICT"
    current = metadata.get(key)
    matches_before = current == before
    matches_after = current == after
    if matches_before and matches_after:
        return "BOTH"
    if matches_before:
        return "BEFORE"
    if matches_after:
        return "AFTER"
    return "CONFLICT"
def _classify_transaction(
    state: str,
    source_status: str,
    destination_status: str,
    metadata_status: str
) -> tuple[str, str]:
    """Return a conservative, non-executable recommendation."""
    if state in journal.TERMINAL_STATES:
        return "TERMINAL", "transaction_already_closed"
    if "IDENTITY_MISMATCH" in (
        source_status,
        destination_status
    ):
        return "BLOCKED", "transaction_identity_mismatch"
    if source_status == "MATCH" and destination_status == "MATCH":
        return "BLOCKED", "both_paths_present"
    if source_status == "MISSING" and destination_status == "MISSING":
        return "BLOCKED", "both_paths_missing"
    if metadata_status == "UNAVAILABLE":
        return "MANUAL_REVIEW", "legacy_transaction_without_snapshots"
    if metadata_status == "CONFLICT":
        return "BLOCKED", "metadata_snapshot_conflict"
    if metadata_status == "BOTH":
        return "MANUAL_REVIEW", "metadata_snapshots_indistinguishable"
    if source_status == "MATCH" and destination_status == "MISSING":
        if (
            metadata_status == "BEFORE"
            and state in {
                "PREPARED",
                "FILE_MOVED",
                "RECOVERY_REQUIRED"
            }
        ):
            return "ROLLBACK_CANDIDATE", "original_state_observed"
        return "BLOCKED", "source_state_conflict"
    if source_status == "MISSING" and destination_status == "MATCH":
        if metadata_status == "AFTER":
            if state == "PREPARED":
                return "MANUAL_REVIEW", "unexpected_commit_sequence"
            return "COMPLETE_CANDIDATE", "committed_state_observed"
        if metadata_status == "BEFORE":
            if state == "METADATA_COMMITTED":
                return "BLOCKED", "committed_metadata_missing"
            return "METADATA_PENDING", "file_moved_metadata_pending"
    return "BLOCKED", "unrecognized_transaction_state"
def _diagnose_record(
    record: dict,
    metadata: dict
) -> dict:
    """Inspect one validated journal record."""
    result = {
        "transaction_id": record["transaction_id"],
        "operation": record["operation"],
        "state": record["state"],
        "version": record["version"],
        "revision": record["revision"],
        "source": record["source"],
        "destination": record["destination"],
        "source_status": None,
        "destination_status": None,
        "metadata_status": None,
        "decision": "BLOCKED",
        "reason": None,
        "read_only": True,
        "execution_authorized": False,
    }
    if record["state"] in journal.TERMINAL_STATES:
        result["decision"] = "TERMINAL"
        result["reason"] = "transaction_already_closed"
        return result
    try:
        source = Path(record["source"])
        destination = Path(record["destination"])
        journal._validate_operation_paths(
            record["operation"],
            record["source"],
            record["destination"]
        )
        journal._validate_storage_path(source)
        journal._validate_storage_path(destination)
        workspace_path = (
            source
            if record["operation"] == "delete"
            else destination
        )
        if not is_path_allowed(str(workspace_path)):
            raise RuntimeError("workspace_path_not_allowed")
        if source.resolve(strict=False) != source:
            raise RuntimeError("source_path_redirected")
        if destination.resolve(strict=False) != destination:
            raise RuntimeError("destination_path_redirected")
        result["source_status"] = (
            _inspect_transaction_path(source, record)
        )
        result["destination_status"] = (
            _inspect_transaction_path(destination, record)
        )
        result["metadata_status"] = (
            _inspect_metadata(record, metadata)
        )
        decision, reason = _classify_transaction(
            record["state"],
            result["source_status"],
            result["destination_status"],
            result["metadata_status"]
        )
        result["decision"] = decision
        result["reason"] = reason
    except Exception as error:
        result["decision"] = "BLOCKED"
        result["reason"] = "unsafe_or_unreadable_transaction"
        result["error_type"] = type(error).__name__
    return result
@fs._synchronized_quarantine
def diagnose_transaction(identifier: str) -> dict:
    """Diagnose one transaction without modifying storage."""
    with journal._JOURNAL_LOCK:
        try:
            record = journal.load_transaction(identifier)
            if record["state"] in journal.TERMINAL_STATES:
                metadata = {}
            else:
                metadata_path = (
                    fs._get_quarantine_metadata_path()
                )
                journal._validate_storage_path(metadata_path)
                metadata = (
                    fs._load_validated_quarantine_metadata()
                )
            result = _diagnose_record(
                record,
                metadata
            )
            result["success"] = (
                result["decision"] != "BLOCKED"
            )
            return result
        except Exception as error:
            return {
                "success": False,
                "read_only": True,
                "execution_authorized": False,
                "decision": "BLOCKED",
                "reason": "transaction_diagnosis_failed",
                "error_type": type(error).__name__,
            }
@fs._synchronized_quarantine
def diagnose_pending_transactions(
    limit: int = 100
) -> dict:
    """Inspect the journal without changing persistent state.
    The limit restricts returned details, not the scan.
    """
    if type(limit) is not int or not (
        1 <= limit <= MAX_REPORT_LIMIT
    ):
        return {
            "success": False,
            "read_only": True,
            "execution_authorized": False,
            "error": "invalid_report_limit",
        }
    report = {
        "success": False,
        "read_only": True,
        "execution_authorized": False,
        "complete": False,
        "recovery_required": None,
        "safe_to_continue": False,
        "terminal_count": 0,
        "pending_count": 0,
        "artifact_count": 0,
        "blocked_count": 0,
        "detail_count": 0,
        "limit": limit,
        "truncated": False,
        "counts": {},
        "transactions": [],
    }
    def add_detail(detail):
        report["detail_count"] += 1
        decision = detail["decision"]
        report["counts"][decision] = (
            report["counts"].get(decision, 0) + 1
        )
        if decision == "BLOCKED":
            report["blocked_count"] += 1
        if len(report["transactions"]) < limit:
            report["transactions"].append(detail)
    with journal._JOURNAL_LOCK:
        try:
            root = journal._journal_root()
            journal._validate_storage_path(root)
            metadata = None
            metadata_failed = False
            try:
                root.lstat()
            except FileNotFoundError:
                report["complete"] = True
            else:
                if not root.is_dir():
                    raise RuntimeError("invalid_journal_root")
                for item in root.iterdir():
                    try:
                        journal._validate_storage_path(item)
                        if not item.is_file():
                            raise RuntimeError(
                                "unexpected_journal_item"
                            )
                        if re.fullmatch(
                            r"[0-9a-f]{32}[.]json",
                            item.name
                        ) is None:
                            raise RuntimeError(
                                "unresolved_journal_artifact"
                            )
                        record = journal.load_transaction(
                            item.stem
                        )
                    except Exception as error:
                        report["artifact_count"] += 1
                        add_detail({
                            "name": item.name,
                            "decision": "BLOCKED",
                            "reason": "invalid_journal_artifact",
                            "error_type": type(error).__name__,
                            "read_only": True,
                            "execution_authorized": False,
                        })
                        continue
                    if record["state"] in journal.TERMINAL_STATES:
                        report["terminal_count"] += 1
                        continue
                    report["pending_count"] += 1
                    if metadata is None and not metadata_failed:
                        try:
                            journal._validate_storage_path(
                                fs._get_quarantine_metadata_path()
                            )
                            metadata = (
                                fs._load_validated_quarantine_metadata()
                            )
                        except Exception:
                            metadata_failed = True
                    if metadata_failed:
                        add_detail({
                            "transaction_id":
                                record["transaction_id"],
                            "state": record["state"],
                            "decision": "BLOCKED",
                            "reason": "invalid_quarantine_metadata",
                            "read_only": True,
                            "execution_authorized": False,
                        })
                        continue
                    add_detail(
                        _diagnose_record(record, metadata)
                    )
                report["complete"] = True
        except Exception as error:
            report["error"] = "journal_scan_failed"
            report["error_type"] = type(error).__name__
        report["truncated"] = (
            report["detail_count"] > limit
        )
        unresolved = (
            report["pending_count"] > 0
            or report["artifact_count"] > 0
        )
        if unresolved:
            report["recovery_required"] = True
        elif report["complete"]:
            report["recovery_required"] = False
        report["safe_to_continue"] = (
            report["complete"]
            and not unresolved
            and report["blocked_count"] == 0
        )
        report["success"] = (
            report["complete"]
            and report["blocked_count"] == 0
        )
    return report
