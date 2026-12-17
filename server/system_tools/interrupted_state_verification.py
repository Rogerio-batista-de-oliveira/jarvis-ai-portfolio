from pathlib import Path
from . import file_system as fs
from . import transaction_journal as journal
from . import transaction_recovery as recovery
from . import interrupted_recovery as interrupted
VERIFICATION_VERSION = 1
TERMINAL_EXPECTATIONS = {
    "COMPLETED": (
        "MISSING",
        "MATCH",
        "AFTER",
    ),
    "ROLLED_BACK": (
        "MATCH",
        "MISSING",
        "BEFORE",
    ),
}
def _base_result():
    return {
        "success": False,
        "verification_version": VERIFICATION_VERSION,
        "physical_state_verified": False,
        "metadata_verified": False,
        "authorization_verified": False,
        "terminal_state_verified": False,
        "read_only": True,
        "execution_authorized": False,
        "automatic_retry_allowed": False,
        "discard_authorized": False,
        "manual_review_required": True,
        "reason": "verification_blocked",
    }
def _valid_hex(value, length):
    return (
        type(value) is str
        and len(value) == length
        and all(
            character in "0123456789abcdef"
            for character in value
        )
    )
def _terminal_matches(
    state,
    source_status,
    destination_status,
    metadata_status,
):
    if type(state) is not str:
        return False
    expected = TERMINAL_EXPECTATIONS.get(
        state
    )
    if expected is None:
        return False
    return expected == (
        source_status,
        destination_status,
        metadata_status,
    )
@fs._synchronized_quarantine
def verify_interrupted_terminal_state(
    service,
    action_id,
    expected_plan_id,
    expected_transaction_id,
):
    result = _base_result()
    if not _valid_hex(
        expected_plan_id, 64
    ) or not _valid_hex(
        expected_transaction_id, 32
    ):
        result["reason"] = (
            "invalid_recovery_binding"
        )
        return result
    try:
        with journal._JOURNAL_LOCK:
            diagnosis = (
                service.diagnose_interrupted_recovery(
                    action_id
                )
            )
            if (
                type(diagnosis) is not dict
                or diagnosis.get("success") is not True
                or diagnosis.get("action_id")
                != action_id
                or diagnosis.get("plan_id")
                != expected_plan_id
                or diagnosis.get("transaction_id")
                != expected_transaction_id
            ):
                result["reason"] = (
                    "invalid_interrupted_diagnosis"
                )
                return result
            record = journal.load_transaction(
                expected_transaction_id
            )
            state = record["state"]
            if (
                record["transaction_id"]
                != expected_transaction_id
                or state != diagnosis.get(
                    "transaction_state"
                )
                or record["revision"]
                != diagnosis.get(
                    "transaction_revision"
                )
            ):
                result["reason"] = (
                    "transaction_binding_mismatch"
                )
                return result
            if (
                record["version"] != 2
                or state not in TERMINAL_EXPECTATIONS
            ):
                result["reason"] = (
                    "terminal_v2_transaction_required"
                )
                return result
            snapshot = (
                interrupted._read_authorizations(
                    expected_transaction_id
                )
            )
            # Missing authorization storage is
            # ambiguous and must remain blocked.
            if (
                snapshot is None
                or snapshot[
                    "clock_rollback_detected"
                ]
                or any(
                    item["state"]
                    in interrupted.ACTIVE_STATES
                    for item in snapshot["records"]
                )
            ):
                result["reason"] = (
                    "authorization_review_required"
                )
                return result
            result["authorization_verified"] = True
            source = Path(record["source"])
            destination = Path(
                record["destination"]
            )
            journal._validate_storage_path(
                source
            )
            journal._validate_storage_path(
                destination
            )
            fs._validate_internal_path(source)
            fs._validate_internal_path(destination)
            if (
                source.resolve(strict=False)
                != source
                or destination.resolve(strict=False)
                != destination
                or source == destination
            ):
                result["reason"] = (
                    "unsafe_transaction_paths"
                )
                return result
            metadata = (
                fs._load_validated_quarantine_metadata()
            )
            source_status = (
                recovery._inspect_transaction_path(
                    source,
                    record,
                )
            )
            destination_status = (
                recovery._inspect_transaction_path(
                    destination,
                    record,
                )
            )
            metadata_status = (
                recovery._inspect_metadata(
                    record,
                    metadata,
                )
            )
            expected = TERMINAL_EXPECTATIONS[
                state
            ]
            result["source_status"] = (
                source_status
            )
            result["destination_status"] = (
                destination_status
            )
            result["metadata_status"] = (
                metadata_status
            )
            result["physical_state_verified"] = (
                (source_status, destination_status)
                == expected[:2]
            )
            result["metadata_verified"] = (
                metadata_status == expected[2]
            )
            if not _terminal_matches(
                state,
                source_status,
                destination_status,
                metadata_status,
            ):
                result["reason"] = (
                    "terminal_state_inconsistent"
                )
                return result
            if (
                journal.load_transaction(
                    expected_transaction_id
                ) != record
                or fs._load_validated_quarantine_metadata()
                != metadata
                or interrupted._read_authorizations(
                    expected_transaction_id
                ) != snapshot
                or service.diagnose_interrupted_recovery(
                    action_id
                ) != diagnosis
            ):
                result["reason"] = (
                    "verification_snapshot_changed"
                )
                return result
            if not _terminal_matches(
                state,
                recovery._inspect_transaction_path(
                    source,
                    record,
                ),
                recovery._inspect_transaction_path(
                    destination,
                    record,
                ),
                recovery._inspect_metadata(
                    record,
                    fs._load_validated_quarantine_metadata(),
                ),
            ):
                result["reason"] = (
                    "physical_state_changed"
                )
                return result
            result.update({
                "success": True,
                "action_id": action_id,
                "plan_id": expected_plan_id,
                "transaction_id": expected_transaction_id,
                "transaction_state": state,
                "transaction_revision": record["revision"],
                "terminal_state_verified": True,
                "reason": (
                    "terminal_state_verified_review_required"
                ),
            })
            return result
    except Exception:
        result["reason"] = (
            "physical_verification_failed"
        )
        return result
