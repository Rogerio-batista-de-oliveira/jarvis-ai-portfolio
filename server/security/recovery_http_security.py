"""HTTP request protection for dedicated recovery endpoints.
Mount inside the global authentication middleware.
This module does not authorize or execute recovery.
"""
import asyncio
import json
import re
RECOVERY_HTTP_SECURITY_VERSION = 1
MAX_RECOVERY_BODY_BYTES = 4096
MAX_RECOVERY_BODY_MESSAGES = 128
RECOVERY_BODY_TIMEOUT_SECONDS = 10
MAX_CONTENT_LENGTH_HEADER_BYTES = 20
class RecoveryHTTPError(ValueError):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status
        self.reason = reason
def _is_recovery_path(path):
    return (
        type(path) is str
        and (
            path == "/recovery"
            or path.startswith("/recovery/")
        )
    )
def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(
                "duplicate_json_key"
            )
        result[key] = value
    return result
def _reject_json_constant(value):
    raise ValueError(
        "invalid_json_constant"
    )
def _parse_finite_float(value):
    import math
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(
            "non_finite_json_number"
        )
    return result
MAX_RECOVERY_JSON_DEPTH = 32
def _validate_json_depth(value):
    """Reject excessive JSON nesting before parsing."""
    if type(value) is bytes:
        value = value.decode("utf-8", errors="strict")
    if type(value) is not str:
        raise ValueError("invalid_json_input")
    stack = []
    in_string = False
    escaped = False
    for character in value:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "{[":
            stack.append(character)
            if len(stack) > MAX_RECOVERY_JSON_DEPTH:
                raise ValueError("json_depth_exceeded")
        elif character in "}]":
            if not stack:
                raise ValueError("invalid_json_structure")
            expected = "{" if character == "}" else "["
            if stack[-1] != expected:
                raise ValueError("invalid_json_structure")
            stack.pop()
    if in_string or escaped or stack:
        raise ValueError("invalid_json_structure")
    return value
def _validate_json_body(body):
    try:
        decoded = body.decode(
            "utf-8",
            errors="strict",
        )
        result = json.loads(
            _validate_json_depth(decoded),
            object_pairs_hook=(
                _reject_duplicate_keys
            ),
            parse_constant=(
                _reject_json_constant
            ),
            parse_float=(
                _parse_finite_float
            ),
        )
        if type(result) is not dict:
            raise ValueError(
                "json_object_required"
            )
    except (
        ValueError,
        TypeError,
        UnicodeError,
        RecursionError,
        OverflowError,
    ):
        raise RecoveryHTTPError(
            400,
            "invalid_recovery_json",
        ) from None
def _read_headers(scope):
    headers = scope.get(
        "headers",
        [],
    )
    if type(headers) not in (
        list,
        tuple,
    ):
        raise RecoveryHTTPError(
            400,
            "invalid_recovery_headers",
        )
    selected = {
        b"content-length": [],
        b"content-type": [],
        b"content-encoding": [],
        b"transfer-encoding": [],
    }
    for item in headers:
        if (
            type(item) not in (
                tuple,
                list,
            )
            or len(item) != 2
            or type(item[0]) is not bytes
            or type(item[1]) is not bytes
        ):
            raise RecoveryHTTPError(
                400,
                "invalid_recovery_headers",
            )
        name, value = item
        name = name.lower()
        if name in selected:
            selected[name].append(value)
    for values in selected.values():
        if len(values) > 1:
            raise RecoveryHTTPError(
                400,
                "duplicate_recovery_header",
            )
    return selected
def _validate_headers(scope):
    headers = _read_headers(scope)
    lengths = headers[b"content-length"]
    content_types = headers[b"content-type"]
    encodings = headers[b"content-encoding"]
    transfers = headers[b"transfer-encoding"]
    declared_length = None
    if lengths:
        raw = lengths[0]
        if (
            len(raw)
            > MAX_CONTENT_LENGTH_HEADER_BYTES
            or re.fullmatch(
                rb"[0-9]+",
                raw,
            ) is None
        ):
            raise RecoveryHTTPError(
                400,
                "invalid_content_length",
            )
        declared_length = int(raw)
        if (
            declared_length
            > MAX_RECOVERY_BODY_BYTES
        ):
            raise RecoveryHTTPError(
                413,
                "recovery_body_too_large",
            )
    if transfers:
        if lengths:
            raise RecoveryHTTPError(
                400,
                "ambiguous_body_framing",
            )
        if (
            transfers[0].strip().lower()
            != b"chunked"
        ):
            raise RecoveryHTTPError(
                400,
                "unsupported_transfer_encoding",
            )
    if encodings:
        if (
            encodings[0].strip().lower()
            != b"identity"
        ):
            raise RecoveryHTTPError(
                415,
                "unsupported_content_encoding",
            )
    content_type = None
    if content_types:
        content_type = (
            content_types[0]
            .strip()
            .lower()
        )
        allowed_types = {
            b"application/json",
            b"application/json; charset=utf-8",
            b"application/json;charset=utf-8",
        }
        if content_type not in allowed_types:
            raise RecoveryHTTPError(
                415,
                "unsupported_recovery_content_type",
            )
    return declared_length, content_type
async def _collect_body(receive):
    chunks = []
    size = 0
    for _ in range(
        MAX_RECOVERY_BODY_MESSAGES
    ):
        message = await receive()
        if type(message) is not dict:
            raise RecoveryHTTPError(
                400,
                "invalid_request_body",
            )
        if (
            message.get("type")
            == "http.disconnect"
        ):
            raise RecoveryHTTPError(
                400,
                "request_disconnected",
            )
        if (
            message.get("type")
            != "http.request"
        ):
            raise RecoveryHTTPError(
                400,
                "invalid_request_body",
            )
        chunk = message.get(
            "body",
            b"",
        )
        more = message.get(
            "more_body",
            False,
        )
        if (
            type(chunk) is not bytes
            or type(more) is not bool
        ):
            raise RecoveryHTTPError(
                400,
                "invalid_request_body",
            )
        size += len(chunk)
        if size > MAX_RECOVERY_BODY_BYTES:
            raise RecoveryHTTPError(
                413,
                "recovery_body_too_large",
            )
        chunks.append(chunk)
        if not more:
            return b"".join(chunks)
    raise RecoveryHTTPError(
        413,
        "too_many_request_body_messages",
    )
def _validate_body_contract(
    scope,
    body,
    declared_length,
    content_type,
):
    if (
        declared_length is not None
        and declared_length != len(body)
    ):
        raise RecoveryHTTPError(
            400,
            "content_length_mismatch",
        )
    method = scope.get("method")
    path = scope.get("path")
    if method in ("GET", "HEAD"):
        if body:
            raise RecoveryHTTPError(
                400,
                "unexpected_recovery_body",
            )
        return
    if method == "POST":
        if path.endswith("/cancel"):
            if body:
                raise RecoveryHTTPError(
                    400,
                    "unexpected_recovery_body",
                )
            return
        if content_type is None:
            raise RecoveryHTTPError(
                415,
                "recovery_json_required",
            )
        if not body:
            raise RecoveryHTTPError(
                400,
                "recovery_body_required",
            )
        _validate_json_body(body)
        return
    if body:
        raise RecoveryHTTPError(
            400,
            "unexpected_recovery_body",
        )
async def _send_error(
    send,
    status,
    reason,
):
    body = json.dumps(
        {"detail": reason},
        separators=(",", ":"),
    ).encode("utf-8")
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [
            (
                b"content-type",
                b"application/json",
            ),
            (
                b"content-length",
                str(len(body)).encode("ascii"),
            ),
            (
                b"cache-control",
                b"no-store",
            ),
            (
                b"x-content-type-options",
                b"nosniff",
            ),
        ],
    })
    await send({
        "type": "http.response.body",
        "body": body,
        "more_body": False,
    })
class RecoveryHTTPSecurityMiddleware:
    def __init__(self, app):
        if not callable(app):
            raise TypeError(
                "invalid_asgi_application"
            )
        self.app = app
    async def __call__(
        self,
        scope,
        receive,
        send,
    ):
        if (
            scope.get("type") != "http"
            or not _is_recovery_path(
                scope.get("path")
            )
        ):
            await self.app(
                scope,
                receive,
                send,
            )
            return
        try:
            length, content_type = (
                _validate_headers(scope)
            )
            body = await asyncio.wait_for(
                _collect_body(receive),
                timeout=(
                    RECOVERY_BODY_TIMEOUT_SECONDS
                ),
            )
            _validate_body_contract(
                scope,
                body,
                length,
                content_type,
            )
        except TimeoutError:
            await _send_error(
                send,
                408,
                "recovery_request_timeout",
            )
            return
        except RecoveryHTTPError as error:
            await _send_error(
                send,
                error.status,
                error.reason,
            )
            return
        except Exception:
            await _send_error(
                send,
                400,
                "invalid_recovery_request",
            )
            return
        replayed = False
        async def replay_receive():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {
                    "type": "http.request",
                    "body": body,
                    "more_body": False,
                }
            return await receive()
        async def secure_send(message):
            if (
                message.get("type")
                == "http.response.start"
            ):
                message = dict(message)
                headers = [
                    (name, value)
                    for name, value
                    in message.get(
                        "headers",
                        [],
                    )
                    if name.lower() not in {
                        b"cache-control",
                        b"x-content-type-options",
                    }
                ]
                headers.extend([
                    (
                        b"cache-control",
                        b"no-store",
                    ),
                    (
                        b"x-content-type-options",
                        b"nosniff",
                    ),
                ])
                message["headers"] = headers
            await send(message)
        await self.app(
            scope,
            replay_receive,
            secure_send,
        )
