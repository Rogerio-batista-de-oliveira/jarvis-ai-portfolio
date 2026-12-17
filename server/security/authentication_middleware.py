"""Fail-closed local API authentication middleware.
This module does not modify the FastAPI application
or initialize credentials at import time.
All HTTP routes are protected when installed.
WebSocket connections are disabled in version 1.
"""
from security.local_api_auth import (
    LocalAPIAuthenticator,
)
MIDDLEWARE_VERSION = 1
MAX_AUTHORIZATION_HEADER_BYTES = 71
UNAUTHORIZED_BODY = b'{"detail":"Unauthorized"}'
def _extract_authorization_headers(scope):
    """Preserve duplicate Authorization headers."""
    headers = scope.get("headers")
    if type(headers) not in (list, tuple):
        return None
    values = []
    for entry in headers:
        if type(entry) not in (list, tuple):
            return None
        if len(entry) != 2:
            return None
        name, value = entry
        if type(name) is not bytes:
            return None
        if type(value) is not bytes:
            return None
        if name.lower() != b"authorization":
            continue
        if values:
            return None
        if len(value) > MAX_AUTHORIZATION_HEADER_BYTES:
            return None
        try:
            decoded = value.decode(
                "ascii",
                errors="strict",
            )
        except UnicodeDecodeError:
            return None
        values.append(decoded)
    return values
async def _send_unauthorized(send):
    """Return a generic response without credential data."""
    await send({
        "type": "http.response.start",
        "status": 401,
        "headers": [
            (
                b"content-type",
                b"application/json",
            ),
            (
                b"content-length",
                str(
                    len(UNAUTHORIZED_BODY)
                ).encode("ascii"),
            ),
            (
                b"www-authenticate",
                b"Bearer",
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
        "body": UNAUTHORIZED_BODY,
        "more_body": False,
    })
class LocalAPIAuthenticationMiddleware:
    """Authenticate HTTP requests before application dispatch."""
    def __init__(
        self,
        app,
        authenticator: LocalAPIAuthenticator,
    ):
        if not callable(app):
            raise TypeError(
                "invalid_asgi_application"
            )
        if type(authenticator) is not LocalAPIAuthenticator:
            raise TypeError(
                "invalid_local_api_authenticator"
            )
        self._app = app
        self._authenticator = authenticator
    def __repr__(self):
        return (
            "LocalAPIAuthenticationMiddleware("
            "configured=True)"
        )
    async def __call__(
        self,
        scope,
        receive,
        send,
    ):
        scope_type = scope.get("type")
        # ASGI startup and shutdown events
        # are not HTTP requests.
        if scope_type == "lifespan":
            await self._app(
                scope,
                receive,
                send,
            )
            return
        # WebSocket support requires its own
        # authenticated transport policy.
        if scope_type == "websocket":
            await send({
                "type": "websocket.close",
                "code": 1008,
            })
            return
        if scope_type != "http":
            raise RuntimeError(
                "unsupported_asgi_scope"
            )
        authorized = False
        try:
            headers = (
                _extract_authorization_headers(
                    scope
                )
            )
            if headers is not None:
                authorized = (
                    self._authenticator.authenticate(
                        headers
                    ) is True
                )
        except Exception:
            authorized = False
        if not authorized:
            await _send_unauthorized(send)
            return
        # Do not forward the bearer credential
        # to application endpoints.
        sanitized_scope = dict(scope)
        sanitized_scope["headers"] = [
            (name, value)
            for name, value in scope["headers"]
            if name.lower() != b"authorization"
        ]
        await self._app(
            sanitized_scope,
            receive,
            send,
        )
