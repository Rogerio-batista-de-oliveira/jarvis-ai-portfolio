"""Local API authentication.
This module validates a separately provisioned
local API credential.
Importing this module does not generate credentials,
read configuration, start a server or open databases.
"""
import hmac
import os
import re
import secrets
from collections.abc import Mapping, Sequence
AUTHENTICATION_VERSION = 1
TOKEN_ENVIRONMENT_VARIABLE = "JARVIS_LOCAL_API_TOKEN"
TOKEN_BYTES = 32
TOKEN_LENGTH = TOKEN_BYTES * 2
MAX_AUTHORIZATION_HEADER_LENGTH = 128
_TOKEN_PATTERN = re.compile(
    r"[0-9a-f]{64}",
    flags=re.ASCII,
)
_AUTHORIZATION_PATTERN = re.compile(
    r"Bearer ([0-9a-f]{64})",
    flags=re.ASCII | re.IGNORECASE,
)
class AuthenticationConfigurationError(RuntimeError):
    """Authentication configuration is unavailable."""
def is_valid_token(value: object) -> bool:
    if type(value) is not str:
        return False
    if len(value) != TOKEN_LENGTH:
        return False
    return _TOKEN_PATTERN.fullmatch(value) is not None
def generate_local_api_token() -> str:
    """Explicitly generate a new 256-bit credential."""
    return secrets.token_hex(TOKEN_BYTES)
def load_configured_token(
    environment: Mapping[str, str] | None = None,
) -> str:
    """Load a configured credential or fail closed."""
    if environment is None:
        environment = os.environ
    value = environment.get(
        TOKEN_ENVIRONMENT_VARIABLE
    )
    if not is_valid_token(value):
        raise AuthenticationConfigurationError(
            "local_api_authentication_not_configured"
        )
    return value
def extract_bearer_token(
    authorization_headers: Sequence[str],
) -> str | None:
    """Accept exactly one well-formed Authorization value."""
    if not isinstance(
        authorization_headers,
        (list, tuple),
    ):
        return None
    if len(authorization_headers) != 1:
        return None
    header = authorization_headers[0]
    if type(header) is not str:
        return None
    if len(header) > MAX_AUTHORIZATION_HEADER_LENGTH:
        return None
    match = _AUTHORIZATION_PATTERN.fullmatch(
        header
    )
    if match is None:
        return None
    token = match.group(1)
    if not is_valid_token(token):
        return None
    return token
def verify_bearer_token(
    authorization_headers: Sequence[str],
    configured_token: str,
) -> bool:
    """Verify a request credential without revealing it."""
    if not is_valid_token(configured_token):
        return False
    submitted_token = extract_bearer_token(
        authorization_headers
    )
    if submitted_token is None:
        return False
    return hmac.compare_digest(
        submitted_token,
        configured_token,
    )
class LocalAPIAuthenticator:
    """An explicitly configured local authentication service."""
    __slots__ = ("_token",)
    def __init__(
        self,
        configured_token: str,
    ):
        if not is_valid_token(configured_token):
            raise AuthenticationConfigurationError(
                "local_api_authentication_not_configured"
            )
        self._token = configured_token
    @classmethod
    def from_environment(
        cls,
        environment: Mapping[str, str] | None = None,
    ):
        return cls(
            load_configured_token(environment)
        )
    def authenticate(
        self,
        authorization_headers: Sequence[str],
    ) -> bool:
        return verify_bearer_token(
            authorization_headers,
            self._token,
        )
    def __repr__(self) -> str:
        return (
            "LocalAPIAuthenticator("
            "configured=True)"
        )
