"""Sanitized HTTP request validation responses."""
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
VALIDATION_SANITIZER_VERSION = 1
VALIDATION_ERROR_STATUS = 422
VALIDATION_ERROR_DETAIL = "invalid_request"
async def sanitized_request_validation_handler(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """Return a constant response without inspecting sensitive input."""
    return JSONResponse(
        status_code=VALIDATION_ERROR_STATUS,
        content={
            "detail": VALIDATION_ERROR_DETAIL,
        },
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
def install_validation_error_sanitizer(
    app: FastAPI,
) -> None:
    """Register the request validation handler before application startup."""
    if not isinstance(app, FastAPI):
        raise TypeError("invalid_fastapi_application")
    if app.middleware_stack is not None:
        raise RuntimeError("application_already_started")
    app.add_exception_handler(
        RequestValidationError,
        sanitized_request_validation_handler,
    )
