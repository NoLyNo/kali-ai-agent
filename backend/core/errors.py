"""Domain exceptions with uniform API error contract."""

from __future__ import annotations

from typing import Any


class AppError(Exception):
    code = "INTERNAL_ERROR"
    status_code = 500

    def __init__(self, message: str, context: dict[str, Any] | None = None):
        super().__init__(message)
        self.message = message
        self.context = context or {}

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "context": self.context}


class PolicyDenied(AppError):
    code = "POLICY_DENIED"
    status_code = 403


class Unauthorized(AppError):
    code = "UNAUTHORIZED"
    status_code = 401


class Forbidden(AppError):
    code = "FORBIDDEN"
    status_code = 403


class NotFound(AppError):
    code = "NOT_FOUND"
    status_code = 404


class ValidationError(AppError):
    code = "VALIDATION_ERROR"
    status_code = 422


class ToolUnavailable(AppError):
    code = "TOOL_UNAVAILABLE"
    status_code = 503


class ToolExecutionError(AppError):
    code = "TOOL_EXECUTION_ERROR"
    status_code = 502


class Conflict(AppError):
    code = "CONFLICT"
    status_code = 409


class TooManyRequests(AppError):
    code = "RATE_LIMITED"
    status_code = 429
