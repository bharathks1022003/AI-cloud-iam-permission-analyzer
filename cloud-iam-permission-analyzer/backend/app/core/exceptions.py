"""Application domain exceptions and HTTP error helpers."""

from __future__ import annotations

from fastapi import status


class AppError(Exception):
    """Base structured application error."""

    def __init__(self, message: str, status_code: int = status.HTTP_400_BAD_REQUEST, code: str = "BAD_REQUEST"):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


class AuthenticationError(AppError):
    def __init__(self, message: str = "Invalid credentials or expired session."):
        super().__init__(message, status.HTTP_401_UNAUTHORIZED, "AUTHENTICATION_FAILED")


class AuthorizationError(AppError):
    def __init__(self, message: str = "You do not have permission to perform this action."):
        super().__init__(message, status.HTTP_403_FORBIDDEN, "FORBIDDEN")


class NotFoundError(AppError):
    def __init__(self, message: str = "Requested resource was not found."):
        super().__init__(message, status.HTTP_404_NOT_FOUND, "NOT_FOUND")


class ConflictError(AppError):
    def __init__(self, message: str = "Resource conflict detected."):
        super().__init__(message, status.HTTP_409_CONFLICT, "CONFLICT")


class RateLimitError(AppError):
    def __init__(self, message: str = "Too many requests. Please slow down and try again."):
        super().__init__(message, status.HTTP_429_TOO_MANY_REQUESTS, "RATE_LIMITED")


class ValidationAppError(AppError):
    def __init__(self, message: str = "Validation failed."):
        super().__init__(message, 422, "VALIDATION_ERROR")


class ExternalServiceError(AppError):
    def __init__(self, message: str = "External cloud service error."):
        super().__init__(message, status.HTTP_502_BAD_GATEWAY, "EXTERNAL_SERVICE_ERROR")
