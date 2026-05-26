"""SDK-specific exceptions."""


class ValidinError(Exception):
    """Base exception for SDK errors."""


class ApiError(ValidinError):
    """Raised when the Validin API returns a non-success response."""

    def __init__(self, status_code: int, message: str, url: str):
        self.status_code = int(status_code)
        self.message = message
        self.url = url
        super().__init__(f"Validin API request failed: HTTP {status_code} {url}: {message}")
