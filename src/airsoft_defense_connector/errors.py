"""Exceptions returned by the Airsoft Defence SDK."""


class ApiError(RuntimeError):
    """The API returned a non-2xx response, including a redirect."""

    def __init__(
        self,
        status_code: int,
        response: dict | list | None,
        retry_after: str | None,
    ) -> None:
        """Keep HTTP status, structured error details, and Retry-After metadata."""
        super().__init__(f"Airsoft Defence API returned HTTP {status_code}.")
        self.status_code = status_code
        self.response = response
        self.retry_after = retry_after


class TransportError(RuntimeError):
    """The connection failed or a successful API response could not be decoded."""
