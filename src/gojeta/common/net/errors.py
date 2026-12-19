"""Errors raised by the safe outbound HTTP client.

Messages are fixed, short categories. They never carry a resolved address, a URL, a header
or a response body, so they are safe to log and to map into connector errors.
"""


class HttpError(Exception):
    """Base class for every failure of `SafeHttpClient`."""


class TargetNotAllowedError(HttpError):
    """The URL, host, port or an address it resolved to is not allowed."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class SizeLimitError(HttpError):
    """The response is larger than the cap (raw or after decompression)."""


class HttpTimeoutError(HttpError):
    """DNS, connect, read or the overall deadline timed out."""


class HttpTransportError(HttpError):
    """Any other transport, TLS or protocol failure."""
