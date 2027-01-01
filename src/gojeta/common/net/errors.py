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


class HttpDnsError(HttpTransportError):
    """The host name did not resolve (or resolved to no address)."""


class HttpConnectError(HttpTransportError):
    """No TCP connection could be made to any resolved address."""


class HttpTlsError(HttpTransportError):
    """A TCP connection was made but the TLS handshake failed. ``certificate`` is True when
    certificate verification was the cause (for example a TLS-inspecting proxy re-signing)."""

    def __init__(self, reason: str, *, certificate: bool) -> None:
        super().__init__(reason)
        self.certificate = certificate
