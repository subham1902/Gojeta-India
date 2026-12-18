"""Address policy for outbound HTTP: host normalisation and the blocked ranges.

Pure functions, no I/O. Every IP-literal spelling (decimal, octal, hex, short, bracketed,
mapped, fullwidth, trailing dot) is turned into an address object before any decision is
made; the resolver is never trusted to normalise a literal.
"""

import ipaddress
import re
from collections.abc import Iterable

import idna

from gojeta.common.net.errors import TargetNotAllowedError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_BLOCKED_V4 = tuple(
    ipaddress.IPv4Network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)
# ::ffff:0:0/96 (IPv4-mapped) is not listed here: it is judged by the IPv4 list above.
# The other embedding ranges (IPv4-compatible, NAT64, 6to4, Teredo) are blocked outright,
# which is stricter than extracting and judging the embedded address.
_BLOCKED_V6 = tuple(
    ipaddress.IPv6Network(n)
    for n in (
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
        "::/96",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2002::/16",
        "2001::/32",
    )
)
_BLOCKED_V6_SINGLE = (ipaddress.IPv6Address("fd00:ec2::254"),)

_DENIED_NAMES = ("localhost", "localhost.localdomain")
_DENIED_SUFFIXES = (".localhost", ".internal", ".local")

_NUMERIC_LABEL = re.compile(r"[0-9]+|0[xX][0-9a-fA-F]*")
_ASCII_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _unmap(ip: IPAddress) -> IPAddress:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_blocked_ip(ip: IPAddress) -> bool:
    """True if `ip` is in a range outbound requests must never reach."""
    ip = _unmap(ip)
    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in net for net in _BLOCKED_V4)
    return ip in _BLOCKED_V6_SINGLE or any(ip in net for net in _BLOCKED_V6)


def _parse_ipv4_legacy(host: str) -> ipaddress.IPv4Address:
    """inet_aton semantics: 1 to 4 parts, each decimal, 0octal or 0xhex; the last part fills
    the remaining bytes."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        raise ValueError("invalid IPv4 literal")
    numbers: list[int] = []
    for part in parts:
        if not _NUMERIC_LABEL.fullmatch(part):
            raise ValueError("invalid IPv4 literal")
        try:
            if part[:2] in ("0x", "0X"):
                numbers.append(int(part, 0))
            elif len(part) > 1 and part.startswith("0"):
                numbers.append(int(part, 8))
            else:
                numbers.append(int(part, 10))
        except ValueError:
            raise ValueError("invalid IPv4 literal") from None
    *head, last = numbers
    if any(n > 255 for n in head) or last >= 256 ** (4 - len(head)):
        raise ValueError("invalid IPv4 literal")
    value = last
    for i, n in enumerate(head):
        value |= n << (8 * (3 - i))
    return ipaddress.IPv4Address(value)


def parse_host(host: str) -> IPAddress | str:
    """Normalise a URL host. Returns an address object for every IP-literal form, otherwise
    the lower-cased, IDNA-encoded name without a trailing dot. Raises ValueError for anything
    malformed, including IPv6 zone ids."""
    try:
        text = idna.uts46_remap(host.strip(), std3_rules=False, transitional=False)
    except (idna.IDNAError, UnicodeError) as exc:
        raise ValueError("invalid host") from exc
    if not text:
        raise ValueError("empty host")
    if text.startswith("[") or ":" in text:
        inner = text[1:-1] if text.startswith("[") and text.endswith("]") else text
        if "[" in inner or "]" in inner:
            raise ValueError("invalid IPv6 literal")
        if "%" in inner:
            raise ValueError("zone ids are not allowed")
        try:
            return _unmap(ipaddress.IPv6Address(inner))
        except ValueError:
            raise ValueError("invalid IPv6 literal") from None
    text = text.removesuffix(".")
    if not text or text.startswith("."):
        raise ValueError("empty label")
    if _NUMERIC_LABEL.fullmatch(text.rsplit(".", 1)[-1]):
        return _parse_ipv4_legacy(text)
    if text.isascii():
        if len(text) > 253 or not all(_ASCII_LABEL.fullmatch(p) for p in text.split(".")):
            raise ValueError("invalid host name")
        return text
    try:
        name = idna.encode(text, uts46=True).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError) as exc:
        raise ValueError("invalid host name") from exc
    return name.rstrip(".")


def is_denied_name(name: str) -> bool:
    """Names that are local by definition, refused before any lookup (defence in depth; the
    address check is what actually protects)."""
    return name in _DENIED_NAMES or name.endswith(_DENIED_SUFFIXES)


def check_resolved(addresses: Iterable[str], *, allow_loopback: bool = False) -> list[IPAddress]:
    """Parse every resolver answer and refuse the whole set if any answer is blocked.

    Returns the validated addresses, de-duplicated, in resolver order. `allow_loopback` exists
    for the test-only constructor and permits 127.0.0.0/8 and ::1 only.
    """
    result: list[IPAddress] = []
    for raw in addresses:
        try:
            ip = ipaddress.ip_address(raw.split("%", 1)[0])
        except ValueError:
            raise TargetNotAllowedError("invalid address") from None
        ip = _unmap(ip)
        if is_blocked_ip(ip) and not (allow_loopback and ip.is_loopback):
            raise TargetNotAllowedError("private address")
        if ip not in result:
            result.append(ip)
    return result
