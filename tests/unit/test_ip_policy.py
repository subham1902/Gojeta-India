import ipaddress

import pytest

from gojeta.common.net.errors import TargetNotAllowedError
from gojeta.common.net.ip_policy import check_resolved, is_blocked_ip, parse_host

BLOCKED_V4 = [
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
]
BLOCKED_V6 = [
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    "::ffff:0:0/96",
    "::/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "2002::/16",
    "2001::/32",
]


def _edges(networks: list[str]) -> list[str]:
    out: list[str] = []
    for text in networks:
        net = ipaddress.ip_network(text)
        out += [str(net[0]), str(net[-1])]
    return out


@pytest.mark.parametrize("address", _edges(BLOCKED_V4 + BLOCKED_V6))
def test_first_and_last_address_of_every_blocked_range_is_blocked(address: str) -> None:
    assert is_blocked_ip(ipaddress.ip_address(address)) is True


@pytest.mark.parametrize(
    "address",
    [
        "64:ff9b::7f00:1",
        "2002:7f00:1::",
        "2001::1",
        "::127.0.0.1",
        "fd00:ec2::254",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "64:ff9b::808:808",
        "2002:808:808::",
    ],
)
def test_embedded_and_special_ipv6_forms_are_blocked(address: str) -> None:
    assert is_blocked_ip(ipaddress.ip_address(address)) is True


@pytest.mark.parametrize(
    "address",
    [
        "8.8.8.8",
        "203.0.113.10",
        "2606:4700:4700::1111",
        "2001:db8::1",
        "::ffff:8.8.8.8",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.0.1.0",
        "192.167.255.255",
        "192.169.0.0",
        "198.17.255.255",
        "198.20.0.0",
        "223.255.255.255",
    ],
)
def test_public_addresses_and_range_boundaries_are_allowed(address: str) -> None:
    assert is_blocked_ip(ipaddress.ip_address(address)) is False


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("2130706433", ipaddress.IPv4Address("127.0.0.1")),
        ("0177.0.0.1", ipaddress.IPv4Address("127.0.0.1")),
        ("0x7f.1", ipaddress.IPv4Address("127.0.0.1")),
        ("0x7f000001", ipaddress.IPv4Address("127.0.0.1")),
        ("127.1", ipaddress.IPv4Address("127.0.0.1")),
        ("127.0.1", ipaddress.IPv4Address("127.0.0.1")),
        ("127.0.0.1.", ipaddress.IPv4Address("127.0.0.1")),
        ("8.8.8.8", ipaddress.IPv4Address("8.8.8.8")),
        ("[::1]", ipaddress.IPv6Address("::1")),
        ("::1", ipaddress.IPv6Address("::1")),
        ("::ffff:127.0.0.1", ipaddress.IPv4Address("127.0.0.1")),
        ("[::ffff:7f00:1]", ipaddress.IPv4Address("127.0.0.1")),
        ("[2606:4700:4700::1111]", ipaddress.IPv6Address("2606:4700:4700::1111")),
        (
            "\uff11\uff12\uff17\uff0e\uff10\uff0e\uff10\uff0e\uff11",
            ipaddress.IPv4Address("127.0.0.1"),
        ),
        ("127\u30020\u30020\u30021", ipaddress.IPv4Address("127.0.0.1")),
        ("Example.COM.", "example.com"),
        ("example.com", "example.com"),
        ("b\u00fccher.example", "xn--bcher-kva.example"),
        ("LOCALHOST", "localhost"),
        ("\uff2c\uff2f\uff23\uff21\uff2c\uff28\uff2f\uff33\uff34", "localhost"),
    ],
)
def test_parse_host_normalises(host: str, expected: object) -> None:
    assert parse_host(host) == expected


@pytest.mark.parametrize(
    "host",
    [
        "fe80::1%eth0",
        "[fe80::1%eth0]",
        "[fe80::1%25eth0]",
        "",
        ".",
        "1.2.3.4.5",
        "256.1.1.1",
        "08.1.1.1",
        "0x",
        "4294967296",
        "example..com",
        "-bad.example",
        "[1.2.3.4]",
        "[::1",
        "exa mple.com",
        "a_b.example",
    ],
)
def test_parse_host_rejects_invalid(host: str) -> None:
    with pytest.raises(ValueError):
        parse_host(host)


def test_check_resolved_returns_addresses_and_strips_scope() -> None:
    got = check_resolved(["203.0.113.10", "2606:4700:4700::1111", "203.0.113.10"])
    assert got == [
        ipaddress.ip_address("203.0.113.10"),
        ipaddress.ip_address("2606:4700:4700::1111"),
    ]
    with pytest.raises(TargetNotAllowedError):
        check_resolved(["fe80::1%eth0"])


def test_check_resolved_refuses_if_any_answer_is_blocked() -> None:
    with pytest.raises(TargetNotAllowedError) as info:
        check_resolved(["203.0.113.10", "10.1.2.3"])
    assert "10.1.2.3" not in str(info.value)


def test_check_resolved_refuses_garbage() -> None:
    with pytest.raises(TargetNotAllowedError):
        check_resolved(["not-an-ip"])


def test_loopback_allowance_is_narrow() -> None:
    assert check_resolved(["127.0.0.1"], allow_loopback=True)
    assert check_resolved(["::1"], allow_loopback=True)
    for bad in ("10.0.0.5", "169.254.169.254", "192.168.1.1"):
        with pytest.raises(TargetNotAllowedError):
            check_resolved([bad], allow_loopback=True)
