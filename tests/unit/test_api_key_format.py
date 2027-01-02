import re

from gojeta.control_plane.api_keys.keys import (
    ALL_SCOPES,
    generate_api_key,
    is_well_formed,
    verify_api_key,
)


def test_key_format() -> None:
    k = generate_api_key("test", b"pepper")
    assert re.fullmatch(r"gjk_test_[A-Za-z0-9_-]{43}", k.full_key)
    assert k.prefix == k.full_key[:16]
    assert re.fullmatch(r"[0-9a-f]{64}", k.secret_hash)
    assert verify_api_key(k.full_key, k.secret_hash, b"pepper")
    assert not verify_api_key(k.full_key, k.secret_hash, b"other")


def test_keys_are_unique_and_repr_hides_secret() -> None:
    a, b = generate_api_key("dev", b"p"), generate_api_key("dev", b"p")
    assert a.full_key != b.full_key
    assert a.full_key not in repr(a) and a.secret_hash not in repr(a)


def test_prefix_is_16_chars_for_every_env() -> None:
    for env in ("dev", "test", "live"):
        k = generate_api_key(env, b"p")  # type: ignore[arg-type]
        assert len(k.prefix) == 16 and k.full_key.startswith(f"gjk_{env}_")
        assert is_well_formed(k.full_key)


def test_malformed_keys_rejected() -> None:
    assert not is_well_formed("gjk_test_short")
    assert not is_well_formed("x" * 60)
    assert not is_well_formed("gjk_prod_" + "A" * 43)
    assert not is_well_formed("gjk_test_" + "A" * 44)


def test_all_scopes() -> None:
    assert (
        len(ALL_SCOPES) == 22 and "members:admin" in ALL_SCOPES and "admin:killswitch" in ALL_SCOPES
    )
