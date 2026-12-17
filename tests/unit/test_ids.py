import re

import pytest

from gojeta.common.ids import new_id


def test_new_id_format_and_order() -> None:
    a, b = new_id("prj"), new_id("prj")
    assert re.fullmatch(r"prj_[0-9A-HJKMNP-TV-Z]{26}", a)
    assert a[4:14] <= b[4:14]
    with pytest.raises(ValueError):
        new_id("PRJ")


@pytest.mark.parametrize("bad", ["", "p", "abcde", "pr1", "prj_", "PRJ"])
def test_new_id_rejects_bad_prefix(bad: str) -> None:
    with pytest.raises(ValueError):
        new_id(bad)


def test_new_ids_are_unique() -> None:
    assert len({new_id("org") for _ in range(1000)}) == 1000
