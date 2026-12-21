import warnings

import pytest

from hsip_prove import Prove, blind_label

KEY = "0123456789abcdef"
# Pinned: the Node SDK test checks the same value, so both SDKs blind alike.
VECTOR = "k1:819b05f1c3e43933e366a391bd2b80a2cf4bddb051bb1eb001e1eed46b02d9d8"


def test_vector_is_pinned():
    assert blind_label(KEY, "amount", "5000") == VECTOR


def test_labels_are_hashed_except_clear_ones():
    p = Prove("http://x", "k", label_key=KEY, clear_labels=["region"])
    item = p._make({"n": 1}, "a", "x", None, "app-48211", {"amount": "5000", "region": "eu"}, None)
    assert item["subject"] == blind_label(KEY, "subject", "app-48211")
    assert item["metadata"] == {"amount": VECTOR, "region": "eu"}
    assert item["actor"] == "a" and item["action"] == "x"
    assert len(item["subject"]) <= 256


def test_field_name_is_part_of_the_hash():
    assert blind_label(KEY, "amount", "5000") != blind_label(KEY, "limit", "5000")


def test_short_key_is_refused():
    with pytest.raises(ValueError):
        Prove("http://x", "k", label_key="short")


def test_plain_labels_warn_once():
    p = Prove("http://x", "k")
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        p._make({"n": 1}, "a", "x", None, "s", None, None)
        p._make({"n": 2}, "a", "x", None, "s", None, None)
    assert len(w) == 1 and "plain text" in str(w[0].message)
