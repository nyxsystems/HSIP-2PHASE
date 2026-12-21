import pytest

from hsip_prove import _es_number, aat_hash, acta_hash, jcs

# Pinned: sdk/prove-node/queue.test.mjs checks the same values, and the
# `hsip-proof acta-verify` / `aat-verify` hashes were cross-checked against them.
RECEIPT = {"payload": {"type": "t", "n": 1.5, "s": [0.00001, True, None], "b": "\u00e9"},
           "signature": {"alg": "EdDSA", "kid": "k", "sig": "00"}}
ACTA = "875723d08a49a361d2f50fddf2ccab6f964516bbf8e33f4011e7c8f48d399290"
AAT = "a18fbc0bcef4f91fedea4a6ff70089101462846a93a65795324a14b10cb5c4d9"


@pytest.mark.parametrize("x,want", [(0.00001, "0.00001"), (1e-7, "1e-7"), (1e21, "1e+21"), (1e20, "100000000000000000000"),
                                    (123.456, "123.456"), (100.0, "100"), (-0.5, "-0.5"), (0.0, "0")])
def test_numbers_follow_ecmascript(x, want):
    assert _es_number(x) == want


def test_pinned_hashes():
    assert acta_hash(RECEIPT) == ACTA
    assert aat_hash({"a": 1e21, "batch": {"x": 1}}) == AAT


def test_jcs_sorts_and_nests():
    assert jcs({"b": [1, {"d": None, "c": True}], "a": "x"}) == '{"a":"x","b":[1,{"c":true,"d":null}]}'
