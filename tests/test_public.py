"""Public smoke tests for the model watermark verifier."""

from __future__ import annotations

import pytest

from wmkit import (
    matched,
    parse_manifest,
    parse_observation,
    revoke,
    signature,
    summary,
    verify,
    watermark_keys,
)

SECRET = "s3cr3t"


def _fields(provider="acme-corp", model="wm-v2", keys=10,
            salt="0123456789abcdef0123456789abcdef", issued=1000):
    return {
        "provider": provider,
        "model": model,
        "keys": keys,
        "salt": salt,
        "issued": issued,
    }


def _raw(fields, sig=None, extra=""):
    if sig is None:
        sig = signature(fields, SECRET)
    body = "|".join(
        [
            str(fields["provider"]),
            str(fields["model"]),
            "keys=%d" % fields["keys"],
            "salt=%s" % fields["salt"],
            "sig=%s" % sig,
            "issued=%d" % fields["issued"],
        ]
    )
    return body + extra


def _observation(fields, hits=None):
    expected = watermark_keys(fields)
    if hits is None:
        hits = len(expected)
    parts = []
    for index, key in enumerate(sorted(expected)):
        target = expected[key] if index < hits else "deadbeef"
        parts.append("%s=>%s" % (key, target))
    return ";".join(parts)


def _state():
    return {"attestations": {}, "alerts": {}}


def test_manifest_folding_and_warnings() -> None:
    folded = _fields()
    raw = "|".join(
        [
            "  ACME-Corp ",
            " WM-V2 ",
            "keys=10",
            "salt=0123456789ABCDEF0123456789ABCDEF",
            "sig=" + signature(folded, SECRET),
            "issued=1000",
            "keys=99",
            "zz=1",
        ]
    )
    record = parse_manifest(raw)
    assert record["provider"] == "acme-corp"
    assert record["model"] == "wm-v2"
    assert record["salt"] == "0123456789abcdef0123456789abcdef"
    # A repeated field takes the last value and raises no duplicate warning.
    assert record["keys"] == 99
    assert record["issued"] == 1000
    assert record["warnings"] == ["unknown:zz"]


def test_manifest_bounds() -> None:
    assert parse_manifest(_raw(_fields(keys=8)))["keys"] == 8
    assert parse_manifest(_raw(_fields(keys=256)))["keys"] == 256
    with pytest.raises(ValueError):
        parse_manifest(_raw(_fields(keys=7)))
    with pytest.raises(ValueError):
        parse_manifest(_raw(_fields(keys=257)))
    with pytest.raises(ValueError):
        parse_manifest(_raw(_fields(salt="0123456789abcde")))
    with pytest.raises(ValueError):
        parse_manifest(_raw(_fields(salt="0" * 65)))


def test_observation_normalisation_and_duplicates() -> None:
    parsed = parse_observation("  Acme-Corp#1 =>  A1B2 ; acme-corp#2=>b2 ")
    assert parsed == {"acme-corp#1": "a1b2", "acme-corp#2": "b2"}
    with pytest.raises(ValueError):
        parse_observation("acme-corp#1=>a;ACME-CORP#1=>b")
    with pytest.raises(ValueError):
        parse_observation("no-arrow")
    expected = watermark_keys(_fields(keys=10))
    assert matched(expected, parse_observation(_observation(_fields(keys=10), hits=3))) == 3


def test_verify_attests_once_without_touching_the_input() -> None:
    state = _state()
    fields = _fields()
    result = verify(state, _raw(fields), _observation(fields), 1000, SECRET)
    assert result["verdict"] == "verified"
    assert result["codes"] == ()
    assert result["attestation"]["matched"] == 10
    assert result["attestation"]["expires_at"] == 1000 + 86400
    assert result["state"]["attestations"]["acme-corp"]["model"] == "wm-v2"
    assert result["state"]["alerts"] == {}
    assert state == _state()


def test_revoke_is_idempotent() -> None:
    fields = _fields()
    state = verify(_state(), _raw(fields), _observation(fields), 1000, SECRET)["state"]
    first = revoke(state, "ACME-Corp")
    assert first["changed"] == ("acme-corp",)
    assert first["codes"] == ()
    assert first["state"]["alerts"] == {"acme-corp": 1}
    second = revoke(first["state"], "acme-corp")
    assert second["changed"] == ()
    assert second["codes"] == ("already-revoked",)
    assert second["state"] == first["state"]
    assert state["attestations"]["acme-corp"]["revoked"] is False
    assert summary(first["state"]) == {
        "attestations": 1,
        "active": 0,
        "revoked": 1,
        "keys": 10,
    }