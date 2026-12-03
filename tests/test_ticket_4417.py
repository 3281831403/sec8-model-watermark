"""Local checks covering every rule stated in ticket #4417."""

from __future__ import annotations

import pytest

from wmkit import (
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


def _raw(fields, sig=None):
    if sig is None:
        sig = signature(fields, SECRET)
    return "|".join(
        [
            str(fields["provider"]),
            str(fields["model"]),
            "keys=%d" % fields["keys"],
            "salt=%s" % fields["salt"],
            "sig=%s" % sig,
            "issued=%d" % fields["issued"],
        ]
    )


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


# --- folding: provider/model/salt/sig whitespace + lowercase -------------

def test_provider_model_salt_and_sig_accept_uppercase_with_spaces():
    folded = _fields()
    raw = "|".join(
        [
            "  ACME-Corp ",
            " WM-V2 ",
            "keys=10",
            "salt=0123456789ABCDEF0123456789ABCDEF",
            "sig=" + signature(folded, SECRET).upper(),
            "issued=1000",
        ]
    )
    result = verify(_state(), raw, _observation(folded), 1000, SECRET)
    assert result["verdict"] == "verified"
    assert result["state"]["attestations"]["acme-corp"] is not None


def test_uppercase_hex_salt_folds_in_parse_manifest():
    record = parse_manifest(_raw(_fields()))
    raw_upper = _raw(_fields()).replace(
        "0123456789abcdef0123456789abcdef",
        "0123456789ABCDEF0123456789ABCDEF",
    )
    assert parse_manifest(raw_upper)["salt"] == record["salt"]


# --- duplicate fields: last wins, no duplicate warning -------------------

def test_duplicate_field_last_wins_without_warning():
    raw = _raw(_fields(keys=10)) + "|keys=12"
    record = parse_manifest(raw)
    assert record["keys"] == 12
    assert record["warnings"] == []


def test_unknown_warnings_keep_input_order():
    raw = _raw(_fields()) + "|zz=1|aa=2|zz=3"
    assert parse_manifest(raw)["warnings"] == [
        "unknown:zz",
        "unknown:aa",
        "unknown:zz",
    ]


# --- keys bounds 8..256 ----------------------------------------------------

@pytest.mark.parametrize("count", [8, 256])
def test_keys_inclusive_bounds_pass(count):
    assert parse_manifest(_raw(_fields(keys=count)))["keys"] == count


@pytest.mark.parametrize("count", [7, 257])
def test_keys_outside_bounds_reject(count):
    with pytest.raises(ValueError):
        parse_manifest(_raw(_fields(keys=count)))


# --- validity window: expiry second itself is valid -----------------------

def test_expiry_boundary_second():
    fields = _fields()
    expires = 1000 + 86400
    on = verify(_state(), _raw(fields), _observation(fields), expires, SECRET)
    assert on["verdict"] == "verified"
    after = verify(_state(), _raw(fields), _observation(fields), expires + 1, SECRET)
    assert after["verdict"] == "rejected"
    assert after["codes"] == ("expired",)
    before = verify(_state(), _raw(fields), _observation(fields), 999, SECRET)
    assert before["codes"] == ("not-yet-valid",)


# --- revocation after the fact yields the revoked code --------------------

def test_revoked_manifest_gets_revoked_code():
    fields = _fields()
    state = verify(_state(), _raw(fields), _observation(fields), 1000, SECRET)["state"]
    state = revoke(state, "ACME-Corp")["state"]
    again = verify(state, _raw(fields), _observation(fields), 2000, SECRET)
    assert again["verdict"] == "rejected"
    assert again["codes"] == ("revoked",)
    assert again["attestation"] is None


# --- 90% inclusive, below half insufficient, rest tampered ---------------

def test_exactly_ninety_percent_passes():
    fields = _fields(keys=10)
    result = verify(_state(), _raw(fields), _observation(fields, hits=9), 1000, SECRET)
    assert result["verdict"] == "verified"
    assert result["attestation"]["matched"] == 9


def test_eighty_nine_percent_is_tampered():
    fields = _fields(keys=100)
    result = verify(_state(), _raw(fields), _observation(fields, hits=89), 1000, SECRET)
    assert result["codes"] == ("tampered",)


def test_below_half_is_insufficient_evidence():
    fields = _fields(keys=10)
    result = verify(_state(), _raw(fields), _observation(fields, hits=4), 1000, SECRET)
    assert result["codes"] == ("insufficient-evidence",)
    # exactly half is not "below half" -> tampered
    half = verify(_state(), _raw(fields), _observation(fields, hits=5), 1000, SECRET)
    assert half["codes"] == ("tampered",)


# --- observation prompt folding + duplicate trigger rejection -------------

def test_observation_prompt_folds_whitespace_and_case():
    parsed = parse_observation("  Acme-Corp#1 =>  A1B2 ; acme-corp#2=>b2 ")
    assert parsed == {"acme-corp#1": "a1b2", "acme-corp#2": "b2"}


def test_observation_duplicate_trigger_even_in_uppercase_rejected():
    with pytest.raises(ValueError):
        parse_observation("acme-corp#1=>a;ACME-CORP#1=>b")


def test_prompt_and_observation_limits():
    with pytest.raises(ValueError):
        parse_observation("x" * 65 + "=>a1b2")
    ok = ";".join("p%d=>a1b2" % i for i in range(256))
    assert len(parse_observation(ok)) == 256
    too_many = ";".join("q%d=>a1b2" % i for i in range(257))
    with pytest.raises(ValueError):
        parse_observation(too_many)


# --- fixed order: sig/window before observation parsing -------------------

def test_bad_signature_outranks_malformed_observation():
    fields = _fields()
    result = verify(_state(), _raw(fields, sig="f" * 64), "garbage!!!", 1000, SECRET)
    assert result["codes"] == ("bad-signature",)


def test_expired_outranks_malformed_observation():
    fields = _fields()
    result = verify(
        _state(), _raw(fields), "garbage!!!", 1000 + 86400 + 1, SECRET
    )
    assert result["codes"] == ("expired",)


def test_malformed_observation_still_raises_after_earlier_stages_pass():
    fields = _fields()
    with pytest.raises(ValueError):
        verify(_state(), _raw(fields), "garbage!!!", 1000, SECRET)


def test_bad_signature_outranks_expiry_and_revocation():
    fields = _fields()
    state = verify(_state(), _raw(fields), _observation(fields), 1000, SECRET)["state"]
    state = revoke(state, "acme-corp")["state"]
    result = verify(
        state, _raw(fields, sig="f" * 64), _observation(fields),
        1000 + 86400 + 1, SECRET,
    )
    assert result["codes"] == ("bad-signature",)


# --- ledger discipline -----------------------------------------------------

def test_rejection_never_writes_and_input_state_untouched():
    state = _state()
    fields = _fields()
    rejected = verify(
        state, _raw(fields), _observation(fields, hits=4), 1000, SECRET
    )
    assert rejected["verdict"] == "rejected"
    assert state == _state()
    assert rejected["state"] == _state()
    good = verify(state, _raw(fields), _observation(fields), 1000, SECRET)
    assert state == _state()  # caller ledger still untouched on success
    assert good["state"]["attestations"]["acme-corp"]["matched"] == 10


def test_repeat_submission_uses_folded_identity():
    fields = _fields()
    first = verify(_state(), _raw(fields), _observation(fields), 1000, SECRET)
    upper_raw = "|".join(
        [
            " ACME-CORP ",
            "wm-v2",
            "keys=10",
            "salt=0123456789abcdef0123456789abcdef",
            "sig=" + signature(fields, SECRET),
            "issued=1000",
        ]
    )
    second = verify(first["state"], upper_raw, _observation(fields), 1001, SECRET)
    assert len(second["state"]["attestations"]) == 1
    assert "acme-corp" in second["state"]["attestations"]


# --- revoke idempotency, unknown provider code, summary read-only ----------

def test_revoke_idempotent_and_unknown_returns_code():
    fields = _fields()
    state = verify(_state(), _raw(fields), _observation(fields), 1000, SECRET)["state"]
    first = revoke(state, "  ACME-Corp ")
    assert first["changed"] == ("acme-corp",)
    assert first["codes"] == ()
    second = revoke(first["state"], "acme-corp")
    assert second["changed"] == ()
    assert second["codes"] == ("already-revoked",)
    assert second["state"] == first["state"]
    unknown = revoke(first["state"], "ghost-ltd")
    assert unknown["codes"] == ("unknown-provider",)
    assert unknown["changed"] == ()
    assert state["attestations"]["acme-corp"]["revoked"] is False


def test_summary_is_read_only():
    fields = _fields()
    state = verify(_state(), _raw(fields), _observation(fields), 1000, SECRET)["state"]
    snapshot = repr(state)
    assert summary(state) == {
        "attestations": 1,
        "active": 1,
        "revoked": 0,
        "keys": 10,
    }
    assert repr(state) == snapshot
