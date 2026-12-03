"""Model watermark verification: fold, sign, window, match, attest.

A verification walks eight ordered stages: parse manifest, verify signature,
check validity window, check revocation, derive the trigger set, parse the
observation, compare, and finally attest.  The signature and validity checks
run before the observation is parsed, so a malformed observation can only fail
a request that already passed every earlier stage.  A rejection never writes
the ledger, only a fully passing run writes one attestation, and the caller's
state object is never mutated.
"""

from __future__ import annotations

import hashlib
import hmac

TTL = 86400
KEYS_MIN = 8
KEYS_MAX = 256
SALT_MIN = 16
SALT_MAX = 64
SIG_LEN = 64
MAX_PAIRS = 256
PARTS_FOR_VERIFY = ("issued", "keys", "model", "provider", "salt")

_HEX = frozenset("0123456789abcdef")
_PROVIDER_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
_MODEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789._-")
_TARGET_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_-")
_MANIFEST_FIELDS = ("issued", "keys", "salt", "sig")


def _fold_provider(value):
    if not isinstance(value, str):
        raise ValueError("invalid provider")
    text = value.strip().lower()
    if not 2 <= len(text) <= 24 or any(ch not in _PROVIDER_CHARS for ch in text):
        raise ValueError("invalid provider")
    if not text[0].isalpha():
        raise ValueError("invalid provider")
    return text


def _fold_model(value):
    if not isinstance(value, str):
        raise ValueError("invalid model")
    text = value.strip().lower()
    if not 2 <= len(text) <= 32 or any(ch not in _MODEL_CHARS for ch in text):
        raise ValueError("invalid model")
    if not text[0].isalnum():
        raise ValueError("invalid model")
    return text


def _hex_field(value, low, high, label):
    if not isinstance(value, str):
        raise ValueError("invalid " + label)
    text = value.strip().lower()
    if not low <= len(text) <= high or any(ch not in _HEX for ch in text):
        raise ValueError("invalid " + label)
    return text


def _check_time(now):
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")


def _fold_target(value):
    if not isinstance(value, str):
        raise ValueError("invalid target")
    text = value.strip().lower()
    if not 1 <= len(text) <= 16 or any(ch not in _TARGET_CHARS for ch in text):
        raise ValueError("invalid target")
    return text


def _norm_prompt(value):
    if not isinstance(value, str):
        raise ValueError("invalid prompt")
    text = value.strip().lower()
    if not 1 <= len(text) <= 64:
        raise ValueError("invalid prompt")
    return text


def parse_manifest(raw):
    """Parse ``<provider>|<model>|keys=..|salt=..|sig=..|issued=..``.

    Provider, model and hex fields are whitespace-folded and lowercased.  When
    a known field appears more than once the last value wins silently; unknown
    field names only produce ``unknown:<name>`` warnings, kept in input order.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid manifest")
    parts = raw.split("|")
    if len(parts) < 2:
        raise ValueError("invalid manifest")
    provider = _fold_provider(parts[0])
    model = _fold_model(parts[1])
    seen = {}
    warnings = []
    for part in parts[2:]:
        part = part.strip()
        if not part:
            continue
        field, sep, value = part.partition("=")
        field = field.strip().lower()
        if not sep or not field:
            raise ValueError("invalid manifest")
        if field not in _MANIFEST_FIELDS:
            warnings.append("unknown:" + field)
            continue
        seen[field] = value.strip()
    for field in _MANIFEST_FIELDS:
        if field not in seen:
            raise ValueError("invalid manifest")
    keys = seen["keys"]
    if not (keys.isascii() and keys.isdigit()):
        raise ValueError("invalid manifest")
    count = int(keys)
    if not KEYS_MIN <= count <= KEYS_MAX:
        raise ValueError("invalid manifest")
    issued = seen["issued"]
    if not (issued.isascii() and issued.isdigit()):
        raise ValueError("invalid manifest")
    return {
        "provider": provider,
        "model": model,
        "keys": count,
        "salt": _hex_field(seen["salt"], SALT_MIN, SALT_MAX, "salt"),
        "sig": _hex_field(seen["sig"], SIG_LEN, SIG_LEN, "signature"),
        "issued": int(issued),
        "warnings": warnings,
    }


def signature(fields, secret):
    """Recompute the detached signature over the canonical five-line form."""
    if not isinstance(fields, dict) or not isinstance(secret, str) or not secret:
        raise ValueError("invalid signature input")
    for field in PARTS_FOR_VERIFY:
        if field not in fields:
            raise ValueError("invalid signature input")
    canonical = "\n".join(
        [
            str(fields["provider"]),
            str(fields["model"]),
            str(int(fields["keys"])),
            str(fields["salt"]),
            str(int(fields["issued"])),
        ]
    )
    return hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def parse_observation(raw):
    """Parse ``prompt=>target;...`` into a folded observation map."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid observation")
    out = {}
    for chunk in raw.split(";"):
        part = chunk.strip()
        if not part:
            continue
        prompt, sep, target = part.partition("=>")
        if not sep:
            raise ValueError("invalid observation")
        key = _norm_prompt(prompt)
        if key in out:
            raise ValueError("invalid observation")
        out[key] = _fold_target(target)
    if not out or len(out) > MAX_PAIRS:
        raise ValueError("invalid observation")
    return out


def watermark_keys(record):
    """Derive the expected trigger to target map for one manifest."""
    if not isinstance(record, dict):
        raise ValueError("invalid record")
    for field in PARTS_FOR_VERIFY:
        if field not in record:
            raise ValueError("invalid record")
    provider = _fold_provider(record["provider"])
    model = _fold_model(record["model"])
    count = record["keys"]
    if not isinstance(count, int) or isinstance(count, bool) or not KEYS_MIN <= count <= KEYS_MAX:
        raise ValueError("invalid keys")
    salt = _hex_field(record["salt"], SALT_MIN, SALT_MAX, "salt")
    out = {}
    for index in range(count):
        trigger = "%s#%d" % (provider, index)
        body = "%s|%s|%s|%d" % (salt, provider, model, index)
        out[trigger] = hashlib.sha256(body.encode("utf-8")).hexdigest()[:8]
    return out


def matched(expected, observed):
    """Count the triggers whose observed answer is the expected one."""
    if not isinstance(expected, dict) or not isinstance(observed, dict):
        raise ValueError("invalid observation")
    return sum(1 for key in sorted(expected) if observed.get(key) == expected[key])


def _check_state(state):
    if not isinstance(state, dict):
        raise ValueError("invalid state")
    for field in ("attestations", "alerts"):
        if not isinstance(state.get(field), dict):
            raise ValueError("invalid state")
    for key, row in state["attestations"].items():
        if not isinstance(key, str) or not isinstance(row, dict):
            raise ValueError("invalid state")
        if not isinstance(row.get("model"), str):
            raise ValueError("invalid state")
        for field in ("keys", "issued", "expires_at", "matched"):
            if not isinstance(row.get(field), int) or isinstance(row.get(field), bool):
                raise ValueError("invalid state")
        if not isinstance(row.get("revoked"), bool):
            raise ValueError("invalid state")


def _copy(state):
    return {
        "attestations": {key: dict(row) for key, row in state["attestations"].items()},
        "alerts": dict(state["alerts"]),
    }


def _rejected(state, code):
    return {
        "verdict": "rejected",
        "codes": (code,),
        "state": _copy(state),
        "attestation": None,
    }


def verify(state, manifest, observation, now, secret):
    """Run the ordered watermark verification and attest only on success."""
    _check_state(state)
    _check_time(now)
    if not isinstance(manifest, str):
        raise ValueError("invalid manifest")
    if not isinstance(observation, str):
        raise ValueError("invalid observation")
    if not isinstance(secret, str) or not secret:
        raise ValueError("invalid secret")
    # Stage 1: parse the manifest.
    record = parse_manifest(manifest)
    fields = {field: record[field] for field in PARTS_FOR_VERIFY}
    # Stage 2: signature; a forged signature outranks every other reason.
    expected_sig = signature(fields, secret)
    if not hmac.compare_digest(expected_sig, record["sig"]):
        return _rejected(state, "bad-signature")
    # Stage 3: validity window (the expiry second itself stays valid).
    expires_at = record["issued"] + TTL
    if now < record["issued"]:
        return _rejected(state, "not-yet-valid")
    if now > expires_at:
        return _rejected(state, "expired")
    # Stage 4: revocation ledger.
    previous = state["attestations"].get(record["provider"])
    if previous is not None and previous["revoked"]:
        return _rejected(state, "revoked")
    # Stage 5: derive the expected trigger set.
    expected = watermark_keys(fields)
    # Stage 6: only now is the observation allowed to fail parsing.
    observed = parse_observation(observation)
    # Stage 7: compare against the inclusive 90% threshold.
    hits = matched(expected, observed)
    row = {
        "model": record["model"],
        "keys": record["keys"],
        "issued": record["issued"],
        "expires_at": expires_at,
        "revoked": False,
        "matched": hits,
    }
    if hits * 10 < record["keys"] * 9:
        code = "insufficient-evidence" if hits * 2 < record["keys"] else "tampered"
        return _rejected(state, code)
    # Stage 8: success writes exactly one attestation on a copied ledger.
    new = _copy(state)
    new["attestations"][record["provider"]] = row
    return {"verdict": "verified", "codes": (), "state": new, "attestation": dict(row)}


def revoke(state, provider):
    """Mark one attestation revoked; repeats and unknowns return codes."""
    _check_state(state)
    key = _fold_provider(provider)
    row = state["attestations"].get(key)
    if row is None:
        return {"state": _copy(state), "changed": (), "codes": ("unknown-provider",)}
    if row["revoked"]:
        return {"state": _copy(state), "changed": (), "codes": ("already-revoked",)}
    new = _copy(state)
    new["attestations"][key]["revoked"] = True
    new["alerts"][key] = new["alerts"].get(key, 0) + 1
    return {"state": new, "changed": (key,), "codes": ()}


def summary(state):
    """Summarise the attestation ledger without mutating it."""
    _check_state(state)
    rows = state["attestations"]
    revoked = sum(1 for row in rows.values() if row["revoked"])
    return {
        "attestations": len(rows),
        "active": len(rows) - revoked,
        "revoked": revoked,
        "keys": sum(row["keys"] for row in rows.values()),
    }
