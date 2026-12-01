"""Public interface for the sec8-model-watermark exercise."""

from .watermark import (
    KEYS_MAX,
    KEYS_MIN,
    MAX_PAIRS,
    SALT_MAX,
    SALT_MIN,
    SIG_LEN,
    TTL,
    matched,
    parse_manifest,
    parse_observation,
    revoke,
    signature,
    summary,
    verify,
    watermark_keys,
)

__all__ = [
    "KEYS_MAX",
    "KEYS_MIN",
    "MAX_PAIRS",
    "SALT_MAX",
    "SALT_MIN",
    "SIG_LEN",
    "TTL",
    "matched",
    "parse_manifest",
    "parse_observation",
    "revoke",
    "signature",
    "summary",
    "verify",
    "watermark_keys",
]