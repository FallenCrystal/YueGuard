"""Reference implementation of the frozen offline 8-digit HMAC unlock contract (PROJECT.md §4.2)."""

from __future__ import annotations

import hashlib
import hmac
import math
import time
from dataclasses import dataclass

OFFLINE_UNLOCK_SLOT_SECONDS: int = 300
SUPPORTED_UNLOCK_BUCKETS: tuple[int, ...] = (15, 30, 60)
OFFLINE_UNLOCK_MODULUS: int = 100_000_000


@dataclass(frozen=True)
class OfflineUnlockMatch:
    """Result of verifying an 8-digit offline unlock code."""

    duration_bucket_min: int
    matched_slot: int


def compute_slot(unix_now: float | int | None = None) -> int:
    """Return floor(unix_now / 300) without float division drift on large timestamps."""
    now = time.time() if unix_now is None else unix_now
    return math.floor(now) // OFFLINE_UNLOCK_SLOT_SECONDS


def _resolve_slot(
    *,
    unix_now: float | int | None,
    unix_now_sec: float | int | None,
    slot: int | None,
    slot_offset: int,
) -> int:
    if unix_now is not None and unix_now_sec is not None:
        raise ValueError("Specify at most one of 'unix_now' or 'unix_now_sec'")
    ts = unix_now if unix_now is not None else unix_now_sec
    base_slot = compute_slot(ts) if slot is None else int(slot)
    return base_slot + int(slot_offset)


def generate_offline_unlock_code(
    secret: str | bytes,
    device_id: str,
    duration_bucket_min: int,
    *,
    unix_now: float | int | None = None,
    unix_now_sec: float | int | None = None,
    slot: int | None = None,
    slot_offset: int = 0,
    validate_bucket: bool = True,
) -> str:
    """Generate the 8-decimal-digit offline HMAC-SHA256 unlock code per PROJECT.md §4.2."""
    if validate_bucket and duration_bucket_min not in SUPPORTED_UNLOCK_BUCKETS:
        raise ValueError(
            f"Unsupported duration_bucket_min={duration_bucket_min!r}; "
            f"expected one of {SUPPORTED_UNLOCK_BUCKETS}"
        )
    key = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    target_slot = _resolve_slot(
        unix_now=unix_now,
        unix_now_sec=unix_now_sec,
        slot=slot,
        slot_offset=slot_offset,
    )
    msg = f"{device_id}|{duration_bucket_min}|{target_slot}".encode("utf-8")
    mac = hmac.new(key, msg, hashlib.sha256).digest()
    val = int.from_bytes(mac[:4], "big") % OFFLINE_UNLOCK_MODULUS
    return f"{val:08d}"


def match_offline_unlock_code(
    secret: str | bytes,
    device_id: str,
    code: str,
    *,
    duration_bucket_min: int | None = None,
    unix_now: float | int | None = None,
    unix_now_sec: float | int | None = None,
    slot: int | None = None,
    slot_offset: int = 0,
) -> OfflineUnlockMatch | None:
    """Match an 8-digit ASCII code against `slot` and `slot - 1`."""
    if (
        not isinstance(code, str)
        or len(code) != 8
        or not code.isascii()
        or not code.isdigit()
    ):
        return None

    if duration_bucket_min is not None:
        if duration_bucket_min not in SUPPORTED_UNLOCK_BUCKETS:
            raise ValueError(
                f"Unsupported duration_bucket_min={duration_bucket_min!r}; "
                f"expected one of {SUPPORTED_UNLOCK_BUCKETS}"
            )
        buckets: tuple[int, ...] = (duration_bucket_min,)
    else:
        buckets = SUPPORTED_UNLOCK_BUCKETS

    cur_slot = _resolve_slot(
        unix_now=unix_now,
        unix_now_sec=unix_now_sec,
        slot=slot,
        slot_offset=slot_offset,
    )

    for candidate_slot in (cur_slot, cur_slot - 1):
        for bucket in buckets:
            expected = generate_offline_unlock_code(
                secret,
                device_id,
                bucket,
                slot=candidate_slot,
                validate_bucket=False,
            )
            if hmac.compare_digest(expected, code):
                return OfflineUnlockMatch(
                    duration_bucket_min=bucket,
                    matched_slot=candidate_slot,
                )
    return None


def verify_offline_unlock_code(
    secret: str | bytes,
    device_id: str,
    code: str,
    *,
    duration_bucket_min: int | None = None,
    unix_now: float | int | None = None,
    unix_now_sec: float | int | None = None,
    slot: int | None = None,
    slot_offset: int = 0,
    redeemed: set[tuple[int, str]] | None = None,
    record_redemption: bool = False,
) -> bool:
    """Return True iff the offline unlock code is valid (and unredeemed if set supplied)."""
    match = match_offline_unlock_code(
        secret,
        device_id,
        code,
        duration_bucket_min=duration_bucket_min,
        unix_now=unix_now,
        unix_now_sec=unix_now_sec,
        slot=slot,
        slot_offset=slot_offset,
    )
    if match is None:
        return False
    token = (match.matched_slot, code)
    if redeemed is not None:
        if token in redeemed:
            return False
        if record_redemption:
            redeemed.add(token)
    return True
