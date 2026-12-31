"""Authenticate bounded canary evidence using a pre-shared trusted-controller key.

HMAC proves possession of a key, not that the underlying probe actually ran.
Keys must never be available to candidate agents or untrusted containers.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import re

_HEX = re.compile(r"^[a-f0-9]{64}$")
_ID = re.compile(r"^[a-zA-Z0-9_-]{1,128}$")


@dataclass(frozen=True)
class SignedEnvelope:
    version: int
    run_id: str
    runner_id: str
    payload_digest: str
    signature: str


def _message(version: int, run_id: str, runner_id: str, payload_digest: str) -> bytes:
    return json.dumps(
        {"version": version, "run_id": run_id, "runner_id": runner_id,
         "payload_digest": payload_digest},
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")


def _validate(version: int, run_id: str, runner_id: str, payload_digest: str, key: bytes) -> None:
    if version != 1 or not _ID.fullmatch(run_id) or not _ID.fullmatch(runner_id):
        raise ValueError("INVALID_ENVELOPE_IDENTITY")
    if not _HEX.fullmatch(payload_digest):
        raise ValueError("INVALID_PAYLOAD_DIGEST")
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("INVALID_KEY_MATERIAL")


def sign_envelope(*, run_id: str, runner_id: str, payload_digest: str, key: bytes) -> SignedEnvelope:
    """Use only in a trusted controller, never inside the untrusted workload."""
    _validate(1, run_id, runner_id, payload_digest, key)
    signature = hmac.new(key, _message(1, run_id, runner_id, payload_digest), sha256).hexdigest()
    return SignedEnvelope(1, run_id, runner_id, payload_digest, signature)


def verify_envelope(
    envelope: SignedEnvelope,
    *,
    expected_run_id: str,
    expected_runner_id: str,
    expected_payload_digest: str,
    key: bytes,
) -> bool:
    """Require caller-supplied expected identity and digest; never authorize execution."""
    try:
        _validate(envelope.version, envelope.run_id, envelope.runner_id, envelope.payload_digest, key)
        if not _HEX.fullmatch(envelope.signature):
            return False
        if envelope.run_id != expected_run_id or envelope.runner_id != expected_runner_id:
            return False
        if envelope.payload_digest != expected_payload_digest:
            return False
        expected = hmac.new(
            key, _message(envelope.version, envelope.run_id, envelope.runner_id,
                          envelope.payload_digest), sha256
        ).hexdigest()
        return hmac.compare_digest(expected, envelope.signature)
    except (ValueError, TypeError):
        return False
