"""Signed DSSE v1 provenance envelopes for host-owned canary reports.

This module provides cryptographic envelope verification and fail-closed
claim/TTL validation. It never executes containers or authorizes untrusted
candidate code execution.
"""
from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
import re
from typing import Protocol

from .canary_evidence import CanaryObservation, CanaryReport, assess_report
from .container_policy import ALLOWED_RUNTIMES

PAYLOAD_TYPE = "application/vnd.avh.canary-report+json"
ED25519_ALG = "ed25519"
TEST_HMAC_ALG = "hmac-sha256-test-only"
MAX_ENVELOPE_BYTES = 32 * 1024
MAX_CLOCK_SKEW_SECONDS = 60
MAX_TTL_SECONDS = 3600

_ID_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,128}$")
_HEX_RE = re.compile(r"^[a-f0-9]{64}$")
_CLAIMS_KEYS = frozenset({
    "controller_id", "backend_id", "runtime", "runner_digest",
    "issued_at_utc", "expires_at_utc", "report",
})
_REPORT_KEYS = frozenset({"run_id", "image_digest", "workspace_digest", "observations"})
_OBS_KEYS = frozenset({"name", "expected", "observed", "exit_code", "evidence_digest"})


class SignatureSigner(Protocol):
    key_id: str
    algorithm: str

    def sign(self, data: bytes) -> bytes: ...


class SignatureVerifier(Protocol):
    key_id: str
    algorithm: str

    def verify(self, data: bytes, signature: bytes) -> bool: ...


@dataclass(frozen=True)
class Ed25519Signer:
    """Asymmetric Ed25519 signer backed by the optional cryptography package."""

    key_id: str
    private_key_bytes: bytes
    algorithm: str = ED25519_ALG

    def sign(self, data: bytes) -> bytes:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        except ImportError as exc:
            raise RuntimeError("CRYPTOGRAPHY_PACKAGE_REQUIRED") from exc
        signer = Ed25519PrivateKey.from_private_bytes(self.private_key_bytes)
        return signer.sign(data)


@dataclass(frozen=True)
class Ed25519Verifier:
    """Asymmetric Ed25519 verifier backed by the optional cryptography package."""

    key_id: str
    public_key_bytes: bytes
    algorithm: str = ED25519_ALG

    def verify(self, data: bytes, signature: bytes) -> bool:
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except ImportError as exc:
            raise RuntimeError("CRYPTOGRAPHY_PACKAGE_REQUIRED") from exc
        verifier = Ed25519PublicKey.from_public_bytes(self.public_key_bytes)
        try:
            verifier.verify(signature, data)
        except InvalidSignature:
            return False
        return True


@dataclass(frozen=True)
class HmacSha256TestSigner:
    """Deterministic symmetric signer for offline unit tests only."""

    key_id: str
    key_bytes: bytes
    algorithm: str = TEST_HMAC_ALG

    def sign(self, data: bytes) -> bytes:
        return hmac.new(self.key_bytes, data, sha256).digest()


@dataclass(frozen=True)
class HmacSha256TestVerifier:
    """Deterministic symmetric verifier for offline unit tests only."""

    key_id: str
    key_bytes: bytes
    algorithm: str = TEST_HMAC_ALG

    def verify(self, data: bytes, signature: bytes) -> bool:
        expected = hmac.new(self.key_bytes, data, sha256).digest()
        return hmac.compare_digest(expected, signature)


@dataclass(frozen=True)
class AttestationClaims:
    controller_id: str
    backend_id: str
    runtime: str
    runner_digest: str
    issued_at_utc: str
    expires_at_utc: str
    report: CanaryReport


@dataclass(frozen=True)
class DSSESignature:
    key_id: str
    algorithm: str
    sig_b64: str


@dataclass(frozen=True)
class DSSEEnvelope:
    payload_type: str
    payload_b64: str
    signatures: tuple[DSSESignature, ...]


@dataclass(frozen=True)
class AttestationVerification:
    verified: bool
    reasons: tuple[str, ...]
    claims: AttestationClaims | None
    report_digest: str | None
    envelope_digest: str | None
    permits_execution: bool = False


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Return DSSE v1 Pre-Authentication Encoding bytes."""
    pt_bytes = payload_type.encode("utf-8")
    header = f"DSSEv1 {len(pt_bytes)} ".encode("ascii") + pt_bytes + f" {len(payload)} ".encode("ascii")
    return header + payload


def _parse_utc(timestamp: str) -> datetime:
    if not isinstance(timestamp, str) or not timestamp.endswith("Z"):
        raise ValueError("INVALID_UTC_TIMESTAMP")
    dt = datetime.fromisoformat(timestamp[:-1] + "+00:00")
    if dt.tzinfo is None:
        raise ValueError("INVALID_UTC_TIMESTAMP")
    return dt.astimezone(timezone.utc)


def serialize_claims(claims: AttestationClaims) -> bytes:
    """Canonical sorted JSON bytes for attestation claims."""
    payload = {
        "backend_id": claims.backend_id,
        "controller_id": claims.controller_id,
        "expires_at_utc": claims.expires_at_utc,
        "issued_at_utc": claims.issued_at_utc,
        "report": {
            "image_digest": claims.report.image_digest,
            "observations": [
                {
                    "evidence_digest": obs.evidence_digest,
                    "exit_code": obs.exit_code,
                    "expected": obs.expected,
                    "name": obs.name,
                    "observed": obs.observed,
                }
                for obs in sorted(claims.report.observations, key=lambda x: x.name)
            ],
            "run_id": claims.report.run_id,
            "workspace_digest": claims.report.workspace_digest,
        },
        "runner_digest": claims.runner_digest,
        "runtime": claims.runtime,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def parse_claims(raw: bytes) -> AttestationClaims:
    """Strictly parse canonical attestation claims JSON."""
    if len(raw) > MAX_ENVELOPE_BYTES:
        raise ValueError("PAYLOAD_TOO_LARGE")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or set(data) != _CLAIMS_KEYS:
        raise ValueError("INVALID_CLAIMS_SCHEMA")
    report_obj = data["report"]
    if not isinstance(report_obj, dict) or set(report_obj) != _REPORT_KEYS:
        raise ValueError("INVALID_REPORT_SCHEMA")
    raw_obs = report_obj["observations"]
    if not isinstance(raw_obs, list):
        raise ValueError("INVALID_OBSERVATIONS")
    observations: list[CanaryObservation] = []
    for item in raw_obs:
        if not isinstance(item, dict) or set(item) != _OBS_KEYS:
            raise ValueError("INVALID_OBSERVATION_SCHEMA")
        if (
            not isinstance(item["name"], str)
            or not isinstance(item["expected"], str)
            or not isinstance(item["observed"], str)
            or type(item["exit_code"]) is not int
            or not isinstance(item["evidence_digest"], str)
        ):
            raise ValueError("INVALID_OBSERVATION_TYPES")
        observations.append(
            CanaryObservation(
                name=item["name"],
                expected=item["expected"],
                observed=item["observed"],
                exit_code=item["exit_code"],
                evidence_digest=item["evidence_digest"],
            )
        )
    for key in ("controller_id", "backend_id", "runtime", "runner_digest", "issued_at_utc", "expires_at_utc"):
        if not isinstance(data[key], str):
            raise ValueError("INVALID_CLAIM_TYPES")
    for key in ("run_id", "image_digest", "workspace_digest"):
        if not isinstance(report_obj[key], str):
            raise ValueError("INVALID_REPORT_TYPES")
    report = CanaryReport(
        run_id=report_obj["run_id"],
        image_digest=report_obj["image_digest"],
        workspace_digest=report_obj["workspace_digest"],
        observations=tuple(observations),
    )
    return AttestationClaims(
        controller_id=data["controller_id"],
        backend_id=data["backend_id"],
        runtime=data["runtime"],
        runner_digest=data["runner_digest"],
        issued_at_utc=data["issued_at_utc"],
        expires_at_utc=data["expires_at_utc"],
        report=report,
    )


def _validate_claim_metadata(claims: AttestationClaims, now_utc: datetime | None) -> list[str]:
    reasons: list[str] = []
    if not _ID_RE.fullmatch(claims.controller_id):
        reasons.append("INVALID_CONTROLLER_ID")
    if not _ID_RE.fullmatch(claims.backend_id):
        reasons.append("INVALID_BACKEND_ID")
    if claims.runtime not in ALLOWED_RUNTIMES:
        reasons.append("INVALID_RUNTIME")
    if not _HEX_RE.fullmatch(claims.runner_digest):
        reasons.append("INVALID_RUNNER_DIGEST")
    try:
        issued = _parse_utc(claims.issued_at_utc)
        expires = _parse_utc(claims.expires_at_utc)
    except ValueError:
        reasons.append("INVALID_TIMESTAMP")
        return reasons
    ttl = (expires - issued).total_seconds()
    if ttl <= 0:
        reasons.append("INVALID_TTL")
    elif ttl > MAX_TTL_SECONDS:
        reasons.append("TTL_EXCEEDS_MAXIMUM")
    if now_utc is not None:
        ref = now_utc.astimezone(timezone.utc) if now_utc.tzinfo else now_utc.replace(tzinfo=timezone.utc)
        if (issued - ref).total_seconds() > MAX_CLOCK_SKEW_SECONDS:
            reasons.append("ISSUED_IN_FUTURE")
        if ref >= expires:
            reasons.append("ATTESTATION_EXPIRED")
    return reasons


def sign_attestation(claims: AttestationClaims, signer: SignatureSigner) -> DSSEEnvelope:
    """Sign validated claims into a DSSE v1 envelope."""
    meta_errors = _validate_claim_metadata(claims, now_utc=None)
    if meta_errors:
        raise ValueError("INVALID_CLAIMS:" + ",".join(sorted(set(meta_errors))))
    assessment = assess_report(claims.report)
    if not assessment.accepted:
        raise ValueError("INVALID_CANARY_REPORT:" + ",".join(assessment.reasons))
    payload = serialize_claims(claims)
    pae = dsse_pae(PAYLOAD_TYPE, payload)
    sig_bytes = signer.sign(pae)
    return DSSEEnvelope(
        payload_type=PAYLOAD_TYPE,
        payload_b64=base64.b64encode(payload).decode("ascii"),
        signatures=(
            DSSESignature(
                key_id=signer.key_id,
                algorithm=signer.algorithm,
                sig_b64=base64.b64encode(sig_bytes).decode("ascii"),
            ),
        ),
    )


def verify_attestation(
    envelope: DSSEEnvelope,
    trusted_verifiers: Mapping[str, SignatureVerifier],
    *,
    now_utc: datetime,
    allow_test_symmetric: bool = False,
) -> AttestationVerification:
    """Verify DSSE signature, claim metadata, TTL, and full 10-canary report."""
    if envelope.payload_type != PAYLOAD_TYPE:
        return AttestationVerification(False, ("UNSUPPORTED_PAYLOAD_TYPE",), None, None, None)
    try:
        payload = base64.b64decode(envelope.payload_b64.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        return AttestationVerification(False, ("INVALID_PAYLOAD_BASE64",), None, None, None)
    if len(payload) > MAX_ENVELOPE_BYTES:
        return AttestationVerification(False, ("PAYLOAD_TOO_LARGE",), None, None, None)
    if not envelope.signatures:
        return AttestationVerification(False, ("MISSING_SIGNATURES",), None, None, None)

    pae = dsse_pae(envelope.payload_type, payload)
    sig_valid = False
    sig_reasons: list[str] = []
    for sig in envelope.signatures:
        verifier = trusted_verifiers.get(sig.key_id)
        if verifier is None:
            sig_reasons.append("UNTRUSTED_KEY_ID")
            continue
        if sig.algorithm != verifier.algorithm:
            sig_reasons.append("ALGORITHM_MISMATCH")
            continue
        if sig.algorithm != ED25519_ALG and not (allow_test_symmetric and sig.algorithm == TEST_HMAC_ALG):
            sig_reasons.append("DISALLOWED_ALGORITHM")
            continue
        try:
            sig_bytes = base64.b64decode(sig.sig_b64.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError):
            sig_reasons.append("INVALID_SIGNATURE_BASE64")
            continue
        if verifier.verify(pae, sig_bytes):
            sig_valid = True
            break
        sig_reasons.append("INVALID_SIGNATURE")

    if not sig_valid:
        return AttestationVerification(
            False, tuple(sorted(set(sig_reasons or ["INVALID_SIGNATURE"]))), None, None, None
        )

    try:
        claims = parse_claims(payload)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return AttestationVerification(False, (str(exc) or "INVALID_CLAIMS",), None, None, None)

    reasons = _validate_claim_metadata(claims, now_utc=now_utc)
    assessment = assess_report(claims.report)
    if not assessment.accepted:
        reasons.extend(assessment.reasons)
    if reasons:
        return AttestationVerification(False, tuple(sorted(set(reasons))), claims, None, None)

    envelope_digest = sha256(pae).hexdigest()
    # Cryptographic verification establishes provenance, not candidate execution authorization.
    return AttestationVerification(True, (), claims, assessment.report_digest, envelope_digest, False)
