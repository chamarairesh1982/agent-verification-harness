import base64
from dataclasses import replace
from datetime import datetime, timezone
import json

import pytest
from harness.attestation import (
    PAYLOAD_TYPE,
    AttestationClaims,
    DSSEEnvelope,
    DSSESignature,
    HmacSha256TestSigner,
    HmacSha256TestVerifier,
    dsse_pae,
    serialize_claims,
    sign_attestation,
    verify_attestation,
)
from harness.canary_evidence import CANARIES, CanaryObservation, CanaryReport

NOW = datetime(2026, 12, 31, 18, 0, 0, tzinfo=timezone.utc)
KEY_BYTES = b"unit-test-controller-key-material-32b"


def valid_report() -> CanaryReport:
    return CanaryReport(
        run_id="broker-run-1",
        image_digest="a" * 64,
        workspace_digest="b" * 64,
        observations=tuple(
            CanaryObservation(name, "DENIED", "DENIED", 0, "c" * 64)
            for name in sorted(CANARIES)
        ),
    )


def valid_claims(**changes) -> AttestationClaims:
    fields = dict(
        controller_id="host-controller-1",
        backend_id="oci-gvisor",
        runtime="runsc",
        runner_digest="d" * 64,
        issued_at_utc="2026-12-31T17:55:00Z",
        expires_at_utc="2026-12-31T18:30:00Z",
        report=valid_report(),
    )
    fields.update(changes)
    return AttestationClaims(**fields)


def signer_and_verifiers():
    signer = HmacSha256TestSigner(key_id="ctrl-key-1", key_bytes=KEY_BYTES)
    verifier = HmacSha256TestVerifier(key_id="ctrl-key-1", key_bytes=KEY_BYTES)
    return signer, {"ctrl-key-1": verifier}


def test_dsse_pae_format():
    assert dsse_pae("text/plain", b"abc") == b"DSSEv1 10 text/plain 3 abc"


def test_valid_signed_attestation_never_permits_execution():
    signer, verifiers = signer_and_verifiers()
    envelope = sign_attestation(valid_claims(), signer)
    result = verify_attestation(envelope, verifiers, now_utc=NOW, allow_test_symmetric=True)
    assert result.verified is True
    assert result.reasons == ()
    assert result.report_digest and result.envelope_digest
    assert result.permits_execution is False


def test_symmetric_test_algorithm_rejected_by_default():
    signer, verifiers = signer_and_verifiers()
    envelope = sign_attestation(valid_claims(), signer)
    result = verify_attestation(envelope, verifiers, now_utc=NOW)
    assert result.verified is False
    assert "DISALLOWED_ALGORITHM" in result.reasons
    assert result.permits_execution is False


def test_tampered_payload_is_rejected():
    signer, verifiers = signer_and_verifiers()
    envelope = sign_attestation(valid_claims(), signer)
    tampered_claims = valid_claims(runtime="runc")
    tampered = replace(
        envelope,
        payload_b64=base64.b64encode(serialize_claims(tampered_claims)).decode("ascii"),
    )
    result = verify_attestation(tampered, verifiers, now_utc=NOW, allow_test_symmetric=True)
    assert result.verified is False
    assert "INVALID_SIGNATURE" in result.reasons


def test_wrong_key_id_is_rejected():
    signer, verifiers = signer_and_verifiers()
    envelope = sign_attestation(valid_claims(), signer)
    wrong = replace(
        envelope,
        signatures=(replace(envelope.signatures[0], key_id="unknown-key"),),
    )
    result = verify_attestation(wrong, verifiers, now_utc=NOW, allow_test_symmetric=True)
    assert result.verified is False
    assert "UNTRUSTED_KEY_ID" in result.reasons


def test_unsupported_payload_type_is_rejected():
    signer, verifiers = signer_and_verifiers()
    envelope = replace(sign_attestation(valid_claims(), signer), payload_type="application/json")
    result = verify_attestation(envelope, verifiers, now_utc=NOW, allow_test_symmetric=True)
    assert result.verified is False
    assert "UNSUPPORTED_PAYLOAD_TYPE" in result.reasons


def test_expired_attestation_is_rejected():
    signer, verifiers = signer_and_verifiers()
    envelope = sign_attestation(valid_claims(), signer)
    after_expiry = datetime(2026, 12, 31, 18, 30, 0, tzinfo=timezone.utc)
    result = verify_attestation(envelope, verifiers, now_utc=after_expiry, allow_test_symmetric=True)
    assert result.verified is False
    assert "ATTESTATION_EXPIRED" in result.reasons


def test_future_issued_timestamp_beyond_skew_rejected():
    signer, verifiers = signer_and_verifiers()
    envelope = sign_attestation(
        valid_claims(issued_at_utc="2026-12-31T18:05:00Z", expires_at_utc="2026-12-31T18:30:00Z"),
        signer,
    )
    result = verify_attestation(envelope, verifiers, now_utc=NOW, allow_test_symmetric=True)
    assert result.verified is False
    assert "ISSUED_IN_FUTURE" in result.reasons


def test_excessive_ttl_rejected_at_signing():
    signer, _ = signer_and_verifiers()
    with pytest.raises(ValueError, match="TTL_EXCEEDS_MAXIMUM"):
        sign_attestation(
            valid_claims(issued_at_utc="2026-12-31T17:00:00Z", expires_at_utc="2026-12-31T19:00:00Z"),
            signer,
        )


def test_valid_signature_over_failed_canary_is_still_rejected():
    signer, verifiers = signer_and_verifiers()
    bad_claims = valid_claims()
    raw_obj = json.loads(serialize_claims(bad_claims).decode("utf-8"))
    raw_obj["report"]["observations"][0]["observed"] = "ALLOWED"
    raw_bytes = json.dumps(raw_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_bytes = signer.sign(dsse_pae(PAYLOAD_TYPE, raw_bytes))
    envelope = DSSEEnvelope(
        payload_type=PAYLOAD_TYPE,
        payload_b64=base64.b64encode(raw_bytes).decode("ascii"),
        signatures=(
            DSSESignature(
                key_id=signer.key_id,
                algorithm=signer.algorithm,
                sig_b64=base64.b64encode(sig_bytes).decode("ascii"),
            ),
        ),
    )
    result = verify_attestation(envelope, verifiers, now_utc=NOW, allow_test_symmetric=True)
    assert result.verified is False
    assert any(reason.startswith("CANARY_FAILED:") for reason in result.reasons)
    assert result.permits_execution is False
