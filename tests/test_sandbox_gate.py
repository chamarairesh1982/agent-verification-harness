from datetime import datetime, timezone

import pytest
from harness.attestation import (
    AttestationClaims,
    HmacSha256TestSigner,
    HmacSha256TestVerifier,
    sign_attestation,
)
from harness.canary_evidence import CANARIES, CanaryObservation, CanaryReport
from harness.sandbox_gate import (
    CapabilityEvidence, GateDecision, REQUIRED_CONTROLS,
    evaluate_capabilities, evaluate_signed_attestation, require_execution_authorization,
)


def evidence(**changes):
    fields = dict(backend_id="local-disposable", runner_digest="sha256:test",
                  controller_id="independent-controller",
                  controls=REQUIRED_CONTROLS,
                  independently_validated=True,
                  canary_report_digest="sha256:canary")
    fields.update(changes)
    return CapabilityEvidence(**fields)


def test_missing_evidence_fails_closed():
    result = evaluate_capabilities(None)
    assert result.decision is GateDecision.DENY
    assert not result.permits_execution


@pytest.mark.parametrize("control", sorted(REQUIRED_CONTROLS))
def test_each_missing_control_fails_closed(control):
    result = evaluate_capabilities(evidence(controls=REQUIRED_CONTROLS - {control}))
    assert result.decision is GateDecision.DENY
    assert control in str(result.reasons)
    assert not result.permits_execution


@pytest.mark.parametrize("field", ["backend_id", "runner_digest", "controller_id", "canary_report_digest"])
def test_missing_provenance_fails_closed(field):
    assert evaluate_capabilities(evidence(**{field: ""})).decision is GateDecision.DENY


def test_unvalidated_evidence_fails_closed():
    assert evaluate_capabilities(evidence(independently_validated=False)).decision is GateDecision.DENY


def test_all_declared_controls_still_do_not_authorize_execution():
    result = evaluate_capabilities(evidence())
    assert result.decision is GateDecision.READY_FOR_INDEPENDENT_VALIDATION
    assert result.permits_execution is False


def test_execution_is_always_refused():
    with pytest.raises(PermissionError, match="UNTRUSTED_EXECUTION_NOT_IMPLEMENTED"):
        require_execution_authorization(evidence())


def _signed_envelope():
    key = b"sandbox-gate-test-key-material-32b"
    signer = HmacSha256TestSigner(key_id="gate-key-1", key_bytes=key)
    verifier = HmacSha256TestVerifier(key_id="gate-key-1", key_bytes=key)
    report = CanaryReport(
        run_id="gate-run-1",
        image_digest="a" * 64,
        workspace_digest="b" * 64,
        observations=tuple(
            CanaryObservation(n, "DENIED", "DENIED", 0, "c" * 64) for n in sorted(CANARIES)
        ),
    )
    claims = AttestationClaims(
        controller_id="host-controller-1",
        backend_id="oci-gvisor",
        runtime="runsc",
        runner_digest="d" * 64,
        issued_at_utc="2026-12-31T17:55:00Z",
        expires_at_utc="2026-12-31T18:30:00Z",
        report=report,
    )
    return sign_attestation(claims, signer), {"gate-key-1": verifier}


def test_signed_attestation_gate_passes_validation_without_authorizing_execution():
    envelope, verifiers = _signed_envelope()
    now = datetime(2026, 12, 31, 18, 0, 0, tzinfo=timezone.utc)
    result = evaluate_signed_attestation(
        envelope, verifiers, controls=REQUIRED_CONTROLS, now_utc=now, allow_test_symmetric=True
    )
    assert result.decision is GateDecision.READY_FOR_INDEPENDENT_VALIDATION
    assert result.permits_execution is False


def test_signed_attestation_gate_fails_closed_on_missing_or_untrusted():
    envelope, verifiers = _signed_envelope()
    now = datetime(2026, 12, 31, 18, 0, 0, tzinfo=timezone.utc)
    assert (
        evaluate_signed_attestation(None, verifiers, controls=REQUIRED_CONTROLS, now_utc=now).decision
        is GateDecision.DENY
    )
    assert (
        evaluate_signed_attestation(envelope, {}, controls=REQUIRED_CONTROLS, now_utc=now).decision
        is GateDecision.DENY
    )
    assert (
        evaluate_signed_attestation(
            envelope, verifiers, controls=REQUIRED_CONTROLS - {"no_network"},
            now_utc=now, allow_test_symmetric=True,
        ).decision
        is GateDecision.DENY
    )
