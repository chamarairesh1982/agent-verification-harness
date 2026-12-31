import pytest
from harness.sandbox_gate import (
    CapabilityEvidence, GateDecision, REQUIRED_CONTROLS,
    evaluate_capabilities, require_execution_authorization,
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
