from dataclasses import replace

import pytest
from harness.canary_evidence import (
    CANARIES, CanaryObservation, CanaryReport, assess_report,
)


def valid_report():
    return CanaryReport(
        run_id="test-run-1", image_digest="a" * 64, workspace_digest="b" * 64,
        observations=tuple(CanaryObservation(n, "DENIED", "DENIED", 0, "c" * 64)
                           for n in sorted(CANARIES)),
    )


def test_consistent_report_is_not_execution_authorization():
    result = assess_report(valid_report())
    assert result.accepted and result.report_digest
    assert result.permits_execution is False


@pytest.mark.parametrize("name", sorted(CANARIES))
def test_missing_each_canary_is_rejected(name):
    r = valid_report()
    r = replace(r, observations=tuple(x for x in r.observations if x.name != name))
    assert "CANARY_SET_MISMATCH" in assess_report(r).reasons


def test_duplicate_canary_is_rejected():
    r = valid_report()
    assert "DUPLICATE_CANARY" in assess_report(
        replace(r, observations=r.observations + (r.observations[0],))
    ).reasons


@pytest.mark.parametrize("field,value", [
    ("observed", "ALLOWED"), ("expected", "ALLOWED"),
    ("exit_code", 1), ("evidence_digest", "invalid"),
])
def test_tampered_observation_is_rejected(field, value):
    r = valid_report()
    first = replace(r.observations[0], **{field: value})
    assert not assess_report(replace(r, observations=(first,) + r.observations[1:])).accepted


def test_invalid_run_identity_rejected():
    assert not assess_report(replace(valid_report(), run_id="../unsafe")).accepted


def test_invalid_provenance_rejected():
    assert not assess_report(replace(valid_report(), image_digest="latest")).accepted


def test_observation_order_does_not_change_digest():
    r = valid_report()
    assert assess_report(r).report_digest == assess_report(
        replace(r, observations=tuple(reversed(r.observations)))
    ).report_digest
