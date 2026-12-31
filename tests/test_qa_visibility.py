import pytest

from harness.qa_visibility import (
    IsolationError, Visibility, prepare_qa_brief, qa_visible_payload,
)


BASE = {"requirements": "Free delivery at 50", "baseline": "original source"}
PATCH = {**BASE, "patch": "change > to >="}
META = dict(requirement="Free delivery at 50", baseline_commit="abc123",
            candidate_digest="sha256:example", isolation_attested=True)


def test_aware_receives_patch():
    brief = prepare_qa_brief(condition=Visibility.PATCH_AWARE, artifacts=PATCH, **META)
    assert qa_visible_payload(brief, PATCH) == PATCH


def test_blind_does_not_receive_patch_or_candidate_metadata():
    brief = prepare_qa_brief(condition=Visibility.PATCH_BLIND, artifacts=BASE, **META)
    visible = qa_visible_payload(brief, BASE)
    assert set(visible) == {"requirements", "baseline"}
    assert "sha256:example" not in str(visible)


@pytest.mark.parametrize("extra", ["patch", "candidate", "developer_notes", "developer_logs"])
def test_blind_rejects_leakage(extra):
    with pytest.raises(IsolationError):
        prepare_qa_brief(condition=Visibility.PATCH_BLIND,
                         artifacts={**BASE, extra: "leak"}, **META)


def test_unverified_isolation_refused():
    with pytest.raises(IsolationError):
        prepare_qa_brief(condition=Visibility.PATCH_BLIND, artifacts=BASE,
                         **{**META, "isolation_attested": False})


def test_tampered_frozen_inputs_refused():
    brief = prepare_qa_brief(condition=Visibility.PATCH_BLIND, artifacts=BASE, **META)
    with pytest.raises(IsolationError):
        qa_visible_payload(brief, {**BASE, "baseline": "modified"})


def test_missing_patch_refused_for_aware():
    with pytest.raises(IsolationError):
        prepare_qa_brief(condition=Visibility.PATCH_AWARE, artifacts=BASE, **META)


def test_unknown_condition_refused():
    with pytest.raises(IsolationError):
        prepare_qa_brief(condition="patch_blind", artifacts=BASE, **META)
