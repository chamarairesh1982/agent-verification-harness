import pytest
from harness.experiment_metrics import Observation, summarize

def obs(task, arm, correct, verdict, eligible=True):
    return Observation(task, arm, correct, verdict, eligible)

def test_paired_error_rates_and_coverage():
    rows = [
        obs("bad", "patch_aware", False, "APPROVE"),
        obs("bad", "patch_blind", False, "REWORK"),
        obs("good", "patch_aware", True, "REWORK"),
        obs("good", "patch_blind", True, "APPROVE"),
    ]
    r = summarize(rows)
    assert r["paired_tasks"] == 2
    assert r["paired_disagreements"] == 2
    assert r["patch_aware"]["faulty_approval_rate"] == 1
    assert r["patch_blind"]["faulty_approval_rate"] == 0
    assert r["patch_aware"]["unnecessary_rework_rate"] == 1
    assert r["patch_blind"]["unnecessary_rework_rate"] == 0

def test_zero_denominators_are_undefined():
    r = summarize([obs("good", "patch_aware", True, "ABSTAIN"),
                   obs("good", "patch_blind", True, "INVALID")])
    assert r["patch_aware"]["faulty_approval_rate"] is None
    assert r["patch_aware"]["decision_coverage"] == 0
    assert r["patch_blind"]["invalid"] == 1

def test_blocked_pairs_excluded_from_error_denominators():
    r = summarize([obs("bad", "patch_aware", False, "APPROVE", False),
                   obs("bad", "patch_blind", False, "APPROVE", False)])
    assert r["patch_aware"]["eligible"] == 0
    assert r["patch_aware"]["blocked"] == 1
    assert r["patch_aware"]["faulty_approval_rate"] is None

def test_unpaired_rejected():
    with pytest.raises(ValueError, match="UNPAIRED_TASK"):
        summarize([obs("a", "patch_aware", True, "APPROVE")])

def test_duplicate_arm_rejected():
    with pytest.raises(ValueError, match="DUPLICATE_ARM"):
        summarize([obs("a", "patch_aware", True, "APPROVE"),
                   obs("a", "patch_aware", True, "REWORK")])

def test_mismatched_ground_truth_rejected():
    with pytest.raises(ValueError, match="MISMATCHED_GROUND_TRUTH"):
        summarize([obs("a", "patch_aware", True, "APPROVE"),
                   obs("a", "patch_blind", False, "REWORK")])
