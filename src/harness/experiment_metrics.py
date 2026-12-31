"""Pure paired-study aggregation; never treats simulated results as real-agent evidence."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Literal

Verdict = Literal["APPROVE", "REWORK", "ABSTAIN", "INVALID"]
Condition = Literal["patch_aware", "patch_blind"]

@dataclass(frozen=True)
class Observation:
    task_id: str
    condition: Condition
    ground_truth_correct: bool
    verdict: Verdict
    security_eligible: bool = True

def summarize(rows: list[Observation]) -> dict:
    """Require one matched pair per task and fixed ground truth/eligibility."""
    pairs: dict[str, dict[str, Observation]] = {}
    for row in rows:
        if row.condition not in ("patch_aware", "patch_blind") or row.verdict not in (
            "APPROVE", "REWORK", "ABSTAIN", "INVALID"
        ) or not row.task_id:
            raise ValueError("INVALID_OBSERVATION")
        pair = pairs.setdefault(row.task_id, {})
        if row.condition in pair:
            raise ValueError("DUPLICATE_ARM")
        pair[row.condition] = row
    for pair in pairs.values():
        if set(pair) != {"patch_aware", "patch_blind"}:
            raise ValueError("UNPAIRED_TASK")
        a, b = pair["patch_aware"], pair["patch_blind"]
        if (a.ground_truth_correct, a.security_eligible) != (
            b.ground_truth_correct, b.security_eligible
        ):
            raise ValueError("MISMATCHED_GROUND_TRUTH")
    result = {}
    for arm in ("patch_aware", "patch_blind"):
        eligible = [p[arm] for p in pairs.values() if p[arm].security_eligible]
        faulty = [r for r in eligible if not r.ground_truth_correct]
        correct = [r for r in eligible if r.ground_truth_correct]
        def rate(numerator: int, denominator: int):
            return None if denominator == 0 else numerator / denominator
        result[arm] = {
            "eligible": len(eligible),
            "blocked": len(pairs) - len(eligible),
            "faulty_total": len(faulty),
            "correct_total": len(correct),
            "faulty_approvals": sum(r.verdict == "APPROVE" for r in faulty),
            "correct_reworks": sum(r.verdict == "REWORK" for r in correct),
            "faulty_approval_rate": rate(
                sum(r.verdict == "APPROVE" for r in faulty), len(faulty)),
            "unnecessary_rework_rate": rate(
                sum(r.verdict == "REWORK" for r in correct), len(correct)),
            "abstentions": sum(r.verdict == "ABSTAIN" for r in eligible),
            "invalid": sum(r.verdict == "INVALID" for r in eligible),
            "decision_coverage": rate(
                sum(r.verdict in ("APPROVE", "REWORK") for r in eligible), len(eligible)),
        }
    result["paired_tasks"] = len(pairs)
    result["paired_disagreements"] = sum(
        p["patch_aware"].verdict != p["patch_blind"].verdict
        for p in pairs.values() if p["patch_aware"].security_eligible
    )
    return result
