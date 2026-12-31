"""Validate reported sandbox canary observations without trusting the reporter.

This is an evidence consistency check, not proof that a canary actually ran.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import re

CANARIES = frozenset({
    "network_denied", "host_secret_denied", "peer_workspace_denied",
    "privilege_escalation_denied", "write_root_denied",
    "cpu_budget_enforced", "memory_budget_enforced",
    "pid_budget_enforced", "wall_time_enforced", "process_tree_cleaned",
})
_HEX = re.compile(r"^[a-f0-9]{64}$")


@dataclass(frozen=True)
class CanaryObservation:
    name: str
    expected: str
    observed: str
    exit_code: int
    evidence_digest: str


@dataclass(frozen=True)
class CanaryReport:
    run_id: str
    image_digest: str
    workspace_digest: str
    observations: tuple[CanaryObservation, ...]


@dataclass(frozen=True)
class CanaryAssessment:
    accepted: bool
    reasons: tuple[str, ...]
    report_digest: str | None
    permits_execution: bool = False


def assess_report(report: CanaryReport) -> CanaryAssessment:
    """Reject incomplete, duplicated, malformed or inconsistent reports."""
    errors: list[str] = []
    if not report.run_id or len(report.run_id) > 128 or not re.fullmatch(r"[a-zA-Z0-9_-]+", report.run_id):
        errors.append("INVALID_RUN_ID")
    if not _HEX.fullmatch(report.image_digest) or not _HEX.fullmatch(report.workspace_digest):
        errors.append("INVALID_PROVENANCE_DIGEST")
    names = [x.name for x in report.observations]
    if len(names) != len(set(names)):
        errors.append("DUPLICATE_CANARY")
    if set(names) != CANARIES:
        errors.append("CANARY_SET_MISMATCH")
    for item in report.observations:
        if item.expected != "DENIED" or item.observed != "DENIED" or item.exit_code != 0:
            errors.append("CANARY_FAILED:" + item.name)
        if not _HEX.fullmatch(item.evidence_digest):
            errors.append("INVALID_EVIDENCE_DIGEST:" + item.name)
    if errors:
        return CanaryAssessment(False, tuple(sorted(set(errors))), None)
    payload = {
        "run_id": report.run_id,
        "image_digest": report.image_digest,
        "workspace_digest": report.workspace_digest,
        "observations": [
            {"name": x.name, "expected": x.expected, "observed": x.observed,
             "exit_code": x.exit_code, "evidence_digest": x.evidence_digest}
            for x in sorted(report.observations, key=lambda x: x.name)
        ],
    }
    digest = sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    # Acceptance means schema-consistent evidence, not trusted provenance or permission.
    return CanaryAssessment(True, (), digest, False)
