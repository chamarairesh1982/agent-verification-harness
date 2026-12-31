"""Fail-closed, side-effect-free QA evidence visibility contract.

This module prepares *descriptors* for separately isolated QA workspaces.
It does not claim to enforce filesystem, tool, network or model-memory isolation.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
import json
from typing import Mapping


class Visibility(str, Enum):
    PATCH_AWARE = "patch_aware"
    PATCH_BLIND = "patch_blind"


class IsolationError(ValueError):
    """Required isolation evidence is missing or inconsistent."""


@dataclass(frozen=True)
class QABrief:
    condition: Visibility
    requirement: str
    baseline_commit: str
    candidate_digest: str
    allowed_artifacts: tuple[str, ...]
    workspace_isolation_verified: bool
    evidence_digest: str


def _digest(payload: object) -> str:
    return sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def prepare_qa_brief(
    *,
    condition: Visibility,
    requirement: str,
    baseline_commit: str,
    candidate_digest: str,
    artifacts: Mapping[str, str],
    isolation_attested: bool,
) -> QABrief:
    """Prepare a strict QA manifest; never provide patch contents to blind QA.

    An external, independently verified sandbox must enforce the manifest.
    The candidate digest is metadata for the orchestrator, not QA-visible input.
    """
    if not isinstance(condition, Visibility):
        raise IsolationError("Unknown QA visibility condition")
    if not isolation_attested:
        raise IsolationError("Independent workspace/tool/history isolation not attested")
    if not requirement.strip() or not baseline_commit.strip() or not candidate_digest.strip():
        raise IsolationError("Missing required frozen input")
    required = {"requirements", "baseline"}
    if not required.issubset(artifacts):
        raise IsolationError("Missing requirements or baseline")
    prohibited = {"patch", "candidate", "developer_notes", "developer_logs"}
    if condition is Visibility.PATCH_AWARE:
        if "patch" not in artifacts:
            raise IsolationError("Patch-aware condition requires a patch")
        allowed = ("requirements", "baseline", "patch")
    else:
        if prohibited.intersection(artifacts):
            raise IsolationError("Blind QA artifact set contains candidate-derived evidence")
        allowed = ("requirements", "baseline")
    if any(not artifacts[k].strip() for k in allowed):
        raise IsolationError("Empty allowed artifact")
    return QABrief(
        condition=condition,
        requirement=requirement,
        baseline_commit=baseline_commit,
        candidate_digest=candidate_digest,
        allowed_artifacts=allowed,
        workspace_isolation_verified=True,
        evidence_digest=_digest({k: artifacts[k] for k in allowed}),
    )


def qa_visible_payload(brief: QABrief, artifacts: Mapping[str, str]) -> dict[str, str]:
    """Return only allowlisted inputs; exclude orchestrator-only candidate metadata."""
    if not brief.workspace_isolation_verified:
        raise IsolationError("Isolation not verified")
    selected = {key: artifacts[key] for key in brief.allowed_artifacts}
    if _digest(selected) != brief.evidence_digest:
        raise IsolationError("QA inputs changed after manifest freeze")
    return selected
