"""Parse untrusted output from the opt-in three-probe Docker script.

This is *not* authentication, isolation attestation or execution permission.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json

PROBE_NAMES = frozenset({
    "network_denied", "write_root_denied", "host_secret_denied",
})
SUCCESS_TRAILER = "Three live probes passed. NOT a complete isolation attestation."


@dataclass(frozen=True)
class ProbeParseResult:
    accepted: bool
    reasons: tuple[str, ...]
    observed: tuple[tuple[str, bool], ...]
    digest: str | None
    permits_execution: bool = False


def parse_live_probe_output(stdout: str, exit_code: int) -> ProbeParseResult:
    """Require exact known lines, successful exit and the explicit caveat."""
    reasons: list[str] = []
    if len(stdout.encode("utf-8")) > 4096:
        return ProbeParseResult(False, ("OUTPUT_TOO_LARGE",), (), None)
    if exit_code != 0:
        reasons.append("NONZERO_EXIT")
    lines = stdout.splitlines()
    if not lines or lines[-1] != SUCCESS_TRAILER:
        reasons.append("MISSING_SUCCESS_TRAILER")
        probe_lines = lines
    else:
        probe_lines = lines[:-1]
    observed: dict[str, bool] = {}
    for line in probe_lines:
        if line.count("=") != 1:
            reasons.append("MALFORMED_LINE")
            continue
        name, value = line.split("=")
        if name not in PROBE_NAMES:
            reasons.append("UNKNOWN_PROBE")
            continue
        if name in observed:
            reasons.append("DUPLICATE_PROBE")
            continue
        if value not in ("true", "false"):
            reasons.append("INVALID_VALUE")
            continue
        observed[name] = value == "true"
    if set(observed) != PROBE_NAMES:
        reasons.append("INCOMPLETE_PROBES")
    if not all(observed.values()):
        reasons.append("PROBE_FAILED")
    items = tuple(sorted(observed.items()))
    if reasons:
        return ProbeParseResult(False, tuple(sorted(set(reasons))), items, None)
    payload = json.dumps(items, separators=(",", ":"), ensure_ascii=True)
    return ProbeParseResult(True, (), items, sha256(payload.encode()).hexdigest(), False)
