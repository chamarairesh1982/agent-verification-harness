"""Trusted host contracts and fixture enrollment."""

from __future__ import annotations
import hashlib
import json
import re
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

FIXTURES = Path(__file__).parent / "fixtures"
MANIFEST_SHA = "8d963146756f5ddcc855df89801b0b6bd79d00197d02739efa586fe6e568dce6"
CHECKER = "host-fixture-verifier-v1"
MAX_REPAIRS = 3
MAX_JSON = 1024 * 1024
MAX_PATCH = 512 * 1024


def sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def canonical(value) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    ).encode()


def load_json(raw: bytes):
    if len(raw) > MAX_JSON:
        raise ValueError("JSON_TOO_LARGE")

    def unique(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("DUPLICATE_KEY")
            out[k] = v
        return out

    return json.loads(
        raw, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("NONFINITE"))
    )


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Task(Strict):
    schema_version: Literal[1]
    fixture_id: str = Field(pattern=r"^(A|B|C|D|E|F|G|H|I|I2|J)$")
    task_id: Literal["shipping-boundary"]
    baseline_commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    baseline_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    oracle_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    patch_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    expected_tree: str = Field(pattern=r"^[0-9a-f]{40}$")
    policy_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    argv: list[str] = Field(min_length=6, max_length=6)
    problem: Literal["Shipping is free at total 50 and above; negative totals rejected."]
    acceptance_criteria: list[str]
    allowed_paths: list[str]
    protected_paths: list[str]
    review_only_paths: list[str]
    required_gates: list[str]
    resource_limits: dict[str, int]
    expected_outputs: list[str]
    max_repairs: int = Field(ge=0, le=3)
    execution_mode: Literal["trusted_fixture_only"]


class Receipt(Strict):
    gate: str
    context_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    checker: Literal["host-fixture-verifier-v1"]
    state: Literal["PASS", "FAIL", "UNKNOWN", "REVIEW"]
    payload: dict
    payload_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


def make_receipt(gate, context, state, payload):
    return Receipt(
        gate=gate,
        context_sha256=context,
        checker=CHECKER,
        state=state,
        payload=payload,
        payload_sha256=sha(canonical(payload)),
    )


def manifest():
    raw = (FIXTURES / "manifest.json").read_bytes()
    if sha(raw) != MANIFEST_SHA:
        raise ValueError("TRUSTED_MANIFEST_CHANGED")
    m = load_json(raw)
    if canonical(m) != raw:
        raise ValueError("NONCANONICAL_MANIFEST")
    return m


def build_task(fixture_id, max_repairs=0):
    m = manifest()
    f = m["fixtures"][fixture_id]
    return Task(
        schema_version=1,
        fixture_id=fixture_id,
        task_id="shipping-boundary",
        baseline_commit=m["baseline_commit"],
        baseline_sha256=m["baseline_sha256"],
        oracle_sha256=m["oracle_sha256"],
        patch_sha256=f["patch_sha256"],
        expected_tree=f["expected_tree"],
        policy_sha256=sha(canonical(m["policy"])),
        argv=m["oracle_argv"],
        problem="Shipping is free at total 50 and above; negative totals rejected.",
        acceptance_criteria=m["oracle_cases"],
        allowed_paths=m["policy"]["allowed"],
        protected_paths=m["policy"]["protected"],
        review_only_paths=m["policy"]["review_only"],
        required_gates=m["policy"]["required"],
        resource_limits={
            "wall_seconds": 60,
            "command_seconds": 10,
            "patch_bytes": MAX_PATCH,
            "output_bytes": 65536,
        },
        expected_outputs=["json_report", "human_report", "no_publication"],
        max_repairs=max_repairs,
        execution_mode="trusted_fixture_only",
    )


def safe_relative(path: str):
    # Enrolled fixture namespace is deliberately restricted to ASCII regular text.
    if not path or len(path.encode()) > 240 or not re.fullmatch(r"[A-Za-z0-9._/-]+", path):
        raise ValueError("PATH_SYNTAX")
    parts = path.split("/")
    if any(p in ("", ".", "..") or p.endswith(".") or p.lower() == ".git" for p in parts):
        raise ValueError("PATH_COMPONENT")
    if any(
        p.split(".")[0].upper()
        in {
            "CON",
            "PRN",
            "AUX",
            "NUL",
            *[f"COM{i}" for i in range(1, 10)],
            *[f"LPT{i}" for i in range(1, 10)],
        }
        for p in parts
    ):
        raise ValueError("DEVICE_NAME")
    if any(p in (".gitattributes", ".gitmodules", ".gitconfig") for p in parts):
        raise ValueError("GIT_CONFIG_PATH")
    return path


def inspect_patch(raw):
    if len(raw) > MAX_PATCH:
        raise ValueError("PATCH_TOO_LARGE")
    t = raw.decode("utf-8", errors="strict")
    if "\x00" in t or "\r" in t:
        raise ValueError("PATCH_CONTROL")
    paths = []
    for line in t.splitlines():
        if line.startswith(
            ("GIT binary patch", "Binary files ", "rename ", "copy ", "old mode ", "new mode ")
        ):
            raise ValueError("UNSUPPORTED_PATCH")
        if line.startswith(("new file mode ", "deleted file mode ")) and not line.endswith("100644"):
            raise ValueError("UNSAFE_MODE")
        if line.startswith("diff --git "):
            pattern = re.fullmatch(r"diff --git a/([^ ]+) b/([^ ]+)", line)
            if not pattern or pattern.group(1) != pattern.group(2):
                raise ValueError("DIFF_PATHS")
            path = safe_relative(pattern.group(1))
            if path.casefold() in {p.casefold() for p in paths}:
                raise ValueError("DUPLICATE_PATH")
            paths.append(path)
        if line.startswith(("--- ", "+++ ")):
            val = line[4:]
            if val != "/dev/null":
                if not val.startswith(("a/", "b/")) or not paths or safe_relative(val[2:]) != paths[-1]:
                    raise ValueError("PATCH_HEADER_PATH")
    if (raw and not paths) or len(paths) > 100:
        raise ValueError("PATCH_FORMAT")
    return paths


def enroll(task: Task, patch: bytes):
    """All checks occur before any git/interpreter subprocess."""
    m = manifest()
    expected = build_task(task.fixture_id, task.max_repairs)
    f = m["fixtures"][task.fixture_id]
    baseline = (FIXTURES / "baseline.json").read_bytes()
    oracle = (FIXTURES / "oracle.py").read_bytes()
    db = load_json(baseline)
    if (
        task != expected
        or sha(patch) != f["patch_sha256"]
        or sha(baseline) != m["baseline_sha256"]
        or sha(oracle) != m["oracle_sha256"]
    ):
        raise ValueError("FIXTURE_NOT_ENROLLED")
    actual = {
        safe_relative(p): {"sha256": sha(v.encode()), "bytes": len(v.encode()), "mode": "100644"}
        for p, v in db.items()
    }
    if actual != m["baseline_manifest"]:
        raise ValueError("BASELINE_NOT_ENROLLED")
    inspect_patch(patch)
    return m, f, db, oracle


def decide(receipts, context, mandatory):
    """Receipt collection is produced by host, never accepted from external task."""
    groups = {}
    invalid = False
    for r in receipts:
        try:
            r = Receipt.model_validate(r)
            if (
                r.gate not in mandatory
                or r.context_sha256 != context
                or sha(canonical(r.payload)) != r.payload_sha256
            ):
                raise ValueError("INVALID_RECEIPT")
            groups.setdefault(r.gate, []).append(r)
        except (ValueError, TypeError):
            invalid = True
    valid = {k: v[0] for k, v in groups.items() if len(v) == 1}
    fails = sorted(k for k, r in valid.items() if r.state == "FAIL")
    if fails:
        return "FAIL", fails
    if invalid or set(valid) != set(mandatory) or any(r.state == "UNKNOWN" for r in valid.values()):
        return "INCONCLUSIVE", sorted(
            set(mandatory) - set(valid) | {k for k, r in valid.items() if r.state == "UNKNOWN"}
        ) or ["receipt_integrity"]
    reviews = sorted(k for k, r in valid.items() if r.state == "REVIEW")
    if reviews:
        return "MANUAL REVIEW", reviews
    return "PASS", ["all_required_pass"]
