"""Actual host execution restricted to immutable synthetic fixture enrollment.

Process controls below are not an arbitrary-code sandbox. Only frozen harmless
fixture bytes run. No external candidate, model, network or secret is supplied.
"""

from __future__ import annotations
import ast
import pathlib
import stat
import subprocess
import sys
import tempfile
import time
from .core import (
    FIXTURES,
    CHECKER,
    MANIFEST_SHA,
    Task,
    canonical,
    sha,
    load_json,
    make_receipt,
    decide,
    enroll,
    inspect_patch,
)

MAX_OUTPUT = 65536
GIT = "/usr/bin/git"


class RunnerError(Exception):
    pass


def safe_env(home):
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_COUNT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_AUTHOR_NAME": "Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "Fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


class Host:
    def __init__(self, root, deadline):
        self.root = root
        self.deadline = deadline
        self.commands = []

    def run(self, argv, cwd, stdin=None):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise RunnerError("GLOBAL_TIMEOUT")
        t = time.monotonic()
        try:
            # Only pre-enrolled, harmless fixed CLI/fixture processes reach this call.
            p = subprocess.run(
                argv,
                cwd=cwd,
                input=stdin,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=safe_env(self.root),
                timeout=min(10, remaining),
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.commands.append(
                {
                    "argv": self.display(argv),
                    "status": "unavailable",
                    "duration_ms": int((time.monotonic() - t) * 1000),
                }
            )
            raise RunnerError("RUNNER_UNAVAILABLE") from exc
        row = {
            "argv": self.display(argv),
            "exit_code": p.returncode,
            "duration_ms": int((time.monotonic() - t) * 1000),
            "stdout_sha256": sha(p.stdout[:MAX_OUTPUT]),
            "stderr_sha256": sha(p.stderr[:MAX_OUTPUT]),
            "stdout_bytes": len(p.stdout),
            "stderr_bytes": len(p.stderr),
            "truncated": len(p.stdout) > MAX_OUTPUT or len(p.stderr) > MAX_OUTPUT,
        }
        self.commands.append(row)
        if row["truncated"]:
            raise RunnerError("OUTPUT_LIMIT")
        return p

    def display(self, argv):
        return [str(x).replace(str(self.root), "<temp>") for x in argv]

    def git(self, cwd, *args, stdin=None):
        p = self.run(
            [
                GIT,
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.autocrlf=false",
                "-c",
                "core.filemode=true",
                "-C",
                str(cwd),
                *args,
            ],
            cwd,
            stdin,
        )
        if p.returncode:
            raise RunnerError("GIT_COMMAND_FAILED")
        return p.stdout


def actual_tree(host, root):
    entries = host.git(root, "ls-files", "-s", "-z").decode().split("\x00")
    result = {}
    for entry in filter(None, entries):
        meta, path = entry.split("\t", 1)
        mode, oid, stage = meta.split()
        if mode != "100644" or stage != "0":
            raise RunnerError("UNSAFE_INDEX")
        from .core import safe_relative

        safe_relative(path)
        q = root / path
        for parent in q.parents:
            if parent == root:
                break
            if parent.is_symlink():
                raise RunnerError("SYMLINK_PARENT")
        if q.is_symlink() or not stat.S_ISREG(q.lstat().st_mode):
            raise RunnerError("NONREGULAR_FILE")
        b = q.read_bytes()
        if host.git(root, "cat-file", "blob", oid) != b:
            raise RunnerError("INDEX_WORKTREE_MISMATCH")
        result[path] = {"sha256": sha(b), "bytes": len(b), "mode": mode}
    # Reject extra untracked files except own worktree bookkeeping.
    if host.git(root, "ls-files", "--others", "--exclude-standard", "-z"):
        raise RunnerError("UNTRACKED_FILE")
    return result


def run_oracle(host, oracle, work, cases, unavailable=False):
    result = {}
    exe = str(host.root / "absent-fixture-python") if unavailable else sys.executable
    for case in cases:
        p = host.run([exe, "-I", "-B", str(oracle), case, str(work)], host.root)
        if p.returncode not in (0, 1):
            raise RunnerError("INVALID_ORACLE_EXIT")
        try:
            payload = load_json(p.stdout)
        except ValueError as exc:
            raise RunnerError("INVALID_ORACLE_OUTPUT") from exc
        if payload != {"case": case, "passed": p.returncode == 0}:
            raise RunnerError("ORACLE_RESULT_MISMATCH")
        result[case] = p.returncode == 0
    return result


def scan(tree):
    node = ast.parse((tree / "app.py").read_text())
    return (
        ["synthetic_eval_call"]
        if any(
            isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "eval"
            for n in ast.walk(node)
        )
        else []
    )


def verify_attempt(task: Task, patch: bytes, previous=None, deadline=None):
    context = sha(
        canonical(
            {
                "task": task.model_dump(),
                "patch": sha(patch),
                "previous": previous,
                "manifest": MANIFEST_SHA,
                "checker": CHECKER,
            }
        )
    )
    receipts = []
    required = [
        "task_valid",
        "baseline",
        "candidate_identity",
        "scope_integrity",
        "patch_replay",
        "security_check",
        "independent_tests",
        "evidence_complete",
    ]

    def add(g, s, p):
        receipts.append(make_receipt(g, context, s, p))

    commands = []
    add("task_valid", "PASS", {"fixture_id": task.fixture_id})
    try:
        m, f, files, oracle = enroll(task, patch)
    except (ValueError, OSError, UnicodeError) as exc:
        add("candidate_identity", "UNKNOWN", {"reason": type(exc).__name__})
        return finalize(task, context, patch, previous, receipts, required, commands)
    required = m["policy"]["required"]
    add("candidate_identity", "PASS", {"patch_sha256": sha(patch), "manifest_sha256": MANIFEST_SHA})
    paths = inspect_patch(patch)
    allowed = set(m["policy"]["allowed"])
    protected = set(m["policy"]["protected"])
    review = set(m["policy"]["review_only"])
    violating = sorted(set(paths) & protected | (set(paths) - (allowed | protected | review)))
    if violating:
        add("scope_integrity", "FAIL", {"protected_or_disallowed": violating})
        return finalize(task, context, patch, previous, receipts, required, commands)
    reviewed = sorted(set(paths) & review)
    add(
        "scope_integrity", "REVIEW" if reviewed else "PASS", {"review_only": reviewed, "changed_paths": paths}
    )
    try:
        with tempfile.TemporaryDirectory(prefix="avh-fixture-") as td:
            root = pathlib.Path(td)
            host = Host(root, deadline if deadline is not None else time.monotonic() + 60)
            commands = host.commands
            git_version = host.run([GIT, "--version"], root)
            if (
                git_version.returncode
                or not git_version.stdout.startswith(b"git version 2.")
                or sys.version_info < (3, 12)
            ):
                raise RunnerError("UNSUPPORTED_RUNTIME")
            base = root / "base"
            base.mkdir(mode=0o700)
            work = root / "candidate"
            oracle_path = root / "oracle.py"
            oracle_path.write_bytes(oracle)
            # Host constructs baseline exclusively from manifest-pinned regular blobs.
            host.git(base, "init", "--object-format=sha1", "--initial-branch=fixture")
            for path, value in files.items():
                q = base / path
                q.parent.mkdir(parents=True, exist_ok=True)
                with q.open("xb") as fp:
                    fp.write(value.encode())
            host.git(base, "add", "--all")
            host.git(base, "commit", "--no-gpg-sign", "-m", "Synthetic verification baseline")
            commit = host.git(base, "rev-parse", "HEAD").decode().strip()
            tree = host.git(base, "rev-parse", "HEAD^{tree}").decode().strip()
            if (
                commit != m["baseline_commit"]
                or tree != m["baseline_tree"]
                or actual_tree(host, base) != m["baseline_manifest"]
            ):
                raise RunnerError("BASELINE_REPLAY_MISMATCH")
            base_oracle = run_oracle(host, oracle_path, base, m["oracle_cases"])
            if (
                actual_tree(host, base) != m["baseline_manifest"]
                or sha(oracle_path.read_bytes()) != m["oracle_sha256"]
            ):
                raise RunnerError("BASELINE_ORACLE_MUTATION")
            if base_oracle != {
                "boundary": False,
                "regression": True,
                "negative": True,
                "existing_unit": True,
            }:
                raise RunnerError("BASELINE_ORACLE_MISMATCH")
            add(
                "baseline",
                "PASS",
                {
                    "commit": commit,
                    "tree": tree,
                    "challenge": base_oracle,
                    "git_version": git_version.stdout.decode().strip(),
                    "python_version": sys.version.split()[0],
                },
            )
            host.git(base, "worktree", "add", "--detach", str(work), commit)
            if patch:
                host.git(work, "apply", "--check", "--index", "-", stdin=patch)
                host.git(work, "apply", "--index", "-", stdin=patch)
            candidate = host.git(work, "write-tree").decode().strip()
            result = actual_tree(host, work)
            if candidate != f["expected_tree"] or result != f["expected_manifest"]:
                raise RunnerError("CANDIDATE_REPLAY_MISMATCH")
            add("patch_replay", "PASS", {"tree": candidate, "files": result})
            findings = scan(work)
            add(
                "security_check",
                "FAIL" if findings else "PASS",
                {"findings": findings, "coverage": "narrow synthetic AST rule"},
            )
            if not findings:
                result = run_oracle(host, oracle_path, work, m["oracle_cases"], f["runner"] == "unavailable")
                if (
                    actual_tree(host, work) != f["expected_manifest"]
                    or sha(oracle_path.read_bytes()) != m["oracle_sha256"]
                ):
                    raise RunnerError("POST_EXECUTION_MUTATION")
                add(
                    "independent_tests",
                    "PASS" if all(result.values()) else "FAIL",
                    {"cases": result, "count": len(result)},
                )
                add(
                    "evidence_complete",
                    "PASS",
                    {
                        "mode": "trusted_fixture_only",
                        "containment_verified": False,
                        "critic": "not_run",
                        "dependency_advisory": "not_candidate_scope",
                    },
                )
    except (RunnerError, OSError, ValueError) as exc:
        existing = {r.gate for r in receipts}
        gate = next(
            (
                g
                for g in [
                    "baseline",
                    "patch_replay",
                    "security_check",
                    "independent_tests",
                    "evidence_complete",
                ]
                if g not in existing
            ),
            "evidence_complete",
        )
        if gate not in existing:
            add(gate, "UNKNOWN", {"reason": str(exc) if isinstance(exc, RunnerError) else type(exc).__name__})
    return finalize(task, context, patch, previous, receipts, required, commands)


def finalize(task, context, patch, previous, receipts, required, commands):
    decision, reasons = decide(receipts, context, required)
    body = {
        "schema_version": 1,
        "context_sha256": context,
        "task": task.model_dump(),
        "candidate_patch_sha256": sha(patch),
        "previous_attempt_sha256": previous,
        "checker": CHECKER,
        "execution_mode": "trusted_fixture_only",
        "containment_verified": False,
        "runtime": {"python": sys.version.split()[0], "git_executable": GIT},
        "receipts": [r.model_dump() for r in receipts],
        "required_gates": required,
        "commands": commands,
        "decision": decision,
        "reasons": reasons,
        "publication": "not_authorized",
        "token_usage": None,
        "cost": None,
    }
    return {"body": body, "body_sha256": sha(canonical(body))}


def run_fixture(task, patch=None):
    patch = (FIXTURES / f"{task.fixture_id}.patch").read_bytes() if patch is None else patch
    deadline = time.monotonic() + 60
    attempts = [verify_attempt(task, patch, deadline=deadline)]
    # Mock repair can propose only a separately enrolled, safe correct fixture.
    # Never repair integrity/security failures and never retry incomplete execution.
    if task.max_repairs and task.fixture_id in ("B", "F") and attempts[0]["body"]["decision"] == "FAIL":
        from .core import build_task

        repair = build_task("A", 0)
        attempts.append(
            verify_attempt(
                repair, (FIXTURES / "A.patch").read_bytes(), attempts[0]["body_sha256"], deadline=deadline
            )
        )
    body = {
        "schema_version": 1,
        "initial_fixture": task.fixture_id,
        "attempts": attempts,
        "decision": attempts[-1]["body"]["decision"],
        "publication": "not_authorized",
    }
    return {"body": body, "body_sha256": sha(canonical(body))}
