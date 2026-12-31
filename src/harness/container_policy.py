"""Construct a restrictive OCI/Docker invocation; never execute it.

Docker container isolation is not a proven security boundary against malicious
kernel exploits. This builder is not authorization to execute arbitrary code.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re

_DIGEST = re.compile(r"^(?:[a-zA-Z0-9._/-]+@)?sha256:[a-f0-9]{64}$")
_SHA = re.compile(r"^[a-f0-9]{64}$")
ALLOWED_INTERPRETERS = frozenset({"/usr/bin/python3", "/usr/local/bin/python3"})
ALLOWED_RUNTIMES = frozenset({"runsc", "runc"})


def normalize_sha256(value: str) -> str:
    """Normalize bare hex, sha256:<hex>, or repo@sha256:<hex> to 64-char hex."""
    if _SHA.fullmatch(value):
        return value
    if _DIGEST.fullmatch(value):
        return value.rsplit("sha256:", 1)[1]
    raise ValueError("INVALID_SHA256_DIGEST")


@dataclass(frozen=True)
class ContainerLimits:
    memory_mb: int = 256
    cpus: float = 1.0
    pids: int = 64
    timeout_seconds: int = 30

    def validate(self) -> None:
        if not 64 <= self.memory_mb <= 1024:
            raise ValueError("MEMORY_LIMIT_OUT_OF_RANGE")
        if not 0.1 <= self.cpus <= 2.0:
            raise ValueError("CPU_LIMIT_OUT_OF_RANGE")
        if not 8 <= self.pids <= 128:
            raise ValueError("PID_LIMIT_OUT_OF_RANGE")
        if not 1 <= self.timeout_seconds <= 120:
            raise ValueError("TIME_LIMIT_OUT_OF_RANGE")


def build_container_argv(
    *,
    image: str,
    workspace: Path,
    workspace_digest: str,
    limits: ContainerLimits = ContainerLimits(),
    interpreter: str = "/usr/bin/python3",
    runtime: str | None = None,
) -> tuple[str, ...]:
    """Return arguments only. No shell interpolation, mounts or subprocess."""
    limits.validate()
    if not _DIGEST.fullmatch(image):
        raise ValueError("IMAGE_MUST_BE_PINNED_BY_SHA256")
    if not _SHA.fullmatch(workspace_digest):
        raise ValueError("WORKSPACE_DIGEST_REQUIRED")
    if interpreter not in ALLOWED_INTERPRETERS:
        raise ValueError("DISALLOWED_INTERPRETER")
    if runtime is not None and runtime not in ALLOWED_RUNTIMES:
        raise ValueError("DISALLOWED_RUNTIME")
    if not workspace.is_absolute() or not workspace.is_dir() or workspace.is_symlink():
        raise ValueError("INVALID_WORKSPACE")
    # Mount source must be the resolved directory; symlinked path segments are rejected.
    if workspace.resolve(strict=True) != workspace:
        raise ValueError("WORKSPACE_PATH_NOT_CANONICAL")
    runtime_args = ("--runtime", runtime) if runtime is not None else ()
    return (
        "docker", "run", "--rm", "--pull=never", *runtime_args,
        "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--user=65534:65534", "--pids-limit", str(limits.pids),
        "--memory", f"{limits.memory_mb}m",
        "--memory-swap", f"{limits.memory_mb}m",
        "--cpus", str(limits.cpus),
        "--tmpfs", "/run:rw,noexec,nosuid,nodev,size=16m",
        "--mount", f"type=bind,source={workspace},target=/workspace,readonly",
        "--workdir", "/workspace", "--entrypoint", interpreter,
        image, "-I", "-B", "-c", "print('sandbox policy smoke test')",
    )


def execute_untrusted(*_args: object, **_kwargs: object) -> None:
    """Real execution is blocked until external isolation/canary validation."""
    raise PermissionError("UNTRUSTED_EXECUTION_NOT_AUTHORIZED")
