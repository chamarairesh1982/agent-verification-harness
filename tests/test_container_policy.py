from pathlib import Path

import pytest
from harness.container_policy import (
    ContainerLimits,
    build_container_argv,
    execute_untrusted,
    normalize_sha256,
)

IMAGE = "python@sha256:" + "a" * 64
LOCAL_IMAGE = "sha256:" + "a" * 64
DIGEST = "b" * 64


def command(tmp_path: Path, **kwargs):
    return build_container_argv(
        image=kwargs.pop("image", IMAGE),
        workspace=kwargs.pop("workspace", tmp_path),
        workspace_digest=kwargs.pop("workspace_digest", DIGEST),
        limits=kwargs.pop("limits", ContainerLimits()),
        **kwargs,
    )


def test_restrictive_argv(tmp_path):
    argv = command(tmp_path)
    for item in ("--network=none", "--read-only", "--cap-drop=ALL",
                 "--security-opt=no-new-privileges", "--rm", "--pids-limit",
                 "--memory", "--cpus"):
        assert item in argv
    assert "--cap-drop=ALL" in argv
    assert "--privileged" not in argv
    assert "--env" not in argv
    assert "--device" not in argv
    assert "--user=65534:65534" in argv
    assert "--entrypoint" in argv


@pytest.mark.parametrize("image", ["python:latest", "python@sha256:abcd", "x;echo pwned"])
def test_unpinned_image_denied(tmp_path, image):
    with pytest.raises(ValueError, match="IMAGE_MUST_BE_PINNED"):
        command(tmp_path, image=image)


def test_bad_workspace_digest_denied(tmp_path):
    with pytest.raises(ValueError, match="WORKSPACE_DIGEST_REQUIRED"):
        command(tmp_path, workspace_digest="not-a-digest")


def test_relative_workspace_denied():
    with pytest.raises(ValueError, match="INVALID_WORKSPACE"):
        build_container_argv(image=IMAGE, workspace=Path("relative"), workspace_digest=DIGEST)


def test_symlink_workspace_denied(tmp_path):
    link = tmp_path.parent / (tmp_path.name + "-link")
    link.symlink_to(tmp_path, target_is_directory=True)
    try:
        with pytest.raises(ValueError, match="INVALID_WORKSPACE"):
            command(tmp_path, workspace=link)
    finally:
        link.unlink()


@pytest.mark.parametrize("limits", [
    ContainerLimits(memory_mb=0), ContainerLimits(cpus=0),
    ContainerLimits(pids=0), ContainerLimits(timeout_seconds=0),
])
def test_unbounded_limits_denied(tmp_path, limits):
    with pytest.raises(ValueError):
        command(tmp_path, limits=limits)


def test_untrusted_execution_always_blocked():
    with pytest.raises(PermissionError, match="UNTRUSTED_EXECUTION_NOT_AUTHORIZED"):
        execute_untrusted()


def test_local_image_id_and_runtime_and_interpreter_supported(tmp_path):
    argv = command(
        tmp_path,
        image=LOCAL_IMAGE,
        interpreter="/usr/local/bin/python3",
        runtime="runsc",
    )
    assert "--pull=never" in argv
    assert "--memory-swap" in argv
    assert "--runtime" in argv and "runsc" in argv
    assert "/usr/local/bin/python3" in argv


def test_disallowed_interpreter_or_runtime_denied(tmp_path):
    with pytest.raises(ValueError, match="DISALLOWED_INTERPRETER"):
        command(tmp_path, interpreter="/bin/sh")
    with pytest.raises(ValueError, match="DISALLOWED_RUNTIME"):
        command(tmp_path, runtime="nvidia")


def test_normalize_sha256_accepts_all_pinned_forms():
    expected = "a" * 64
    assert normalize_sha256(expected) == expected
    assert normalize_sha256(LOCAL_IMAGE) == expected
    assert normalize_sha256(IMAGE) == expected
    with pytest.raises(ValueError, match="INVALID_SHA256_DIGEST"):
        normalize_sha256("python:latest")
