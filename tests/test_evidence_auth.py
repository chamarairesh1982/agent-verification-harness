from dataclasses import replace

import pytest

from harness.evidence_auth import sign_envelope, verify_envelope

KEY = b"k" * 32
DIGEST = "a" * 64


def envelope():
    return sign_envelope(run_id="run_001", runner_id="trusted_runner",
                         payload_digest=DIGEST, key=KEY)


def verify(value, **changes):
    params = dict(expected_run_id="run_001", expected_runner_id="trusted_runner",
                  expected_payload_digest=DIGEST, key=KEY)
    params.update(changes)
    return verify_envelope(value, **params)


def test_valid_envelope():
    assert verify(envelope())


@pytest.mark.parametrize("field,value", [
    ("version", 2), ("run_id", "other"), ("runner_id", "attacker"),
    ("payload_digest", "b" * 64), ("signature", "0" * 64),
])
def test_tampering_denied(field, value):
    assert not verify(replace(envelope(), **{field: value}))


def test_wrong_expected_run_denied():
    assert not verify(envelope(), expected_run_id="run_002")


def test_wrong_expected_runner_denied():
    assert not verify(envelope(), expected_runner_id="other")


def test_wrong_expected_payload_denied():
    assert not verify(envelope(), expected_payload_digest="b" * 64)


def test_wrong_key_denied():
    assert not verify(envelope(), key=b"z" * 32)


@pytest.mark.parametrize("key", [b"", b"short", b"x" * 31])
def test_weak_key_rejected(key):
    with pytest.raises(ValueError, match="INVALID_KEY"):
        sign_envelope(run_id="run_001", runner_id="trusted_runner",
                      payload_digest=DIGEST, key=key)


def test_signature_is_deterministic_for_identical_inputs():
    assert envelope() == envelope()


def test_no_execution_authorization_in_envelope():
    assert not hasattr(envelope(), "permits_execution")
