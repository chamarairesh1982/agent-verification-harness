import pytest

from harness.live_probe_results import (
    PROBE_NAMES, SUCCESS_TRAILER, parse_live_probe_output,
)


def sample():
    return "\n".join(f"{name}=true" for name in sorted(PROBE_NAMES)) + "\n" + SUCCESS_TRAILER + "\n"


def test_valid_text_is_not_execution_authorization():
    result = parse_live_probe_output(sample(), 0)
    assert result.accepted and result.digest
    assert result.permits_execution is False


@pytest.mark.parametrize("name", sorted(PROBE_NAMES))
def test_missing_probe_fails_closed(name):
    result = parse_live_probe_output(sample().replace(f"{name}=true\n", ""), 0)
    assert not result.accepted
    assert "INCOMPLETE_PROBES" in result.reasons


@pytest.mark.parametrize("name", sorted(PROBE_NAMES))
def test_failed_probe_fails_closed(name):
    result = parse_live_probe_output(sample().replace(f"{name}=true", f"{name}=false"), 0)
    assert "PROBE_FAILED" in result.reasons


def test_duplicate_probe_fails_closed():
    text = sample().replace(SUCCESS_TRAILER, "network_denied=true\n" + SUCCESS_TRAILER)
    assert "DUPLICATE_PROBE" in parse_live_probe_output(text, 0).reasons


@pytest.mark.parametrize("bad", ["garbage", "unknown=true", "network_denied=TRUE", "network_denied=true=other"])
def test_malformed_or_unknown_lines_fail_closed(bad):
    assert not parse_live_probe_output(bad + "\n" + sample(), 0).accepted


def test_nonzero_exit_fails_closed():
    assert "NONZERO_EXIT" in parse_live_probe_output(sample(), 1).reasons


def test_missing_trailer_fails_closed():
    assert "MISSING_SUCCESS_TRAILER" in parse_live_probe_output(
        sample().replace(SUCCESS_TRAILER + "\n", ""), 0
    ).reasons


def test_output_size_bounded():
    assert "OUTPUT_TOO_LARGE" in parse_live_probe_output("x" * 4097, 0).reasons


def test_order_independent_digest():
    reversed_lines = list(reversed([f"{name}=true" for name in sorted(PROBE_NAMES)]))
    text = "\n".join(reversed_lines) + "\n" + SUCCESS_TRAILER + "\n"
    assert parse_live_probe_output(text, 0).digest == parse_live_probe_output(sample(), 0).digest
