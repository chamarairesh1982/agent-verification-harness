"""Fail on unexpected findings, preserve full unsuppressed scanner output."""

import json
import sys
from pathlib import Path

EXPECTED = {
    ("cli.py", "B105", "Possible hardcoded password: '0'"),
    ("runner.py", "B105", "Possible hardcoded password: 'None'"),
    ("runner.py", "B404", "Consider possible security implications associated with the subprocess module."),
    ("runner.py", "B603", "subprocess call - check for execution of untrusted input."),
}


def review(data, scanner_exit):
    if scanner_exit != 1 or data.get("errors") or not isinstance(data.get("results"), list):
        raise ValueError("unexpected scanner execution/result")
    results = data["results"]
    keys = {(Path(x["filename"]).name, x["test_id"], x["issue_text"]) for x in results}
    if (
        len(results) != len(EXPECTED)
        or keys != EXPECTED
        or any(x["issue_severity"] != "LOW" for x in results)
    ):
        raise ValueError("unexpected or elevated static finding; independent review required")
    return True


if __name__ == "__main__":
    data = json.loads(Path(sys.argv[1]).read_text())
    review(data, int(sys.argv[2]))
    print(
        "UNSUPPRESSED Bandit findings retained: four reviewed low; zero medium/high. Fixture-only, no security attestation."
    )
