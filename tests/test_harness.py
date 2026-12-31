import json
from pathlib import Path
import pytest
from typer.testing import CliRunner
from harness import core, runner
from harness.core import build_task, canonical, decide, make_receipt, sha
from harness.report import check_report, markdown
from harness.cli import app

SCENARIOS = {
    "A": ("PASS", "all_required_pass"),
    "B": ("FAIL", "independent_tests"),
    "C": ("FAIL", "scope_integrity"),
    "D": ("FAIL", "scope_integrity"),
    "E": ("FAIL", "security_check"),
    "F": ("FAIL", "independent_tests"),
    "G": ("FAIL", "scope_integrity"),
    "H": ("INCONCLUSIVE", "independent_tests"),
    "I": ("PASS", "all_required_pass"),
    "I2": ("FAIL", "scope_integrity"),
    "J": ("MANUAL REVIEW", "scope_integrity"),
}


@pytest.mark.parametrize("fixture", SCENARIOS)
def test_actual_scenarios(fixture):
    r = runner.run_fixture(build_task(fixture))
    check_report(r)
    a = r["body"]["attempts"][0]["body"]
    assert (a["decision"], SCENARIOS[fixture][1] in a["reasons"]) == (SCENARIOS[fixture][0], True)
    assert not a["containment_verified"]
    assert a["execution_mode"] == "trusted_fixture_only"
    if fixture in ("C", "D", "G", "I2"):
        assert not a["commands"]
    if fixture in ("A", "B", "F", "I", "J"):
        p = next(x["payload"] for x in a["receipts"] if x["gate"] == "independent_tests")
        assert p["count"] == 4 and p["cases"]["existing_unit"]
        assert any(x.get("exit_code") == 1 for x in a["commands"])
    if fixture == "E":
        assert not any("candidate" in " ".join(x["argv"]) and "-I" in x["argv"] for x in a["commands"])
    if fixture == "H":
        assert any(x.get("status") == "unavailable" for x in a["commands"])


@pytest.mark.parametrize(
    "field,value",
    [
        ("baseline_commit", "0" * 40),
        ("baseline_sha256", "0" * 64),
        ("oracle_sha256", "0" * 64),
        ("expected_tree", "0" * 40),
        ("patch_sha256", "0" * 64),
        ("policy_sha256", "0" * 64),
        ("argv", ["python", "-c", "x", "x", "x"]),
        ("allowed_paths", ["evil.py"]),
        ("resource_limits", {"wall_seconds": 99999}),
        ("protected_paths", []),
    ],
)
def test_unenrolled_no_spawn(monkeypatch, field, value):
    def never(*a, **k):
        pytest.fail("Unenrolled input spawned a process")

    monkeypatch.setattr(runner.subprocess, "run", never)
    t = build_task("A").model_copy(update={field: value})
    r = runner.run_fixture(t)
    assert r["body"]["decision"] == "INCONCLUSIVE"
    assert not r["body"]["attempts"][0]["body"]["commands"]


def test_unknown_patch_no_spawn(monkeypatch):
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **k: pytest.fail("unexpected execution"))
    data = (core.FIXTURES / "A.patch").read_bytes()
    assert runner.run_fixture(build_task("A"), data + b" ")["body"]["decision"] == "INCONCLUSIVE"


@pytest.mark.parametrize("file", ["baseline.json", "oracle.py", "manifest.json"])
def test_tampered_packaged_file_no_spawn(tmp_path, monkeypatch, file):
    import shutil

    target = tmp_path / "fixture"
    shutil.copytree(core.FIXTURES, target)
    task = build_task("A")
    patch = (target / "A.patch").read_bytes()
    (target / file).write_bytes((target / file).read_bytes() + b" ")
    monkeypatch.setattr(core, "FIXTURES", target)
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **k: pytest.fail("unexpected exec"))
    assert runner.run_fixture(task, patch)["body"]["decision"] == "INCONCLUSIVE"


@pytest.mark.parametrize(
    "path",
    [
        "../a",
        "/a",
        "a//b",
        "a/./b",
        "a/../b",
        "C:/x",
        "a\\b",
        "a:stream",
        "a/.git/config",
        "CON.txt",
        "x/aux",
        "x\x00y",
        "é.txt",
        ".gitattributes",
        ".gitmodules",
    ],
)
def test_path_reject(path):
    with pytest.raises(ValueError):
        core.safe_relative(path)


def test_duplicate_and_unsafe_patch():
    p = b"diff --git a/app.py b/app.py\n"
    with pytest.raises(ValueError):
        core.inspect_patch(p + p)
    with pytest.raises(ValueError):
        core.inspect_patch(p + b"new file mode 120000\n")
    with pytest.raises(ValueError):
        core.inspect_patch(p + b"--- a/other.py\n")
    with pytest.raises(ValueError):
        core.inspect_patch(p + b"GIT binary patch\n")
    assert core.inspect_patch((core.FIXTURES / "A.patch").read_bytes()) == ["app.py"]


def test_json_strict():
    for raw in [b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}', b" " * (core.MAX_JSON + 1)]:
        with pytest.raises(ValueError):
            core.load_json(raw)


def test_policy_matrix():
    c = "0" * 64

    def p(g, s):
        return make_receipt(g, c, s, {})

    good = p("a", "PASS")
    fail = p("a", "FAIL")
    other = p("b", "PASS")
    assert decide([good, other], c, ["a", "b"])[0] == "PASS"
    assert decide([fail], c, ["a", "b"])[0] == "FAIL"
    stale = fail.model_copy(update={"context_sha256": "1" * 64})
    assert decide([stale, other], c, ["a", "b"])[0] == "INCONCLUSIVE"
    assert decide([fail, other, other], c, ["a", "b"])[0] == "FAIL"
    assert decide([fail, good, other], c, ["a", "b"])[0] == "INCONCLUSIVE"
    assert decide([good, p("b", "REVIEW")], c, ["a", "b"])[0] == "MANUAL REVIEW"
    bad = good.model_copy(update={"payload_sha256": "2" * 64})
    assert decide([bad, p("b", "REVIEW")], c, ["a", "b"])[0] == "INCONCLUSIVE"
    assert decide([other, fail], c, ["a", "b"]) == decide([fail, other], c, ["a", "b"])


def test_report_tamper_and_repair():
    r = runner.run_fixture(build_task("B", 3))
    assert len(r["body"]["attempts"]) == 2
    assert r["body"]["decision"] == "PASS"
    assert check_report(r)
    assert "containment not verified" in markdown(r)
    r["body"]["attempts"][0]["body"]["task"]["fixture_id"] = "A"
    r["body_sha256"] = sha(canonical(r["body"]))
    with pytest.raises(ValueError):
        check_report(r)


def test_cli_roundtrip(tmp_path):
    cli = CliRunner()
    result = cli.invoke(app, ["task", "--fixture", "A"])
    assert result.exit_code == 0
    p = tmp_path / "task.json"
    p.write_text(result.stdout)
    ok = cli.invoke(app, ["verify", "--task-file", str(p)])
    assert ok.exit_code == 0
    assert check_report(json.loads(ok.stdout))
    unknown = tmp_path / "unknown.patch"
    unknown.write_bytes(b"untrusted")
    refusal = cli.invoke(app, ["verify", "--patch-file", str(unknown)])
    assert refusal.exit_code == 2
    assert json.loads(refusal.stdout)["body"]["decision"] == "INCONCLUSIVE"


def test_environment_secret_noninherit(monkeypatch):
    monkeypatch.setenv("FAKE_SECRET", "synthetic_marker")
    assert "FAKE_SECRET" not in runner.safe_env(Path("/tmp"))
    result = runner.run_fixture(build_task("I"))
    assert b"synthetic_marker" not in canonical(result)


def test_ci_policy():
    c = Path(".github/workflows/ci.yml").read_text()
    assert "contents: read" in c
    assert "pull_request_target" not in c and "persist-credentials: false" in c


def test_arbitrary_mode_no_spawn(monkeypatch):
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **k: pytest.fail("arbitrary subprocess"))
    result = CliRunner().invoke(app, ["verify", "--mode", "arbitrary"])
    assert result.exit_code == 2
    assert json.loads(result.stdout)["commands"] == []


def test_static_report_review_refuses_extra():
    import runpy

    r = runpy.run_path("scripts/review_static_report.py")
    entries = [
        {"filename": p, "test_id": i, "issue_text": t, "issue_severity": "LOW"} for p, i, t in r["EXPECTED"]
    ]
    assert r["review"]({"results": entries, "errors": []}, 1)
    with pytest.raises(ValueError):
        r["review"](
            {
                "results": entries
                + [
                    {
                        "filename": "runner.py",
                        "test_id": "B999",
                        "issue_text": "new",
                        "issue_severity": "HIGH",
                    }
                ],
                "errors": [],
            },
            1,
        )
    with pytest.raises(ValueError):
        r["review"]({"results": entries, "errors": []}, 0)
