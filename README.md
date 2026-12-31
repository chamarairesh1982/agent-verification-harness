# Agent Verification Harness

A standalone, model-independent engineering experiment for reviewing AI-generated changes with deterministic evidence and human approval. The v0.1 candidate is a **trusted synthetic-fixture-only** local Python CLI. It is not a sandbox for arbitrary repositories, an operational Codex/Claude/OpenHands integration, a production release certification, or a benchmark result.

## Research-informed QA visibility automation (experimental)

This public project now includes **offline contract tests** for two QA evidence policies: patch-aware (QA receives the proposed diff) and patch-blind (QA receives only requirements and the original baseline). These are reusable engineering concepts; no private academic repository files or copyrighted research papers are copied.

- `src/harness/qa_visibility.py`: fail-closed artifact allowlisting and frozen-input digest checks.
- `src/harness/experiment_metrics.py`: paired observations, faulty-approval rate, unnecessary-rework rate, decision coverage, abstentions and invalid outcomes. Zero denominators return `null` rather than misleading zero rates.
- `tests/test_qa_visibility.py` and `tests/test_experiment_metrics.py`: synthetic contract and negative-control tests.
- `.github/workflows/research-contract.yml`: automatic pytest and Ruff checks on relevant PRs and pushes.
- [Experiment protocol and safety boundaries](docs/19-qa-visibility-experiment.md).

Run locally:

```bash
PYTHONPATH=src python -m pytest -q tests/test_qa_visibility.py tests/test_experiment_metrics.py
```

**Crucial boundary:** the `isolation_attested` input is a caller assertion, **not proof of isolation**. These tests do not run real coding agents, isolate workspaces, test an actual sandbox or establish comparative performance. Real-agent runs remain blocked pending independent sandbox and leak-canary validation. The experimental module does not modify the existing trusted-fixture-only verification mode.

## Run locally

Tested on Linux x86_64, Python 3.12.16 and Git 2.47.3 (/usr/bin/git). The initial lock is for Python 3.12/Linux. No model API or cloud account required.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-lock.txt
python -m pip check
python -m pytest -q
PYTHONPATH=src python -m harness.cli task --fixture A > task.json
PYTHONPATH=src python -m harness.cli verify --task-file task.json --human
PYTHONPATH=src python -m harness.cli verify --fixture B
PYTHONPATH=src python -m harness.cli verify --fixture B --max-repairs 1 --human
PYTHONPATH=src python -m harness.cli verify --mode arbitrary
```

Use shell redirection to save the JSON (default) or human Markdown (--human). The CLI does not silently write reports, merge branches, publish packages or send anything externally. Keep any future real evidence in a user-approved local ignored output path. Receipt digests detect drift relative to a trusted expected digest; a self-consistent report is not proof of authenticity.

| Code | Outcome |
|---:|---|
| 0 | PASS (all defined fixture gates passed) |
| 1 | FAIL (known mandatory failure) |
| 2 | INCONCLUSIVE (missing evidence or unenrolled/arbitrary code refusal) |
| 3 | MANUAL REVIEW (review-only proposed test change, original oracle unchanged) |
| 4 | Invalid input |

## How it works

Immutable fixture manifest pins exact baseline file bytes/Git commit/tree, pre-reviewed patch digests, expected candidate tree/file bytes, original oracle and command argv, policy and explicit runtime mode. The deterministic mock selects only these bundled patches. Host reconstructs exact baseline and creates a fresh detached temporary Git worktree. Protected changes are blocked before process execution. Baseline and candidate are independently exercised using fixed host-owned Python oracle and four case IDs (threshold, regression, negative input, existing original unit test), with real exit statuses and post-run file integrity checks. A narrowly scoped AST rule detects an enrolled synthetic eval-call fixture and avoids executing that candidate. Unknown/mutated task/patch/oracle input returns INCONCLUSIVE before subprocess. Versioned JSON receipts, SHA-256 body/attempt digests, policy states and bounded repair are recorded. Arbitrary mode is intentionally refused; temporary worktree/subprocess = **not a security sandbox**.

## Verification and limitations

- 49 actual pytest cases, including 11 scenarios A–J/I2, rejected tampered fixtures with zero subprocess spawns, path and policy/evidence checks, CLI and synthetic secret environment checks. Known scenarios: A/I PASS; B/C/D/E/F/G/I2 FAIL; H INCONCLUSIVE; J MANUAL REVIEW.
- Ruff passed; actual dependency check and advisory audit after upgrading pytest to 9.0.3 found no known vulnerabilities in the 43 audited installed packages. [Advisory](https://github.com/advisories/GHSA-6w46-j5rx-g56g) documents prior affected version; no unknown-vulnerability guarantee.
- Full Bandit report: four LOW findings, no MEDIUM/HIGH. Two false-positive password heuristics (PASS enum, token_usage null), B404 subprocess import and B603 subprocess call are explicitly documented residual concerns. No suppressions. See progress log.
- Host oracle runs known harmless fixtures only, not independently isolated from arbitrary malicious code. Real container capability/host canaries, external runner integration, broad security scans for candidate repos and controlled A/B/C/D evaluation remain unimplemented. No paid inference; tokens/cost unknown/null. Mock repair may make one separately enrolled correct attempt for B/F within same global budget.
- PR CI is project self-test, not an independent attestation of untrusted candidate code. Human approval needed before merging any substantive PR. No external package publishing. No license selected yet; MIT recommended subject to owner decision.

## Documentation

[Vision](docs/01-project-vision.md) · [Research](docs/02-research-review.md) · [Competitors](docs/03-competitor-analysis.md) · [Requirements](docs/04-requirements.md) · [Architecture](docs/05-system-architecture.md) · [Security](docs/08-security-threat-model.md) · [Independent review](docs/17-independent-architecture-review.md) · [Decision register](docs/16-design-decision-register.md) · [Progress](docs/18-progress-and-release-log.md).

This project is independent and does not access existing production, research or academic repositories.
