# Competitor and reuse analysis

Scope: documented capabilities, not an audited product-ranking experiment. Sources and dates are in [research review](02-research-review.md).

| System | Generation | Independent evaluation | Integrity/release policy | Decision |
|---|---|---|---|---|
| Codex CLI / SDK | Strong documented coding-agent execution and structured events | Host can implement independent tests; not inferred from agent completion | Sandboxing/approvals control actions, not a universal semantic merge certificate | Optional adapter using documented structured output. |
| Claude Code | Coding agent, hooks, subagents | Agent hooks and separate reviewers configurable | Hooks useful but not complete containment or oracle | Optional adapter, no claimed integration yet. |
| OpenHands SDK | Open customizable core and tool environment | External task evaluation possible | Workspace abstraction useful; project-specific policy still required | Reuse rather than reimplement agent core. |
| SWE-bench / Pro V2 | Benchmark consumers supply patches | Clean regrade and test oracle | Benchmark validity and anti-gaming, not generic production merge policy | Reuse protocol principles, add benchmark adapter later. |
| Terminal-Bench / Harbor | Host-agent evaluation interface | Separate verifier environment, reward logic and repeatable task spec | Strong test separation; release policies and review semantics are not the benchmark's core purpose | Consider optional task import/export and sandbox backend. |
| TDFlow / MAGIS / CodeAgent | Multi-agent solve/review | Test-driven repair, role separation | Research-specific evaluations; deterministic release safety still required | Reuse task division and bounded repair; no agent-only final authority. |
| Hypothesis / mutmut / Bandit / pip-audit | Not coding agents | Specialized test/safety analysis | Individual controls; no unified case/approval lifecycle | Adopt as optional policy-owned tools; do not duplicate. |
| GitHub Actions / SLSA | Workflow infrastructure rather than agent | Independent jobs and attestations possible | Strong policy can be configured, but untrusted workflow changes and credential exposure are risks | Standard CI for this project; separately protect verifier policy. |

## Implementation alternatives

| Criterion | Python CLI + immutable JSON reports | .NET CLI + immutable JSON reports | Harbor-first orchestration |
|---|---|---|---|
| Integration | Native Python tool ecosystem: pytest, Hypothesis, Bandit; subprocess adapters | Strong types/.NET tooling, cross-language runners possible | Existing rich task/verifier/environment and reward abstractions |
| Reproducibility | Explicit pinning, venv/toolchain needed | SDK publish/pin, larger baseline | Predefined image/task specs; pinned infrastructure needed |
| Security | Requires independently enforced sandbox; no language-level safety promise | Same requirement; runtime type safety does not contain untrusted processes | Allows isolated verifier; still requires security configuration |
| Simplicity | Small local-first process model | Mature but additional wrapper work for Python ecosystem | Richer framework dependency before the project's release contract stabilizes |
| Cost | No required cloud or model; runner/compute still cost | Same | Same with optional external environment providers; their usage may cost |
| Extensibility | Adapter protocol at boundary | Interface-rich implementation | Very suitable for benchmark integration |

**Proposed decision:** Python 3 with strict JSON contract and normal Python package structure, optional validation/CLI dependencies only if pinned and actually tested. A standard-library first slice is a legitimate lower-risk bootstrap if dependencies cannot be acquired safely; record departure from provisional Pydantic/Typer/Pytest preference and add them later only when useful. Do not present a plain local subprocess as proof of sandbox isolation. Prefer a separate verifier process with actual sandbox and fixed policy, then make Harbor compatibility an optional integration rather than clone a benchmark framework. No paid model or hosted service is needed for the synthetic demonstration. .NET remains viable for a future adapter but not a criterion-free technology choice.
