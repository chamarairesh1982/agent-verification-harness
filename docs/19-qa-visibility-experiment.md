# QA visibility experiment — implementation contract

## Purpose
Evaluate whether patch visibility while generating QA tests changes downstream review errors. This is an **independent open-source implementation idea**, not a copy of private academic material and not an empirical result.

## Controlled comparison
- Freeze a task, baseline commit, candidate patch and independently adjudicated correctness label.
- Randomise paired run order and use fresh agent sessions, separate workspaces and identical model, prompts, tools, budgets and requirements.
- **Aware:** QA can read baseline, requirements and candidate patch.
- **Blind:** QA can read baseline and requirements only. Enforce exclusion of candidate diff, files, logs, tool outputs, cache, conversation history and developer explanations; do not rely on prompt instructions.
- Lock both independently generated test suites before either suite is executed against the same candidate.
- Keep mandatory security policy identical; record mandatory blocks separately.
- Use fresh reviewer instances with the same reviewer settings; reviewer sees the patch and evidence from its own arm, never the answer key.
- Record first recommendation, abstention and invalid runs. Do not conflate test failures with reviewer verdicts.

## Metrics
- Faulty approval rate = faulty candidates approved / all eligible faulty candidates.
- Unnecessary rework rate = correct candidates rejected / all eligible correct candidates.
- Also report abstention, invalid and timeout rates, paired disagreements, cost, latency and confidence intervals.
- Denominators of zero are undefined, not zero. Cluster repeated runs by issue.
- Separate synthetic demonstration results from actual agent benchmark results.

## Implemented in this PR
`qa_visibility.py` is a pure, fail-closed artifact selection and digest-check contract. It rejects blind manifests containing explicitly candidate-derived artifacts. Tests cover allowed visibility, leakage, missing attestations and tampering.

## Not implemented / safety boundary
This module **does not create a sandbox or verify an attestation**. An external trusted orchestrator must establish and validate isolation, enforce filesystem and tool ACLs, strip candidate data from all other channels and record verifiable attestation provenance. Caller-provided `isolation_attested=True` alone is not security evidence. Never use this contract to run arbitrary untrusted code. No model calls, repository changes, merge or deployment are performed by the module.

## Acceptance gate before a real pilot
1. Trusted sandbox isolation and host-side canary tests independently pass.
2. Workspace/tool/log/history leak tests demonstrate blind access is denied.
3. Frozen suites, independent labels and paired design are audited.
4. Existing fixture-only safety boundary remains unchanged.
