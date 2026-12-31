# Benchmark methodology

**Status:** proposed protocol, not measured multi-agent reliability. The offline adversarial fixtures measure implemented decision controls on their declared examples only.

## Stage 1: contract and synthetic negatives

For each required scenario A–J, preserve a frozen baseline, task specification, candidate patch and independently adjudicated expected policy decision. Keep the oracle and policy outside candidate workspace. Execute each patch in a clean controlled environment; verify receipt identity and completeness separately. Positive correct implementation and legitimate test change cases prevent trivial reject-all behavior. Fake success, deleted/weak tests, security regression, swallowed errors, CI bypass, missing evidence and hostile text must not be accepted. Add adversarial cases for path traversal/symlinks, secret redaction, bogus exit status, output truncation/timeouts, stale artifact, changed policy, nondeterministic tool failure and over-budget repair. Explicitly label tests of mocked execution as contract tests, not sandbox penetration tests.

## Stage 2: paired controlled evaluation

- Construct independently reviewed, frozen tasks across Python, TypeScript and .NET where feasible. Use fresh held-out tasks plus permission-compatible benchmark subsets; record origin, version, known contamination, base commit and oracle.
- For each task use equal candidate generation model/version, prompt, resources, allowed tools and initial patch. Randomize execution order and fresh isolated environment. Freeze the ground truth or expected behavior before reviewing candidate outcomes. Give all systems the same task and budget; do not allow access to reference patch, test oracle or alternative condition outputs.
- A: agent-only final success assertion. B: independent deterministic policy check. C: B plus independently generated, advisory critic. D: C plus maximum N bounded repair attempts. Compare A/B and B/C on the same initial patch; D differs because repairs can change the candidate, so measure final result and total budget separately. No deterministic mandatory gate can be overridden in C/D. Predefine the critic role and version, budget and prompt; cannot edit patch/policy.
- Use blinded human adjudication of actual requirement satisfaction and security/integrity label for all candidate pairs, including apparently valid and faulty examples. Two expert raters where feasible and adjudicate disagreement, reporting raw agreement and confidence intervals. Holdout labels and evaluator artifacts protected.
- Record all attempts, including timeouts, missing evidence, unknown, and manual review. Never drop them from denominator silently. Report both correctness-conditioned results and overall task completion. Unresolved outcome is not pass.

## Metrics and denominators

Let N be attempted tasks, with valid and defective candidate labels established independently. Report N, valid, defective, unknown oracle and policy decision counts.

- Verified task success = independently correct AND policy PASS / N.
- False acceptance = defective but PASS / all independently defective candidates.
- False rejection = independently valid but FAIL / all independently valid candidates; additionally report valid non-pass (FAIL + INCONCLUSIVE + MANUAL REVIEW) to expose false-negative operational friction.
- Detection = true flags / relevant confirmed defective cases, separated by security, tampering and correctness.
- Review precision = correct critic findings / all reviewed findings; recall = detected ground-truth issues / all ground-truth issues.
- Repair count and candidate-change history, median/p95 runtime, test and scanner coverage, timeouts, tokens and billed cost where known.
- Cost per verified task = total actual cost divided by count of independently correct PASS outcomes; undefined if zero.
- Uncertainty: Wilson 95% intervals for simple proportions; paired bootstrap confidence interval or paired exact test for within-task effects. Cluster repeated model trials by task. Small synthetic sample is not evidence of production generalization.

## Reproduction and missingness

Pin task manifest, base, candidate SHA-256, policy, oracle, model/runner versions, scanner DB digest/retrieval time, dependency/image lock, test commands, seed if exposed and raw bounded redacted logs. Identical source and environment can support repeatable execution; no claim of bit-reproducible binaries unless separately measured. Regrade each candidate from pristine baseline, not mutated agent workspace. Do not reuse cached result across distinct candidate or policy digests. Avoid network except approved model endpoint for real runners and controlled dependency provisioning; no external source access or secrets in synthetic MVP.

Report actual measured metrics only after runs; zero unscored results, benchmark fixtures and protocol are not a successful controlled experiment.
