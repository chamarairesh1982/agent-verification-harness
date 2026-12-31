# Roadmap

| Phase | Deliverable | Exit gate |
|---|---|---|
| 0 Research | Primary-source evidence and competitor gap | Known precedent/limitation explicit; no unsupported novelty |
| 1 Architecture | 18-doc draft, task/policy/evidence contracts, threat model, design review | Independent review confirms trust boundary, acceptance and blocked paths |
| 2 Repository | New public personal repo, README/licenses recommendation, contribution/security/issue/PR templates, CI and development branch | No existing repo changes, no main auto-merge, no external packages |
| 3 Offline MVP | Exact trusted fixture baseline and mock candidate workflow, independent acceptance, scope/security checks and deterministic policy/report/CLI | Actual unit/integration+fixture tests, exact manifest, clean checkout; arbitrary code mode blocked without tested sandbox |
| 4 Real agent | One documented adapter integrated to verified sandbox | Credentials/cost approved, actual integration tests, no model self-grading |
| 5 Adversarial suite | A–J plus negative/positive controls | All named cases match fixed expectations, missing evidence refuses |
| 6 Evaluation | Paired, blinded, preregistered experiments with actual results | Metrics + uncertainty, no fabricated benchmark scores |
| 7 Release | Versioned candidate release and truthful docs | Human PR merge and package publication separately approved; no auto publication |

First next three priorities after offline slice: enforce/verifiably test actual sandbox and independent oracle, integration-test one approved runner, execute controlled experiments with separately adjudicated tasks. In absence of external dependencies, maintain trusted synthetic workflow and explicit unimplemented states, do not simulate real execution.
