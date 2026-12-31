# Security threat model

## Assets and boundaries
Trusted policy/task/oracle, independent verifier runtime, baseline, candidate digest, evidence recipient, host secret store, repository write permissions. Attacker controls candidate patch, arbitrary repo strings and possibly generated code, dependencies, build configuration, logs and apparent test result. Agent might be merely mistaken or intentionally game the grader. No host credentials or other repositories within candidate environment.

| Threat | Control | Validation target / residual |
|---|---|---|
| Agent self-reports success | Independent execution and exact expected test identities | Fake-success case fails. Test oracle itself can be wrong. |
| Deleted/weakened assertions, skipped discovery, CI edits | Compare protected file bytes/modes/paths and original trusted oracle; review legitimate change | Cases C/D/G/J. Static pattern not general proof. |
| Prompt injection from repository | Treat text as untrusted data, fixed adapter protocol, no command-from-prose | Case I. Model-only reviewer not trusted for mandatory controls. |
| Path escape, symlink, submodule, Git config/filter/hook | Bounded canonical paths and modes, reject escapes, use trusted fresh Git config/export, no dangerous filters/hook execution | Negative paths and modes tested. Race and filesystem semantics require scrutiny. |
| Executing malicious build/test code | Actual sandbox before untrusted execution; no host socket, privileged container or host mounts, dedicated uid, no network; resource cap | Local fixture subprocess is not security boundary. Arbitrary candidate denied without tested backend. Container shared kernel escape remains possible. |
| Grader manipulation | Separate disposable verifier, trusted oracle/policy outside candidate, no attacker write to evidence; isolate interpreter imports | Tampered result artifact invalid; scoped synthetic fixture only until real containment proven. |
| Secret exfiltration | Minimal allowlisted env, no credentials, outbound network blocked, redact bounded logs before storing | Test no inherited synthetic secret, no secret-containing logs, no data upload. Redaction patterns incomplete defense; do not expose secret in first place. |
| Dependency/supply chain | Pinned tools/images/dependencies, separate trusted provisioning, advisory provenance/scan outside candidate control | Known vulnerabilities only. Missing advisory coverage explicit; no network fallback on unavailable scanner. |
| Untrusted CI | Read-only permission token, no privileged pull_request_target execution, SHA-pinned actions, candidate cannot alter trusted verifier | GitHub Actions guidance in research review. Protect workflow via review; provider limits still apply. |
| Denial of service | Timeout, bounded file/patch/outputs, resource limits, max attempts and cancellation | Timeout → INCONCLUSIVE; validate actual enforcement before claiming arbitrary containment. |
| Evidence alteration | Exact artifact hash, attempt chain, manifest verify and complete-gate check; store host-only | Hash detects mismatch given trusted expected value; does not prove identity/signature. |
| Unauthorized merge/publish | No merge, deploy or package tool; human reviews exact commit | Always report review candidate only. |

Production prerequisites: execute hostile-code tests within purpose-built isolated environment; verify resource enforcement and network/secret absence; protect oracle outside attacker process; review supply chain and platform trust; integrate signed provenance later if warranted. No production security claim from synthetic fixture tests. Disclosure process SECURITY.md in repository setup, no publication of exploitable sensitive evidence. 
