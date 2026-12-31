# System architecture

```mermaid
flowchart TD
  T[Trusted versioned Task + Policy + baseline] --> C[Coordinator]
  C --> A[Adapter]
  A --> W[Disposable generation workspace]
  W --> P[Candidate patch + digest]
  P --> I[Trusted path/scope and integrity gate]
  I --> V[Independent fresh verifier environment]
  T --> V
  V --> E[Tests + security + integrity evidence]
  E --> Q[Optional read-only critic]
  E --> G[Deterministic policy gate]
  Q --> G
  G --> R[Immutable report and review candidate]
  G --> B[Bounded repair]
  B --> A
```

## Trust split
Trusted host: task parser, policy, oracle, verifier executable, baseline commit, coordinator, evidence writer. Untrusted: agent output, patch, candidate files, dependency declarations, tool outputs, repo prose. Agent cannot access the trusted runner policy or evidence store. Candidate patch is independently inspected before any test execution. Replay through an isolated verifier in clean baseline, not in the agent's own workspace. Prefer a separate verifier container and process; for initial fixture runner, only exact internally generated trusted code/patch is permitted. Do not claim protection against hostile arbitrary code without real capability enforcement.

### Module contracts
- TaskSpec: strict JSON, version, exact baseline, allow/protect paths, commands, constraints.
- Adapter: propose(task, workspace, previous_findings) → patch bytes and metadata (claim only). No credentials in offline mode.
- Executor: run immutable argv on clean replayed tree with limits → structured completion or missing evidence; separate trusted oracle file, not candidate-chosen tests.
- Integrity: actual replayed tree change inspection + protected bytes, allowed path and mode checks; reject links/submodules and policy changes.
- Scanner: fixed rule set and version; security findings independent of agent. Detect known synthetic conditions, not universal scanner.
- Critic: read-only structured findings, cannot score required gates or modify candidate.
- Policy: pure function, exact completeness and statuses; deterministic decision precedence.
- Evidence: host-only report + artifact digests and prior attempt references. Report hash is integrity check; no authenticity attestation unless externally signed.

### Alternatives
Python vs .NET vs Harbor-first documented in competitor analysis. Use compact modules rather than premature microservices. Standard-library bootstrap acceptable if dependency gates cannot be validated; prefer Pydantic/Typer/Pytest once pinned. No database required; directory-based, content-addressed JSON with optional SQLite index later. Use JSON, not unsafe YAML execution or pickle. Initial package does not make remote connections unless explicitly approved integration.

## File ownership
Task/benchmark fixtures and tests committed in this new repo only. Policy and verifier artifacts never overridden by candidate changes. CLI returns report path, decision and exit code; never merges or deploys. External production integrations out of scope.
