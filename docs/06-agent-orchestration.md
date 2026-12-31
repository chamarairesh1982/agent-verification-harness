# Agent orchestration

State machine: VALIDATE → PREPARE → PROPOSE → INTEGRITY → REPLAY → VERIFY → CRITIC (optional) → EVIDENCE → DECIDE → STOP or REPAIR. Any incomplete stage yields INCONCLUSIVE unless a known mandatory violation already forces FAIL. Do not execute candidate after integrity failure. Each attempt is a fresh replay from the exact baseline with its own patch and independent results; no state leakage or reuse of prior passing tests. Preserve attempts and bounded failure details.

Adapters proposed:
- Mock adapter: deterministic synthetic patch catalogue, trusted only when exact fixture digest matches; claim field never trusted.
- Codex: documented `codex exec --json` or SDK in disposable restricted environment, provider authentication only after approval. Validate actual integration and events, no operational claim before.
- Claude Code: CLI/SDK lifecycle hooks and structured invocation; external trusted policy, not candidate-authored hooks.
- OpenHands: SDK adapter for workspace/tool layer; require runtime container config and resource enforcement.

Agent outputs are data. It cannot instruct verifier to skip policy, read hidden oracle, execute arbitrary command from source text, request larger budget, or change the approved scope. Repair receives redacted structured failure reasons, no hidden tests or secrets. Default no critic model, deterministic mock/advisory only. A critic can request MANUAL REVIEW when uncertain; it cannot reverse FAIL or INCONCLUSIVE. Store prompt/model/tool versions when applicable. Exit after bounded max repair count; no autonomous retry indefinitely.

No credentials, paid API, private repo, scheduling or publication tool is included. Review and merge remain separate human actions.
