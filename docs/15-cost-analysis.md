# Cost model and guardrails

The offline synthetic fixture workflow requires no model key, paid deployment, hosted database, queue service or cloud account. Existing machine, storage and electricity still have costs. This is not a guarantee that running arbitrary jobs or external model services is free.

| Component | Initial choice | Measured/unknown costs |
|---|---|---|
| Local CLI / fixture runner | Existing machine, standard library or locked local dependencies | No required incremental inference or cloud fee; walltime and local hardware use must be measured. |
| Container execution | Local disposable, least-privilege environment, pinned image and trusted pre-provisioned dependencies | Container download/storage and CPU time vary; no cloud purchase authorized. |
| GitHub CI | Standard public hosted runner; limited read-only token and no candidate secrets | Standard hosted runners for public repositories are currently free per [GitHub Actions billing documentation](https://docs.github.com/en/actions/concepts/billing-and-usage). Paid/larger runners, private repository quotas and external services differ. |
| External AI agent or critic | Disabled by default | Model input/output/cache/tool usage can be billed separately; see [OpenAI pricing](https://platform.openai.com/pricing/) and each authorized provider's official terms. No real-agent run without authorized credentials and budget. |
| Security/dependency scanners | Local pinned scanners and cached trusted advisory snapshot where feasible | Network service availability and freshness matter; offline unknown advisory state must not become PASS. |

For real experiments use an explicit per-run budget with max repair attempts, process walltime, memory, CPU, PIDs, disk/log bytes, tool requests, model tokens and API expenditure. Cancel and record incomplete results instead of infinite retries. Total cost includes input token units × input price, output units × output price, tool/provider fees and external compute. Cost per verified task uses actual billed total divided by independently correct accepted tasks; record missing usage rather than a fabricated zero. Do not set up or publish external packages, configure paid services or add production credentials without owner approval.

Research date 31 December 2026; prices and quotas can change. Reference primary pricing before a future paid run.
