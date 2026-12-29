# VulnOps workflow logging and OMP upgrades

The host collector uses the same per-launcher spool for live delivery, retry and
the final JSONL. The S3 copy identifies a completed capture during replay.
Controller and worker sessions have distinct IDs. OMP supplies
session, turn, tool and worker events. The harness adds committed workflow
transitions and one publication event per completed canonical phase output.
Advantage phase acceptance records the validator's disposition. Audit, Advantage
and remediation publishers record their own canonical output, including a
skipped phase that produces a closure. A live follow-up shares its launcher's
session capture and publishes the lab observations locally.
Worker packets and intermediate writes stay in the existing workflow artifacts.

S3 delivery is enabled by default after one-time host provisioning. An AWS outage
delays delivery of spooled events. When the local FIFO or disk cannot accept an
event, the audit continues and capture may have gaps.

| Capability | Runtime behavior | Acceptance check |
|---|---|---|
| Post-audit live verification | Use `/verify-live --engine artex --from-audit` or another named engine to include confirmed findings. Direct replay with `/verify-live --from-audit` uses the same scoped case selection. Omitting the flag limits verification to outstanding deployment questions. Use `/scan-live --blind` for discovery without source context. [Verification workflow](WORKFLOWS.md#live-verification-after-publication) | Exercise a linked case and a zero-case report. Check responding peer attribution, original publication hashes and [identical assignments](tests/test_live_audit_handoff.py). |
| Availability and discovery | `/verify-live --check` handles HTTP status before inference. `/scan-live` defaults to AntiFox. ARTEX, AntiFox and Strix use the existing audit route. [Host guide](deploy/live-engines/README.md) | Confirm the status check starts no model or engine. Verify the independent replay and coverage records. Check that the next audit reviews leads against current source. [Measured results](deploy/live-engines/BENCHMARKS.md) |
| Audit gateway | Linux OMP 19.7.0 shares the selected model and reasoning effort through a temporary gateway. Compatible models can select `persistent`. Provider credentials remain with OMP. [Architecture](ARCHITECTURE.md#live-verification-and-discovery) | Verify catalog support, tool calling, model isolation, credential filtering, cancellation and closed target access after cleanup. |
| Workflow logging | Every ordinary audit, Advantage and remediation launcher emits bounded workflow metadata through a nonblocking local FIFO. A host service streams immutable event objects to S3 and uploads the closed spool as the final JSONL. [Host setup](offline.md#workflow-logging) | Observe events before launcher exit, distinct parallel workers, checksum-verified replay after an outage, and an interruption record after an abrupt exit. A stalled collector or AWS client must leave the workflow responsive. |
| Peer coordination | Linux OMP 19.7.0 generates `task.crossInstance: false` for all launchers. macOS OMP 18.13.1 predates cross-instance messaging. [Config generator](scripts/bootstrap-omp.sh) · [Pinned OMP setting](https://github.com/can1357/oh-my-pi/blob/v19.7.0/packages/coding-agent/src/task/settings.ts#L515-L526) | Two interactive sessions in the same directory cannot discover, message or wake each other's workers. The owning coordinator can message its worker and receive its strict terminal result. |
| Verifier skills | The SAST verifier autoloads exclusion rules, self-verification and severity guidance. Source checkouts and installed images validate the declarations against the local skills. Case-specific guidance remains available on demand. [Verifier instructions](.omp/agents/vulnops-verify-one.md) · [Pinned OMP agent definitions](https://github.com/can1357/oh-my-pi/blob/v19.7.0/docs/task-agent-discovery.md) | Inspect the verifier's first prompt in a disposable fixture with reachable and mitigated candidates. Missing and duplicate skill names must fail validation in both environments. |
| Structural search | The Linux ThreatHunter deep-dive worker can use native `ast_grep` with an explicit regular source file, repository inventory and local grammar. Structural edits are disabled. Reopen matched lines before citing them. [Worker instructions](.omp/agents/vulnops-deepdive-chunk.md) · [Runtime guard](.omp/guards/structural-search.mjs) · [Pinned OMP tool selection](https://github.com/can1357/oh-my-pi/blob/v19.7.0/packages/coding-agent/src/tools/registry.ts#L803-L816) | With Codegraph unavailable, match the multiline authorization call and exclude the textual lookalike. Reject another actor, URLs, path escapes and missing grammars before the native tool can fetch anything. |

Provision the host service once. Deploy the generated configuration, runtime guards and agent instructions together after any older OMP sessions have closed.
