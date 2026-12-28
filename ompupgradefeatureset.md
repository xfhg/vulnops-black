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

| Change | Runtime behavior | Acceptance check |
|---|---|---|
| Post-audit live verification | On Linux, `/verify-live` uses host tools and the host network to follow findings across the controlled lab. Bubblewrap protects the checkout and imported evidence while probes write in their own workspace. [Operator guide](WORKFLOWS.md#live-verification-after-publication) | Follow a finding to a second lab service and publish the responding URL or socket peer. Check the original reports retain their bytes. |
| Workflow logging | Every ordinary audit, Advantage and remediation launcher emits bounded workflow metadata through a nonblocking local FIFO. A host service streams immutable event objects to S3 and uploads the closed spool as the final JSONL. [Host setup](offline.md#workflow-logging) | Observe events before launcher exit, distinct parallel workers, checksum-verified replay after an outage, and an interruption record after an abrupt exit. A stalled collector or AWS client must leave the workflow responsive. |
| Peer coordination | Linux OMP 19.2.1 generates `task.crossInstance: false` for all launchers. macOS OMP 18.13.1 predates cross-instance messaging. [Config generator](scripts/bootstrap-omp.sh) · [Pinned OMP setting](https://github.com/can1357/oh-my-pi/blob/v19.2.1/packages/coding-agent/src/task/settings.ts#L511-L523) | Two interactive sessions in the same directory cannot discover, message or wake each other's workers. The owning coordinator can message its worker and receive its strict terminal result. |
| Verifier skills | The SAST verifier autoloads exclusion rules, self-verification and severity guidance. Source checkouts and installed images validate the declarations against the local skills. Case-specific guidance remains available on demand. [Verifier instructions](.omp/agents/vulnops-verify-one.md) · [Pinned OMP agent definitions](https://github.com/can1357/oh-my-pi/blob/v19.2.1/docs/task-agent-discovery.md) | Inspect the verifier's first prompt in a disposable fixture with reachable and mitigated candidates. Missing and duplicate skill names must fail validation in both environments. |
| Structural search | The Linux ThreatHunter deep-dive worker can use native `ast_grep` with an explicit regular source file, repository inventory and local grammar. Structural edits are disabled. Reopen matched lines before citing them. [Worker instructions](.omp/agents/vulnops-deepdive-chunk.md) · [Runtime guard](.omp/guards/structural-search.mjs) · [Pinned OMP tool selection](https://github.com/can1357/oh-my-pi/blob/v19.2.1/packages/coding-agent/src/tools/index.ts#L744-L768) | With Codegraph unavailable, match the multiline authorization call and exclude the textual lookalike. Reject another actor, URLs, path escapes and missing grammars before the native tool can fetch anything. |

Provision the host service once. Deploy the generated configuration, runtime guards and agent instructions together after any older OMP sessions have closed.
