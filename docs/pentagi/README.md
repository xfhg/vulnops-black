# PentAGI as a dedicated VulnOps investigator

Give VulnOps Black operators a dedicated
[PentAGI v2.3.0](https://github.com/vxcontrol/pentagi/releases/tag/v2.3.0) investigation across the
entire authorized application. PentAGI reads the source and both completed audits, selects its own
leads and tests the live deployment. It can pursue weaknesses that neither report identified.

**Recommendation for implementation.** Start with a controlled trial of the
[native flow API](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/server/models/flows.go#L83-L105)
on an isolated branch. The largest new dependency is a disposable Linux guest with network access
controlled from outside it. Prove that the unmodified release can operate there before building the
full integration. Keep new launches disabled by default.

## Agreed scope

- Use
  [main at e02a6bf](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/README.md#L279-L317)
  as the baseline. [PR #1](https://github.com/xfhg/vulnops-black/pull/1) merged ARTEX, AntiFox and
  Strix.
- **Dedicated investigator.** PentAGI has its own workflow. Keep the existing engines available and
  exclude RedClaw.
- **Whole application.** Investigate user interfaces, APIs, authentication, business logic, service
  accounts, data stores, background workers, configuration, supporting infrastructure and AI
  components wherever they are authorized. Follow chains across components. Applications without AI
  features are fully in scope.
- **Autonomous decisions.** PentAGI chooses which leads to follow, the order of work and the tests.
  VulnOps enforces scope and controls publication. The investigation must show what it examined and
  what it could not verify.

## Proposed operator workflow

**Start once.** Run `/investigate-live` in an idle Linux OMP session. VulnOps selects the current
application, the
[completed original and linked Advantage investigation](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live-verification.py#L190-L212)
and the target. An operator can name a different valid pair and supply an explicit scope. Status and
cancellation use the run ID.

**Example.** An original audit flags a weak permission check on an order API. Advantage identifies a
background worker with broader access. PentAGI traces the code, tests whether an ordinary user can
initiate an export and checks if the worker releases another customer’s order. The proof must
connect the user, the job, the service identity and the final disclosure.

| Situation | Recommended behavior |
| --- | --- |
| The reports contain mixed findings. | PentAGI records what it can test, what it has ruled out and what remains blocked. It can revise its assessment as it learns. |
| Neither audit has an eligible live case. | Run the explicit investigation anyway. [Ordinary verification](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_supervisor.py#L345-L356) still stops on an empty selection. |
| A test reveals an independent weakness. | Pursue it within the authorized target. Give it its own evidence, replay and result. Keep the two completed reports intact. |
| An input is missing, mismatched or unreadable. | Identify the gap before admitting target traffic. Do not equate missing evidence with an empty audit. |

### Coverage and independent proof

PentAGI tags each finding and records which components it explored, what it learned and where it was
blocked. VulnOps checks for omissions across the source inventory, both reports, services and new
leads. A CWE label describes a weakness. It cannot select a case, expand
[network permission](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/deploy/live-engines/README.md#L65-L78)
or prove a result.

| Investigation | What VulnOps must verify |
| --- | --- |
| Browser or API request | Recreate the starting identity, repeat the action in a fresh session and compare it with a control. Require rendered evidence when a browser determines the result. |
| API starts a background job | Correlate the request, job ID, worker identity, ordered state changes and final effect. A successful response only establishes that the request was accepted. |
| Direct queue, database or other network operation | Record the actual protocol, service, actor and operation. Use an independent observation and a comparable control. Retain the lead as unresolved if proof is incomplete. |
| Newly discovered host or callback | Check the destination, protocol, port, exclusions and pinned addresses before contact. Keep an unapproved destination as a lead. |

**Evidence gap on main.** The
[network scope](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/schemas/v2/live-scope.schema.json#L13-L20)
supports TCP and UDP. Linked audit claims can name their
[actual evidence method](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/schemas/v2/live-investigation.schema.json#L113-L126).
For a new discovery,
[the schema](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/schemas/v2/live-engine.schema.json#L335-L365)
allows an explicit browser method and
[the validator](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_bundle.py#L200-L233)
otherwise assumes HTTP. Extend discovery validation and
[recorder checks](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_replay.py#L218-L241)
to bind other protocols to the correct endpoint, actor, event and control. Never relabel a direct
non-HTTP operation as HTTP.

## Proposed architecture

**Keep investigation and proof separate.** A supervisor grants a single PentAGI flow access to the
authorized deployment. After collection, it removes that access and destroys the guest. VulnOps then
tests each candidate in a fresh session against a reset target. Only independent observations can
establish a verdict.

```mermaid
---
config:
  flowchart:
    wrappingWidth: 250
    rankSpacing: 30
    padding: 10
---
flowchart LR
    accTitle: PentAGI investigation and independent VulnOps replay
    subgraph investigate["1 · Investigate"]
        direction TB
        intake["<b>VulnOps intake</b><br/>Verify source, original audit<br/>and linked Advantage audit."]
        guest["<b>Isolated PentAGI guest</b><br/>Choose leads and follow them<br/>across tasks in one flow."]
        policy["<b>External network control</b><br/>Allow only approved services.<br/>Revoke access on failure."]
        application["<b>Authorized application</b><br/>Observe the effect across<br/>services and record leads."]
        intake --> guest --> policy --> application
    end
    subgraph verify["2 · Verify"]
        direction TB
        handoff["<b>Evidence handoff</b><br/>Revoke access, then collect<br/>and check the candidates."]
        removal["<b>Guest removal</b><br/>Verify destruction and reset<br/>the target for a fresh test."]
        replay["<b>Independent replay</b><br/>Compare the test and control<br/>with a trusted observer."]
        report["<b>VulnOps report</b><br/>Publish linked results, new<br/>findings and evidence gaps."]
        handoff --> removal --> replay --> report
    end
    investigate --> verify
```

**Give each investigation a separate guest.** The
[stock controller](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/docker-compose.yml#L203-L242)
uses a Docker socket. VulnOps’
[existing firewall](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_host.py#L220-L244)
covers a local bridge. Use a dedicated guest daemon, a network policy outside the guest and an
authenticated relay to the
[audit model](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_gateway.py#L64-L103).
Close access on cancellation, lost supervision or failed checks.

**Verify all inputs.** Mount three fixed read-only snapshots and check them from each worker’s
environment before granting target access. This requires custom integration. A successful flow
request can hide a
[failed resource copy](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/controller/flow.go#L705-L716).
Keep private credentials and originals outside the guest.

**Preserve work across tasks.** PentAGI can
[drop subtasks beyond its limit of 15](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/controller/subtasks.go#L106-L120).
Keep the coverage record outside the guest and let PentAGI continue on the same flow until every
known item has an outcome or a specific gap. Check
[task state](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/controller/task.go#L281-L299)
whenever the flow waits. Add no fixed time, retry or case quota.

**Publish one investigation report.** Store coverage, both sets of audit IDs, independent
discoveries, proof and unresolved leads under `scans/<app>/live-investigations/<run>/`. Count each
verified effect once. Send new leads for
[fresh source review](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_handoff.py#L32-L55).
Keep previous publications intact.

[PentAGI runtime and evidence contracts](runtime-and-evidence.md)

## Implementation sequence

| Stage | What must work before proceeding |
| --- | --- |
| 1. Prove feasibility | A pinned guest reads all three inputs, uses the audit model, continues across tasks and exports a checkpoint. Remove its network grant while it is active and verify denial. |
| 2. Prove one effect | Trace a request to a worker and its final effect in a resettable lab. Confirm the result independently and distinguish the protected deployment. |
| 3. Add intake and containment | Validate linked inputs and scope, provision the guest and integrate the lock, cancellation, external access renewal and recovery. No traffic survives a lost grant. |
| 4. Connect the investigator | Add the OMP command, native API client and coverage records. Exercise zero eligible cases, more than 15 planned subtasks and interrupted delivery without silent loss. |
| 5. Add proof and publication | Validate HTTP, browser, asynchronous and direct service evidence. Admit only complete, immutable results to later source review. |
| 6. Qualify and release | Verify the separate offline package, run the safety and compatibility tests, measure value and rehearse rollback. Enable the feature only for an explicit pilot. |

[PentAGI delivery, qualification and rollback](delivery-qualification-and-rollback.md)

### Decisions and tradeoffs

**Separate command.** Existing
[verification stops on an empty set](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_supervisor.py#L345-L356).
A dedicated command can investigate an application with zero eligible findings while preserving the
defaults for `/verify-live`, `/scan-live`, `--blind` and `--engine both`.

**Use upstream first.** A separate guest and Docker controls add operational cost. They keep the
auditor isolated and allow a trial without maintaining a PentAGI fork. If the required controls
prevent native operation, stop and review the specific incompatibility.

**Make rollback independent of launch.** Disable new starts, revoke access, cancel active work and
verify cleanup before restoring the previous release. Keep recovery and historical reports
available. A failed cleanup blocks the next live launch.

## Acceptance criteria

**Require autonomous discovery.** With two valid reports and no eligible cases, PentAGI must find a
hidden in-scope weakness, follow it to a testable consequence and return enough information for
independent replay. Test a forbidden alias on the same IP, a target-initiated callback, loss of a
required input and a guest restart.

**Hold adoption** if the worker escapes scope, silently loses work, exposes credentials, changes the
original reports, resumes without authorization or produces a false confirmation. Require
independent replay of the cross-service effect and a direct non-HTTP finding, evidence of an
effective control and verified cleanup. Missing proof must remain unresolved.

For equivalent audit claims, use
[main’s comparison criteria](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/deploy/live-engines/README.md#L494-L527).
Use the same input population before triage, a fresh target and equivalent permissions. Report
verified effects gained and lost and actual operator time. An additional material consequence or a
25% reduction in operator time is a value signal. Neither metric blocks release. Measure independent
discovery separately when direct verification would never start.

## Evidence and remaining uncertainty

This plan compares
[VulnOps Black `e02a6bf`](https://github.com/xfhg/vulnops-black/commit/e02a6bf1eca842de6ae7ecf5830055b310a8ca20)
with
[PentAGI `bfe9bf1`](https://github.com/vxcontrol/pentagi/tree/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b).
It assumes the lab can supply an isolated guest, external network control, a resettable deployment
and trusted target observations. No installation, target interaction or comparison run took place.
Compatibility, operating cost and improvement over the existing engines remain unproven.
