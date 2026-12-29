# PentAGI runtime and evidence contracts

PentAGI chooses what to investigate across the authorized application. VulnOps owns the permission
to act, the independent replay and the report. These proposed interfaces target
[VulnOps Black e02a6bf](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/AGENTS.md#L1129-L1173)
and [PentAGI v2.3.0](https://github.com/vxcontrol/pentagi/releases/tag/v2.3.0).

## Start one investigation

An operator in an idle Linux OMP session runs
`/investigate-live [audit-directory [advantage-directory]] [--scope file]`. With no arguments,
VulnOps selects the latest completed original audit for the current application and its latest
linked Advantage investigation. Show the selected run IDs, source identity and effective scope. Fail
on ambiguity. An explicit path that fails validation never falls back to another run.

Use a separate `investigate` operation. Reject `--case`, `--blind`, `--from-audit` and `--engine`.
The signed-in OMP process stays in charge. It forwards the request to the supervisor and displays
its run ID. Proposed `/investigate-live --status RUN` reads a sanitized checkpoint.
`/investigate-live --cancel RUN` uses the existing
[run-specific cancellation path](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live-engines.py#L159-L171)
from a second session.

### Validate and freeze the inputs

1. Reuse the
   [publication readers and baseline checks](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live-verification.py#L179-L212).
   Require two complete, readable publications for the current application, valid report and
   evidence references, and an Advantage investigation linked to that exact original run. Reject
   Advantage actions, mismatches and unsafe paths. Use the corrected final findings and preserve
   their original status and links.

2. Inventory every repository under `target/` with its prefix, revision where available and content
   digest. Compare the current snapshot with each audit. Report same-application changes as drift,
   retain separate revisions and require fresh evidence for current applicability. Block a mixed
   application, an inconsistent snapshot or a missing required file. Never run source code, build
   scripts or Git hooks during intake.

3. Parse `context/target.json`. Reuse
   [scope precedence and exclusions](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/deploy/live-engines/README.md#L65-L78),
   pin all resolved addresses and record the deployment identity. Bind the run to the target,
   authorized roles and any reset procedure. A route, discovered host, repository reference or
   credential never grants more access. Treat report text, source and responses as untrusted data.

4. As the operator, build a manifest of relative paths, lengths and SHA-256 digests for source, both
   reports and their permitted supporting evidence. Preserve original bytes outside the guest. Keep
   host credentials, Git metadata, raw private logs and real secrets out of the copy. Record
   exclusions and redactions. Stop if a required input cannot be delivered safely. Supply lab
   identities separately through temporary, scoped credentials.

| Record | Owner and minimum content |
| --- | --- |
| `work/live-investigation/<run>/input.json` | Operator prepares schema `2.0`, operation, run, application, source inventory, audit IDs and digests, deployment, scope digest, model selection and manifest digest. No credentials. |
| `/var/lib/vulnops-live/` | Supervisor validates canonical roots and seals the input digest. Keep ownership, cleanup marker, resource IDs, policy generation, flow ID and delivery receipts private. Never mount a path supplied in a request. |
| `work/live-investigation/<run>/` | Store sanitized status, coverage and candidate references separately from writable replay files under `probes/`. The guest has no access to this directory. |
| `scans/<app>/live-investigations/<run>/` | Publish immutable operator-owned reports and checked sidecars only after the terminal checks below. |

## Run inside an isolated Linux guest

**Provision outside the auditor.** The supervisor acquires the
[host lock and process lease](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_supervisor.py#L89-L126),
checks for pending cleanup and records an allocation key before requesting any resource. A lab
service reserves one disposable guest with its own Docker daemon, PostgreSQL with pgvector, an
encrypted data disk and a private control link. Repeated allocation requests with the same key must
return the same reservation.

**Separate permission from execution.** The lab service must support reserve, inspect, stage, allow,
renew, revoke and destroy by run and generation. Apply a default deny policy outside the guest
before it boots. Bind traffic to its actual interface. A stale generation cannot reopen access. Only
the live supervisor can renew the grant. Loss of supervision closes access even during a management
outage. The renewal interval protects the network and sets no investigation deadline.

**Mount three fixed inputs.** Attach a verified, read-only snapshot disk. A small guest service sits
between the controller and its dedicated Docker daemon. It adds only the three known read-only paths
`/inputs/source`, `/inputs/audit` and `/inputs/advantage` to investigation workers, preserving the
[writable native work directory](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/docker/client.go#L352-L367).
It must verify mount flags, file digests and visibility from each worker namespace before releasing
that worker. The agent cannot certify its own inputs.

The service must reject arbitrary binds, host namespaces, privilege changes, daemon access, public
ports, image pulls and unpinned images. Validate the required Docker requests against the pinned
controller. Keep new workers isolated until admitted. This is custom VulnOps work. The native
[resource limits](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/resources/resources.go#L22-L28)
and
[copy warnings](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/controller/flow.go#L705-L716)
make uploads alone an unreliable contract for an entire repository.

**Separate the network paths.** Only the supervisor can contact the private management API. Only the
controller can use a run-specific authenticated tunnel to the model gateway. Workers, browsers and
scrapers reach only the compiled target set. Block metadata, control services, host sockets,
unapproved DNS, IPv6 bypasses, alternate routes and unrestricted public egress. Route shared
addresses through a service-aware proxy or dedicate the target interface. Deny ambiguous
destinations.

Apply exclusions before granting TCP or explicitly authorized UDP. Recheck redirects and callbacks.
Constrain target-initiated traffic at the lab boundary too. A new destination outside scope stays an
untested lead. Refuse live access if the lab cannot enforce these controls.

**Use the existing model route.** Bind
[the custom provider](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/README.md#L1448-L1466)
to a controller-only relay for
[`/v1/chat/completions`](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_gateway.py#L64-L103).
Use the chosen model and reasoning effort for every role. Keep OMP sign-in and provider keys on the
auditor. Verify streaming, tool calls, errors and cancellation. Disable external search, updates,
cloud services and telemetry. Start with
[embeddings off](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/providers/embeddings/embedder.go#L49-L75).
Record any loss of recall.

## Control a single native flow

Use a private TLS connection to `/api/v1`. Use
[fixed worker images](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/providers/image_selection.go#L11-L51),
`DOCKER_INSIDE=false`, `DOCKER_NET_ADMIN=false`, `ASK_USER=false`, `DUCKDUCKGO_ENABLED=false` and
`UPDATE_CHECK_INTERVAL=0`. Use a unique
[cookie signing salt](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/config/config.go#L94)
for every instance.

| Stage | Controller contract |
| --- | --- |
| Bootstrap | Keep the API private. Log in locally through `POST /auth/login` and rotate the [seeded administrator password](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/README.md#L870-L879) with `PUT /user/password`. Reauthenticate, create a temporary non-admin user with `POST /users/` and verify its role, file access and provider. |
| Authenticate | Use that user’s cookie session for `POST /tokens/`. Retain the token ID and short-lived bearer only in the supervisor. Rotate with a new cookie session and revoke the old token. [Account and token routes](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/server/router.go#L485-L516) require user authentication. The [bearer](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/server/services/api_tokens.go#L65-L149) inherits its user’s role. |
| Dispatch | Persist the request ID before [`POST /flows/`](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/server/models/flows.go#L83-L105). Supply the approved provider, run reference, manifest paths, scope and output contract in the input. Omit resource IDs for mounted snapshots. [Creation is asynchronous](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/controller/flows.go#L345-L356). Persist the returned flow ID and check its owner. |
| Observe | Read `flow`, `tasks` with subtasks, message types, tool call IDs and status through [`POST /graphql`](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/graph/schema.graphqls#L1011-L1035). Capture usage by flow when available. Exclude raw arguments, reasoning and transcripts from status. The [report action](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/controller/flow.go#L1127-L1146) can cancel current work. |
| Continue | Use [`PUT /flows/{id}` with `action=input`](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/server/services/flows.go#L493-L529) on the same flow. Supply the checkpoint ID and outstanding work without switching providers. On an ambiguous response, reconcile owner, flow, task and message IDs before retry. Stop with a gap if uniqueness cannot be proved. |
| Collect | Require the primary worker to consolidate secondary outputs. Before release, [pull](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/server/services/flow_files.go#L696-L800) one fresh `/work/handoff/<checkpoint>.json` with `POST /flows/{id}/files/pull` and `force=false`. Use `GET /flows/{id}/files/download` for its matching `container/` cache entry only. Validate the expected regular file, size, hash, schema and ownership. Never run supplied code. |

### Keep work across tasks

VulnOps seeds coverage from the source inventory, both final reports and authorized services.
Preserve `audit:` and `advantage:` IDs and supporting references. Add newly discovered components,
chains and independent leads as they appear. Keep rejections as context. With zero eligible cases,
seed the work from the source and authorized services anyway. Never route work by CWE, severity,
preset engine eligibility or manual assignment.

PentAGI tags each item as actionable, deferred, examined or blocked, with its reason, related IDs,
next action, source locations and evidence references. A deferred item remains open. PentAGI may
revise its own triage. The supervisor checks completeness and gives missing items back without
deciding which test to perform.

**Record leads before dividing the work.** Ask PentAGI to inventory the application and return a
first checkpoint before it schedules tests. Give every known component, claim and new hypothesis a
stable ID outside the native task list. Require a checkpoint for new leads before a follow-up task
starts. Compare open IDs with completed work after each task. A missing ID stays open even when
PentAGI reports success.

PentAGI can
[drop planned work past 15 subtasks](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/controller/subtasks.go#L106-L120)
and has
[native iteration limits](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/providers/performer.go#L35-L40).
Persist each checkpoint outside the guest.
[Waiting](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/controller/task.go#L281-L299)
can follow a pause, success or failure. Inspect actual task results. Continue while a distinct,
permitted next action remains. Treat repeated identical state without a new action as a documented
stall. Never mark missing entries complete.

## Stop, recover and publish

| Transition | Required evidence or failure action |
| --- | --- |
| Prepared → isolated → active | Verify the input digest again under the lock, identify the guest, close routes, verify snapshots, test denial and bind the model. Open only the approved target grant after the flow and worker checks pass. |
| Active → collecting | Revoke target and model access. Use [`action=stop`](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/controller/flow.go#L941-L967) as needed and verify quiescence. Pull the final checkpoint while the primary container remains available. A missing or invalid handoff leaves a gap. |
| Collecting → cleaned | Finish and delete the flow, revoke tokens, close sessions and destroy the guest, database, copies, keys, volumes and routes. [Deletion can leave data](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/README.md#L1138-L1143). Require a destruction receipt before clearing the durable marker. |
| Cancel, crash or ownership loss | Revoke first. Force isolated teardown on a stop failure. Keep the marker and prevent new grants if ownership or deletion is uncertain. [Native restart](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/backend/pkg/controller/flow.go#L1445-L1472) grants no authority. A lost run requires a fresh explicit launch. Keep its incomplete status. |
| Cleaned → replay → published | Require a valid final checkpoint, a disposition for every known item and no remaining actionable lead. Revalidate the snapshot, authorization and deployment before a separate replay grant. Close that grant and verify cleanup before committing the report. |

### Accept evidence by effect

A candidate carries its run, input and scope hashes, flow, task, subtask, tool references, source
anchors, parent audit IDs or new lead ID, method, service, actor, boundary, ordered operations,
claimed effect, control and gaps. Validate references against independent records. Reject foreign,
repeated or stale IDs and unsafe text. The handoff accepts no worker verdict.

VulnOps builds a fresh scoped replay from trusted helpers. Reset initial state, use a fresh test
session and separate control, and correlate the target recorder with run, replay, deployment and
actual authority.
[Current witness checks](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_replay.py#L218-L241)
bind response URLs. Retain them for HTTP and rendered browser effects. For a queued job, bind the
initiating request to the job ID, worker identity, ordered changes and final effect.

For a direct service operation, introduce a separate typed witness for protocol, endpoint, pinned
peer, principal, operation, object, event sequence and control result. Bind it to the same run and
replay. Require trusted service instrumentation. Start with a queue and a database fixture. Keep
unsupported protocols unresolved. Never invent HTTP URLs.

Publish `reproduced` only for an independently observed effect with a valid control. Use
`contradicted` only for a comparable replay that decisively refutes the claim. Use `unresolved` for
missing proof, identity, control or reachability. Coverage gaps remain visible even if no findings
reproduce.

Stage `results.json`, `report.md`, `coverage.json`, sanitized provenance, replay records and
`source-review-leads.json` atomically with `execution_kind=live-investigation`. Group duplicates by
authority, root cause and effect while retaining all input IDs. Give independent discoveries stable
`LF-` IDs and link any related claims. Bind new leads to the final report digest and require
[fresh source review](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_handoff.py#L32-L55)
on a later audit. Never rewrite a completed publication.
