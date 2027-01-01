# BlackArch live engines

[Choose a workflow](../../WORKFLOWS.md#live-verification-after-publication) · [Host preparation](#host-preparation) · [Isolation and data flow](../../ARCHITECTURE.md#live-verification-and-discovery) · [Measured results](BENCHMARKS.md)

Provision the Linux AMD64 host once. Each operator uses the regular OMP sign-in and supplies the authorized target file. Finish the source audit and any linked investigation before verification.

**Use `--from-audit` for live engine verification.** Choose one command in the idle OMP session.

| Task | OMP command |
| --- | --- |
| Verify reviewed cases with ARTEX | `/verify-live --engine artex --from-audit` |
| Verify reviewed cases with AntiFox | `/verify-live --engine antifox --from-audit` |
| Verify reviewed cases with Strix | `/verify-live --engine strix --from-audit` |
| Replay the same cases without a native engine | `/verify-live --from-audit` |
| Verify outstanding evidence directly | `/verify-live` |
| Test HTTP reachability only | `/verify-live --check` |
| Discover with no source or prior audit links | `/scan-live --blind --engine strix` |
| Start without a source finding list | `/scan-live --engine antifox` |

## After an audit

On a prepared host, sign in once for audits. ARTEX, AntiFox and Strix
reuse that OMP login, the `audit_lead` model and its reasoning effort. Their
requests count against the same account's usage limits.

**1.** Put the approved destinations in `context/target.json`.

```json
{
  "endpoints": [
    {"service": "frontend", "url": "https://app.lab.example"},
    {"service": "api", "url": "https://api.lab.example"}
  ]
}
```

**2.** Arrange [independent recording](#independent-replay-evidence) for
the deployment. Before a decisive replay, the recorder must be able to
observe the identity, control and effect independently of the helper.

For an optional reachability check, use `/verify-live --check`. This
standalone command needs no completed audit. It makes one unauthenticated GET
per eligible URL in file order, with a three-second socket timeout and an
eight-second overall budget. It uses pinned addresses, verifies HTTPS identity,
ignores proxies and stops at redirects. It reports status and elapsed time,
skips non-HTTP routes and never publishes response content or finding verdicts.
It starts no model turn, gateway or container. Use `--check --scope file` to
select a legacy scope. Do not combine `--check` with engine or case selection.

**3.** Choose an engine. To investigate one finding, add the case ID
shown in the report. This example selects one ordinary audit finding.

```text
/verify-live --engine strix --from-audit --case audit:F-001
```

Use `artex` or `antifox` to select another engine. Substitute the actual ID,
including its `audit:`, `advantage:` or `sast:` prefix. Without `--case`, the
engine receives all eligible cases. The session finds the completed audit
and linked investigation, checks the gateway, starts the selected stack,
collects results, stops the stack, independently replays decisive observations
and publishes the linked report. With zero eligible cases and no explicit ID,
it publishes immediately without starting an engine.

Engine permissions cover the listed hosts and TCP/UDP ports. Paths are starting
routes. HTTPS and WSS default to 443, HTTP and WS to 80. Supply a port for
other schemes. List callback destinations explicitly. DNS results are pinned
at intake. Optional `exclusions` use the existing `live-scope.schema.json`
rules. An explicit `--scope` takes precedence over a configured legacy path
or existing `context/live-scope.json`. Legacy permissions replace the derived
allowlist. Exclusions from the target file still apply. A missing explicit
scope stops the request. An application ID in `target.json` must match the audit.

Direct probes use the scoped runner with `--from-audit`, a scope file or
exclusions. Other direct probes retain host networking. The isolated shell
and replay environment expose system tools, network configuration, read-only
prepared input and the run’s writable probe workspace. The checkout and
imported reports remain outside the sandbox.

ARTEX also asks to pin each destination for its task. VulnOps can confirm
a standalone network request for an exact declared TCP endpoint only when
all resolved addresses match the approved scope. It leaves redirects, tool
permissions, changed addresses, previous denials and revoked pins to the
operator. ARTEX keeps its target gate enabled.

Use `/scan-live --engine strix` for discovery. Without source, specify
`application` in the same file or give the first service a valid application ID.
`both` runs ARTEX and then AntiFox.

## Source audit handoff

Include `--from-audit` explicitly to select confirmed findings. For example,
`/verify-live --engine strix --case audit:F-001` works only if the case
still needs deployment evidence. If the audit confirmed that finding,
the command fails [case selection](../../WORKFLOWS.md#which-cases-qualify)
without the flag.

VulnOps checks the repository, publication, review identity, baseline link
and available hashes. It uses corrected final records. The first URL in each
assignment is an admitted endpoint, even if a report quotes a different host.

Each engine gets the same case IDs, conditions, impact and available
dependency facts. A reviewed attack summary and unique entrypoints stand
in for detailed step and component records. The local input retains the
full projected evidence for [independent review](../../WORKFLOWS.md#hand-off-reviewed-evidence).
There is no scenario list, example payload or scripted worker reply.
Report text cannot expand permissions. `/scan-live` starts independent
discovery without these findings.

When a claim depends on rendered behavior, use an independent scoped replay
with a fresh browser session and a control. No browser check runs on publish.

## Investigate a gap

The [OMP controller](../../.omp/main/vulnops-live-verification.md) completes
the [generated investigation plan](../../schemas/v2/live-investigation.schema.json)
before `live-engines` or `live-replay`. It reviews coverage after each attempt
for missing facts such as identity, a state transition or the final effect.

| Situation | Responsibility and response |
| --- | --- |
| A different test could resolve a gap | OMP records the changed evidence, question and state in `continuation.json` and runs `live-continue`. |
| Only one engine found a lead in `both` | If follow-up is justified, OMP continues the whole pair, reviews each task separately and publishes one result. |
| A method is restricted | OMP records the restriction and alternatives in `exclusions.json`. A smaller effect remains partial. |
| A task is quiet | Ask for progress. A status question does not cancel the assignment. Resume with `continue live`. |
| A request lost its response | Inspect the recorded task ID. Never submit another creation request to resolve uncertainty. |
| The operator stops work | Use `stop` or [cancel the run](#cancel-a-run). Later assignments remain disabled for this run. |
| The controller exits | [Recover the interrupted run](#recovery-after-interrupted-work). Inspect terminal and `not_started` receipts. Recovery does not start engines. |
| Cleanup failed | Verify containment and recover. Start follow-up work only after cleanup succeeds. |

Engine cleanup leaves the target data intact. Check fixture state and
authority again before replay. A separate benchmark trial needs a new seed,
fresh identity state and a separate workspace.

## Runtime components

| Component | Role and boundary |
| --- | --- |
| [ARTEX](https://github.com/BaaRai/ARTEX) 0.7.1 | API, planner, private runner, sandboxed worker and egress proxy. The trusted runner uses the Docker socket. Target authorization and traffic binding stay enabled. |
| [AntiFox](https://github.com/AntiFox-AI/antifox) 2.1.0 | Investigation service behind the host firewall with offline npm. A separate export can produce an English DOCX for reproduced, mapped IDs. Target access stays closed during export. |
| [Strix](https://github.com/usestrix/strix/releases/tag/v1.8.1) 1.8.1 | Pinned controller and sandbox. The filtered Docker interface is scoped to one run. Its proxy and the model gateway serve different roles. |
| PostgreSQL 16.16-alpine | One pinned image supplies separate private databases for ARTEX and AntiFox. Stored settings survive shutdown. |
| Docker Compose 5.8.1 | Starts the selected REST engine and its dependencies. The Strix controller starts its own sandbox through a restricted endpoint. |
| OMP 19.7.0 | Linux audit runtime and model gateway. The provider login remains with the unprivileged audit operator. |

## Engine completion

Let the engine finish. Reaching a URL does not close a task. VulnOps adds no
default time, token, turn, traffic, worker, CPU, memory or process quota.
The audit gateway matches concurrent responses by request ID. Native engine
and provider limits still apply. Long runs can consume substantial model
quota and host resources. Cancel the run if needed.

The pinned ARTEX file tools run as the unprivileged `artex-exec` user.
Its group can open the data directory and reach the assigned workspace.
It cannot write the mount root or open the private transcript and traffic
directories. A symlink error can also indicate a parent permission failure.
Keep the native path checks enabled.

VulnOps removes the interactive `ask_operator` binding from ARTEX workers
before dispatch. It verifies the setting through the native API. Other
bindings, target approvals and tool permissions are unchanged. A missing
credential or inaccessible prerequisite remains a limitation. VulnOps
never submits an operator reply or executes a worker's requested command.
The native planner can still dispatch other goals and schedule checks.
ARTEX can still pause a work item if it detects repeated polling or
identical probes. These safeguards stay enabled. If the planner exhausts
its recovery options, VulnOps records the limitation and closes the run.
An engine report alone does not establish an exploit.

### ARTEX coverage and unattended work

Read three separate results in the report. Declared scenarios show what VulnOps
assessed. Replayed effects show what an independent check reproduced. The ARTEX
ledger lists work that the engine left open. Two assessed Orders scenarios and
one reproduced effect can coexist with three native follow-ups. A completed
task can still have open items.

Use the run and task IDs in `metrics.json` to locate the matching entry in
`engine-runs.json`. The latter records the build, model, worker prompt version,
visible skills and verified role labels. The collector stores surface and
evidence digests. It keeps distinct surfaces separate and withholds unknown
class names. Missing or inconsistent ledgers give an unknown count. A worker
blocker identifies the missing prerequisite by category and private fact ID.
Worker activity windows measure overlap between recorded events. They cannot
measure CPU use. Skill counts cover successful lookups for the task. A full
200-call history gives a lower bound.

The supervisor checks the pinned ARTEX 0.7.1 worker template and skill files
before dispatch. The temporary `vulnops-unattended-v1` prompt directs workers
to record missing prerequisites, stop the blocked action and continue independent
work. Reconnaissance stays available. To test the API checklist, set
`artex_api_security = true` in `[harness.live]` before preparing the run.
This changes worker skill visibility only. The default is false. No model,
worker limit, operator permission or network rule changes with this option.
The supervisor restores and verifies the original prompt text and skill
bindings before shutdown. ARTEX saves the restored text as a new version.
An unknown template or changed skill fails preflight.

Standalone ARTEX discovery tells the planner that the supplied roles are
final. Workers can continue independent checks. Missing operator input
should remain visible as an open item until new evidence appears. This is
planner guidance. It neither forces completion nor overrides native timers.
Paired and audit-derived runs keep the shared assessment objective.

The optional `artex_planner_guidance` setting under `[harness.live]` applies
only to standalone ARTEX discovery. Its default `baseline` keeps the original
goal. `capabilities` asks the planner to check client assets and connect later
work to capabilities with supporting evidence. `coordination` asks it to
separate concurrent checks and cite new evidence before reopening a blocker.
`combined` applies both. None changes the worker profile or access policy.
See the [Open Lab comparison protocol](artex-lab/README.md) and
[eight native runs](artex-lab/RESULTS.md). Keep the baseline planner.

Use `artex_work` in the receipt to trace planner intent IDs to earlier
capability facts. A native verification flag means ARTEX accepted a reference.
Only independent replay can establish an effect. Matching worker blocker
reports are distinct from retries with an explicit link to an earlier blocker.
Different evidence text alone cannot establish progress. Missing or partial
node histories leave these totals unknown. Exchange IDs linked to findings
count only that subset of traffic.

The activity summary separates worker and other native agent calls to
`get_finding_traffic`. It counts results, errors and the longest consecutive
worker error sequence per intent. Counts from incomplete
histories are lower bounds. ARTEX 0.7.1 selects a binding detail when an
empty string is present. To list the available evidence, it needs the
optional ID omitted. For standalone ARTEX runs the local OMP gateway omits
only an empty string on this advertised read tool with a valid finding ID.
Explicit binding IDs, historical messages, write tools and external gateways
are unchanged. The native access check still applies.

If independent observations disagree for the same recorded conditions, keep
the result unresolved. Review the receipt IDs in `metrics.json` under
`replay_conflicts`. Omitting a contrary attempt does not resolve the conflict.
Use separate recorded states for a repaired service and the original service.

#### Optional synthetic accounts

ARTEX can show native credentials to the model. Use disposable accounts only
on an isolated training target with explicit approval for that model path.
Native task history and captured traffic can retain sensitive data. Use a
disposable native database. Destroy it after retaining the sanitized evidence.
Never put credentials in the scope, target description, task goal or report.

1. Prepare the assignment. Use its exact `run`, compiled `scope.sha256`
   and starting URLs. A follow-up has its own assignment ID.
2. Before dispatch, the live service owner creates
   `/var/lib/vulnops-live/artex-accounts/<run>.json` with mode `0600` in
   a private `0700` directory. Do not pass passwords on the command line.
   The file must contain these JSON fields.

   | Field | Required value |
   |---|---|
   | `engine`, `run`, `scope_sha256` | `"artex"`, the assignment ID and compiled scope digest |
   | `synthetic`, `model_safe` | Both must be boolean `true` |
   | `expires_at` | Unix seconds, up to two hours ahead |
   | `accounts` | One record per required role with `role`, `url`, `username` and `password` |

   Use distinct generated aliases and disposable passwords. Select the minimum
   set from `peer_a`, `peer_b`, `tenant_a`, `tenant_b`, `lower`, `admin`,
   `maker` and `checker`. Each URL must be a declared HTTP or HTTPS endpoint.
   Optionally list up to three more approved endpoints in `additional_urls`
   on the same record. Native credentials apply to a host and port. A path
   does not restrict credential use. All workers on that task can access them.
3. Confirm the role labels in the receipt. An absent file starts unassisted
   work. Invalid or expired grants stop dispatch. ARTEX alone receives this
   grant in a paired run. Label that comparison as account-assisted.
4. After egress closes, VulnOps verifies deletion of the supplied native
   records and removes the grant. Revoke target sessions and reset the
   application separately. Confirm the old session fails and the corrected
   application rejects the forbidden action. If cleanup fails, retain the
   private recovery records and keep the workstation out of service until
   the original settings and account removal can be verified.

If a create response is lost, the task can appear before ARTEX finishes
saving all accounts. VulnOps removes the visible grant records. It keeps
cleanup pending if it cannot confirm all expected records arrived. Do not
repeat the submission. Reconcile or discard the isolated database before use.

ARTEX and AntiFox renew an expired local API session on HTTP 401 and retry
the rejected call once. Login failures and access denials remain errors.

Strix runs the pinned CLI non-interactively with its native scan mode. A completed run
requires its final report, consistent native run and finding records, and
a matching exit status. Exit code 2 is normal when the CLI reports findings.
The supervisor preserves partial leads after a failure when they can be
validated. It cleans up the run's sandbox on cancellation or recovery.
An interrupted Strix run is never silently restarted.

A zero `deadline_unix` in a receipt means the supervisor has no deadline.
Existing receipts retain their original deadlines. VulnOps leaves worker
and concurrency settings untouched, including any settings saved in an
older engine database. The previous stock pair of 1,800 seconds and 8 GiB
is ignored when reading `[harness.live]`. Other explicitly set
`min_free_disk_gib` values remain in effect. A legacy `timeout_seconds`
entry is accepted with a warning and has no effect on new live work.
The supervisor sends no task deadline to native engines.

Individual network calls keep their transport timeouts. The chat gateway
accepts an 8 MiB request. The default artifact limit is 16 MiB per record.
Use indexed, hashed `parts` for larger evidence. Incomplete proof stays
unresolved. Shell commands and replay helpers have no investigation timer.

## Audit authentication

The supervisor starts a temporary gateway as the audit operator. It checks the
exact model in OMP's catalog and makes a small tool call before starting an
engine. The selected REST service or the Strix controller gets a temporary
bearer restricted to that model. The Strix sandbox receives no bearer.
OMP keeps the provider login and handles refresh. The supervisor closes
the gateway on completion, failure or cancellation. It can reopen the gateway
for an uncached AntiFox report export while target access stays closed.
Direct verification and empty audits skip the gateway.

The pinned Linux OMP 19.7.0 gateway accepts `persistent` for compatible
models. For example, an audit route of `openai-codex/gpt-6.3-astra:persistent`
also selects that effort for all three engines. No live override is needed.
Existing explicit engine and model choices take precedence over defaults.

For a new host, use the normal audit sign-in procedure before live work. If the
check fails, verify that the operator can use the configured model and that it
supports function tools. Run `python3 scripts/live-engines.py gateway-check`
as that operator to test it without starting an engine. This consumes model quota.

### Optional external gateway

The installer generates internal secrets in the root-owned, mode-0600
`/etc/vulnops-live/engines.env`. Leave `LIVE_LLM_*` empty for audit sign-in.
An administrator can override it by setting all three of `LIVE_LLM_BASE_URL`,
`LIVE_LLM_MODEL` and `LIVE_LLM_API_KEY` in that file. Partial overrides stop the
run. An external gateway must support Chat Completions and function calls.

## Host preparation

The administrator needs Docker, systemd, nftables, Bubblewrap, `nsenter`, `setpriv` and privileged host access. Prepare and [verify the audit image](../../offline.md#verify-and-configure-an-installed-image) separately from the live runtime cache. A preloaded host must have all seven upstream images, the prepared ARTEX controller, worker and proxy, the correct Compose executable and the verified Strix CLI archive. Preparing an offline image does not authenticate a user.

Connected installation prepares three local images.

- The [worker](artex-worker/Dockerfile) reuses the locked controller's Python
  3.12 runtime and Chromium. Its [hash-checked wheels](artex-worker/requirements.txt)
  include Beautiful Soup and Soup Sieve for reading forms and selecting fields.
- The [recording proxy](artex-worker/proxy.Dockerfile) uses the locked egress
  binary and worker base.
- The [controller](artex-worker/controller.Dockerfile) checks the ARTEX source
  archive digest, builds the pinned release UI and applies the small
  [recorder patch](artex-worker/recorder.patch) before compiling the server.
  Only the server binary replaces its counterpart in the locked runtime.

Cache all three images.
Their names depend on the image pins and build inputs. The doctor checks
each build. Changing those inputs requires a new connected install.
Engine startup and offline installation never build or download them.

Python, Requests, Node and Playwright run inside the task sandbox. The worker
routes Python standard-library connections and Chromium through the existing
per-task proxy. A refused tunnel fails without a direct retry. The runner
still uses a read-only root filesystem, a private network, a single task
mount and UID 10001. The controller does not start a browser verification pass.

ARTEX records HTTP exchanges through its native recorder before the task
proxy enforces scope. The [relay](artex-worker/recorder.py) uses the private
audit mount and loopback. It publishes no new port. The worker receives
only the public recording certificate. HTTPS capture requires a client
that trusts that certificate. When a client omits SNI for an IP literal,
the recorder uses the numeric CONNECT destination to verify the origin
and issue a certificate with the matching IP. The target must present
a trusted certificate for that IP. Raw sockets and
SOCKS connections do not constitute recorded HTTP proof.

When ARTEX attaches traffic to a finding, VulnOps checks the snapshot link
and uses its original exchange ID for lookup. Raw messages stay in private
engine storage. A recorded request alone does not establish impact.
Independent replay determines the live verdict.

The [image lock](images.lock.json) pins seven Linux AMD64 images, Compose
and the [Strix CLI](https://github.com/usestrix/strix/releases/tag/v1.8.1).
The installer verifies the CLI archive by SHA-256. Keep its verified copy
at `/var/lib/vulnops-live/strix.tar.gz` for offline use. The Strix controller
runs under a dedicated unallocated UID (50491) inside Bubblewrap. It can
reach the selected gateway and its own intercept proxy. A per-run Docker
endpoint can create the pinned sandbox on the filtered network. The sandbox
receives no provider credentials, host mounts or published ports.

On EC2, restrict systemd-networkd's physical network match to `Driver=ena`
to avoid claiming Docker bridges. On a new connected host, run the following
once. On a preloaded image, use `install --offline` during provisioning.

```sh
sudo python3 /opt/vulnops/scripts/live-engines.py install
sudo python3 /opt/vulnops/scripts/live-engines.py bootstrap --engine both
sudo python3 /opt/vulnops/scripts/live-engines.py bootstrap --engine strix
sudo python3 /opt/vulnops/scripts/live-engines.py doctor
```

Without `--engine`, `/verify-live` uses direct probes. `/scan-live` defaults to AntiFox and
can start without a completed source audit. Native storage lives below
`/var/lib/vulnops-live`. ARTEX listens only on `127.0.0.1:8787`; AntiFox listens
only on `127.0.0.1:8797`. The databases, recording proxies and ARTEX runner have
no published ports. The supervisor closes target egress before starting a stack,
rejects unreconciled running tasks, removes stale workers, sets the scope, and
then creates or resumes its recorded task. A cleanup failure stops the sequence.

The installed firewall unit runs before Docker. The recovery timer checks for
a dead supervisor every 30 seconds. Recovery touches only this
integration's Compose services, ARTEX workers, Strix sandboxes, replay containers and
firewall table. Existing host firewall tables stay in place.

### Cancel a run

Use `stop` in the active OMP session. To cancel a known run from the host,
replace `RUN_ID` with that run's identifier.

```sh
sudo python3 /opt/vulnops/scripts/live-engines.py cancel --run RUN_ID
```

If the controller has exited, follow [recovery after interrupted work](#recovery-after-interrupted-work).

## Containment and recovery

The controller checks each address against a complete hostname or CIDR rule,
transport and port. A DNS alias that shares a named target's address needs
its own permission or an applicable CIDR. Any forbidden answer blocks the
request. Packet filtering sees addresses and ports. It cannot distinguish
arbitrary HTTP hostnames on one address. Review the proxy separately.

Only installation provisions the external Docker bridge. The controller checks
the network ID, owner label, bridge driver, `vnlive0`, disabled inter-container
communication and actual attachments. Stop if inspection fails. Investigate
the network owner before repair. Never rename or remove an unknown network.

Deploy the matching scripts and `vulnops-live-recover.service` together.
Check the loaded unit with `systemctl cat vulnops-live-recover.service` and
verify that `vulnops-live-recover.timer` is active. The watchdog must run
even without Docker or the credentials file. Older units skip this check.
Keep the previous installation available until qualification completes.

`current-run.json` identifies the supervisor. Private
`/var/lib/vulnops-live/cleanup-pending.json` identifies unfinished work.
Never delete either file to unblock a launch. The timer closes egress first,
keeps the Strix UID restricted during recovery and retries owned cleanup.
For a persistent failure, inspect the unit journal, confirm the recorded
operation and repair the missing dependency. Verify the deny rules, absence
of owned tasks and removal of the pending record. Preserve receipts and
volumes. Keep the host isolated if closure is uncertain. Restore the previous
installation only after cleanup, with working recovery support in place.

Run `tests/live_recovery_namespace.py` only on an idle, disposable Linux
test installation as root with `VULNOPS_LIVE_HOST_TEST=1`. The test uses
private mount, PID and network namespaces and a separate Docker daemon.
It exercises the proposed watchdog command. Check the installed unit separately.

## Independent replay evidence

New verifications use investigation version 2 under schema 2.0, including
verifications of older audits. The preparation record binds the input.
The first assignment freezes the source-backed plan and deployment.
Existing earlier runs keep their original interpretation and carry a legacy
notice when completed. Completed publications stay unchanged.

Arrange independent target or test instrumentation before a decisive replay.
The harness supplies a fresh `VULNOPS_REPLAY_ID` for correlation. It is a
label, never proof of identity. The recorder must observe the actual actor,
affected authority, event, starting population, ordered changes, control and
effect. For login, correlate the observed sign-in with an authenticated
identity response in the same session. Use a separate control session and a
rendered marker for browser evidence. Never accept role or result fields from
a request header or helper as the measurement.

Before the helper exits, the recorder must atomically write one private
`<replay-id>.json` in `<state>/runs/<parent-run>/witness/`. Scoped work
uses root-owned `/var/lib/vulnops-live`. Unscoped direct work uses
`work/live-verification/<parent-run>/authority` under the trusted operator.
Use mode 0600, no links and no credentials, session tokens or personal data.
Keep the recorder outside the probe workspace. Direct mode trusts the local
operator. It does not isolate a malicious workstation owner.

Follow the [witness schema](../../schemas/v2/live-engine.schema.json) and
[working example](../../tests/test_live_direct.py). Use `run`, `assignment`,
`replay` and `cases` from the active assignment. Record the event `url`,
`session`, `control_session`, `actor`, `authority`, `event` and `state`.
`identity` contains the verified `session`, `authority` and response `url`.
Each entry in `measurements` contains `case`, `requirement` and observed
`value`. Record `method`, `control`, `observed`, `state_changes` and the
applicable `impact`, `browser_marker` and `effective_control`.
For additional effects, include SHA-256 digests of the canonicalized
observations in `related`. The controller rechecks the original record
at publication. Missing or inconsistent evidence leaves the claim unresolved.

The recorder must attest to a newly established session with `fresh_session: true`.
Check the active replay ID before accepting a request. Never construct a path
from an unchecked header. Issue identities from trusted application state.

For discovery, set `assignment` to the run ID. Record the observed
`outcome` as `reproduced` or `contradicted`. For a finding to cover a
blind scenario, include its exact `id` and `expected` in `scenario`. For a blind decision set
`cases` to the single discovery ID and `observation_ids` to the native
observations that the control actually measured. Match `actor` to
`attacker_access`, `event` to `attack_path` and `observed` to the finding
observation. Measure `boundary` and `impact` against the crossed boundary
and impact of that finding. The impact category and chain must match the
assessment. For guided work use the scenario ID and the single requirement
`expected`. Use the same session, method, control and measured observation
in the guided or browser replay. The browser marker must agree. Contradictions
require an effective control. Leave missing evidence unresolved or blocked.

The recorder is deployment-specific. The harness includes a test recorder
only. Before accepting a frozen batch, have a reviewer independent of the
helper compare each source, chosen path, observations and controls. Record
the reviewer, references, decision and reason separately. Withhold credit for
disputed results.

### Recovery after interrupted work

Run recovery on the host after an interrupted session. Check the cleanup
receipt before starting another run. Recovery does not restart the investigation.

```sh
sudo python3 /opt/vulnops/scripts/live-engines.py recover
```

The watchdog checks the kernel lock before it changes the firewall. With a
free lock it denies access before reading configuration, credentials or a lease.
A damaged lease with a valid independent cleanup record is preserved under
`damaged-lease-<sha256>`. The timer retries the operation without starting
a new job. If no independent owner can be established, leave the firewall
closed and preserve the state for administrator reconciliation. Restore a
missing prepared input before attempting to close its interrupted receipt.
Never adopt a task by numeric ID alone.

## Reading the evidence

Start with `report.md` and `results.json` in the returned directory.

- Verification links each case to its source under `scans/<application>/live-verifications/<run>/`.
- Discovery publishes normalized findings, receipts, replay evidence, metrics
  and source-review leads under `scans/<application>/live-assessments/<run>/`.
  The next audit snapshots the leads before ThreatModel. Each applicable
  lead needs a hunt question supported by current source.

The operator owns the published files. Only the supervisor can read AntiFox's
original DOCX in private storage. Use the following files to inspect a scoped publication.

| File | Question |
| --- | --- |
| `investigation-plan.json` | What must be established, for which identity and under which conditions? |
| `assignments.json` and `investigations/` | Which question, parent, native task and receipt belong together? |
| `verification-coverage.json` and `proof-assessments.json` | What did each replay prove, contradict or leave open? |
| `gap-exploration.json` | Why did the investigation continue or stop? Which alternatives were considered? |
| `related-discoveries.json` and `source-review-leads.json` | What additional evidence requires fresh source review? |
| `scope.json` | Which addresses, protocols and ports were admitted or excluded? |
| `engine-runs.json` | Which model, image, task and deadline applied? Did collection and cleanup finish? |
| `observations.json` and `engine-reviews.json` | What did each engine report? Which claims have proof? |
| `replays/` and verification's `case-replays.json` | Which independent helper and result support the decision for each case? |
| `metrics.json` | What did the run consume? Which cases or blind findings were reproduced, contradicted or unresolved? Which replay supports each risk assessment? |
| Discovery's `coverage.json` | Which effects were demonstrated before guidance, tested afterward, blocked, excluded or untested? |
| Discovery's `source-review-leads.json` | Which leads should the next source audit check against current code? |

The operator or controller must independently replay decisive evidence. A native success is insufficient. Verify the starting access, control, endpoint and measured effect. Record a browser result only when the claim requires a rendered effect and a scoped session can reproduce it. A missing inventory or inconclusive test stays visible. Never treat it as a clean assessment.

Compare scoped baseline and engine results only when their input fingerprints
match (`comparison.inputs_sha256`), and verify the lab state separately.
For blind discovery, limit endpoint context to authorization. Keep scoring
material outside the worker. Use a fresh browser inside the scoped sandbox
when verification depends on rendering. A decisive `method: "browser"`
result requires the measured marker and control in the independent receipt.

For comparisons, replay and publish each selected engine's evidence before
starting the next run. See [the comparison workflow](../../WORKFLOWS.md#comparing-independent-engine-runs).
The exclusive host lock still protects each run.

### Reading the risk table

`replay_counts` separates pending, skipped, unavailable and attempted checks.
Each `risk_assessments` row carries its own `replay_status`. An unmeasured
reproduction or contradiction count and `accepted_findings` are JSON `null`.
Only a linked independent attempt can make these counts zero. The report
labels native confirmations separately. `failed_reproductions` counts
non-guided attempts that did not reproduce the effect, including helper
errors. It is null without attempts. Use case outcomes for contradictions.

`outcome_counts` counts distinct supplied cases in verification and blind
findings in discovery. Grouped cases count individually. The existing
`accepted_findings` metric counts reproduced results. `native_coverage`
shows engine record counts and any available diagnostics. Strix distinguishes
follow-up entries, agents without coverage entries and unmatched risk labels.
A missing diagnostic breakdown means unknown. Never add those counts to
unresolved cases. Discovery keeps its separate scenario inventory.

For verification, `disposition_counts` counts each supplied case once.
`risk_assessments` gives each case its own `disposition`, `reason` and
`next_step` for follow-up. See [case reconciliation](../../WORKFLOWS.md#case-reconciliation).
An absent source severity appears as unreported.

`risk_assessments` preserves source severity and the engine's own rating
and numeric CVSS when available. The [reviewer](../../.omp/main/vulnops-live-engines.md#impact-review-for-verification-and-discovery)
assesses the actual consequence for a critical service. Unauthorized privileged
access and any takeover have a minimum VulnOps priority of High. Critical
remains Critical. Each assessed chain cites one replay of its final effect.
Historical results without an assessment require review. No operator
configuration or new engine prompt is required.

## Operational qualification

The [historical comparisons](BENCHMARKS.md) record engine time, model usage, host memory, disk changes, independent effects and missed scenarios. Those training runs cannot establish the value of the workflow on a new deployment.

For a controlled lab comparison, include authenticated access control, a
service-to-service path, a deployment configuration issue and a correctly
enforced control. Compare accepted results and measured operator minutes
against direct testing.

**Optional measurements.** Routine verification does not require either
metrics input file. VulnOps publishes the available measurements in
`metrics.json`. For a timed trial, supply `operator-metrics.json` in the
returned replay workspace before publication. Replace `null` with measured
minutes if available.

```json
{
  "operator_minutes": null
}
```

Missing values remain unknown. For external counters, supply
`resource-metrics.json` with `run`, `source` (operator, instrumentation or billing)
and the available counters listed in [live_metrics.py](../../scripts/live_metrics.py).
Only a billing measurement can supply `verified_charge_usd`. The supervisor's
CPU and child high-water readings exclude independently running containers.
Use host instrumentation for the full cost. Keep target requests, errors and
service degradation separate from engine traffic references.

An independent [evaluator](../../tests/live_benchmark.py) compares equivalent
direct and engine trials. Report whether the method saved at least 25% of
operator time or independently proved an additional material consequence,
including under the same finding ID. Neither threshold blocks release.
Report unmeasured or unmatched trials as inconclusive. The investigator cannot declare a direct miss.
