# BlackArch live engines

[Choose a workflow](../../WORKFLOWS.md#live-verification-after-publication) · [Host preparation](#host-preparation) · [Isolation and data flow](../../ARCHITECTURE.md#live-verification-and-discovery) · [Measured results](BENCHMARKS.md)

Use this guide on a Linux AMD64 auditor. Provision the host once. Each operator uses the regular OMP sign-in and supplies the authorized target file. The source audit and any linked investigation finish before verification starts.

| Task | Entry point |
| --- | --- |
| Test HTTP reachability only | `/verify-live --check` |
| Verify outstanding evidence directly | `/verify-live` |
| Investigate one eligible case | `/verify-live --engine artex --case audit:F-001` |
| Baseline the full audit without an external engine | `/verify-live --from-audit` |
| Discover with no source or prior audit links | `/scan-live --blind --engine strix` |
| Include confirmed cases from the ordinary audit and Advantage | `/verify-live --engine strix --from-audit` |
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

**2.** After the audit, run `/verify-live` in OMP. It verifies findings directly.
If you only need HTTP reachability, use `/verify-live --check` instead. This
standalone command needs no completed audit. It makes one unauthenticated GET
per eligible URL in file order, with a three-second socket timeout and an
eight-second overall budget. It uses pinned addresses, verifies HTTPS identity,
ignores proxies and stops at redirects. It reports status and elapsed time,
skips non-HTTP routes and never publishes response content or finding verdicts.
It starts no model turn, gateway or container. Use `--check --scope file` to
select a legacy scope. Do not combine `--check` with engine or case selection.

**3.** If direct probes leave a question open, select an engine and the case
ID shown in the report.

```text
/verify-live --engine strix --case audit:F-001
```

Use `artex` or `antifox` to select another engine. Case IDs begin with
`audit:`, `advantage:` or `sast:`. The selection must match an eligible case.
Without `--case`, an explicit engine receives all eligible cases. The session finds
the completed audit and linked Advantage report. It checks the gateway,
starts the selected stack, collects results, stops the stack, independently
replays decisive observations and publishes the linked report. With zero
eligible cases it publishes immediately without starting an engine.

Engine permissions cover the listed hosts and TCP/UDP ports. Paths are starting
routes. HTTPS and WSS default to 443, HTTP and WS to 80. Supply a port for
other schemes. List callback destinations explicitly. DNS results are pinned
at intake. Optional `exclusions` use the existing `live-scope.schema.json`
rules. An explicit `--scope` takes precedence over a configured legacy path
or existing `context/live-scope.json`. Legacy permissions replace the derived
allowlist. Exclusions from the target file still apply. A missing explicit
scope fails closed. Direct verification also enforces exclusions and configured
scopes. Unscoped direct verification retains host access. If the file identifies
an application, it must match the audit.

ARTEX also asks to pin each destination for its task. VulnOps can confirm
a standalone network request for an exact declared TCP endpoint only when
all resolved addresses match the approved scope. It leaves redirects, tool
permissions, changed addresses, previous denials and revoked pins to the
operator. ARTEX keeps its target gate enabled.

Use `/scan-live --engine strix` for discovery. Without source, specify
`application` in the same file or give the first service a valid application ID.
`both` runs ARTEX and then AntiFox.

## Source audit handoff

To include confirmed findings from the completed audit and its linked
Advantage investigation, run one of these commands.

```text
/verify-live --from-audit
/verify-live --engine artex --from-audit
/verify-live --engine antifox --from-audit
/verify-live --engine strix --from-audit
```

Use `--case` to select one eligible finding. For every selection, VulnOps
checks the repository, publication, review identity, baseline link and
available hashes. It uses corrected final records. The first URL in each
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

The [main-session procedure](../../.omp/main/vulnops-live-verification.md)
defines the input fields for the [investigation schema](../../schemas/v2/live-investigation.schema.json).
Finish the generated plan before `live-engines` or `live-replay`. Open the
coverage ledger after each attempt. Look for actual missing facts such as
the affected identity, a state transition or the final consequence.

| Situation | Operator action |
| --- | --- |
| A different test could resolve a gap | Record the changed evidence, question and state in `continuation.json`. Run `live-continue`. |
| Only one engine found a lead in `both` | Continue the whole pair. Review each task separately and publish one result. |
| A method is restricted | Record the restriction and alternatives in `exclusions.json`. A smaller effect remains partial. |
| A task is quiet | Check progress. A status question does not cancel the assignment. Resume with `continue live`. |
| A request lost its response | Inspect the recorded task ID. Never submit another creation request to resolve uncertainty. |
| The operator stops work | Use `stop` or the cancellation command below. Later assignments remain disabled for this run. |
| The controller exits | Run recovery. Inspect terminal and `not_started` receipts. Recovery does not start engines. |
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

The administrator needs Docker, systemd, nftables, Bubblewrap, `nsenter`, `setpriv` and privileged host access. Install the [offline audit package](../../offline.md) separately from the live runtime cache. A preloaded host must have all seven upstream images, the prepared ARTEX controller, worker and proxy, the correct Compose executable and the verified Strix CLI archive. Preparing an offline image does not authenticate a user.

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

`/verify-live` keeps `direct` as its default. `/scan-live` defaults to AntiFox and
can start without a completed source audit. Native storage lives below
`/var/lib/vulnops-live`. ARTEX listens only on `127.0.0.1:8787`; AntiFox listens
only on `127.0.0.1:8797`. The databases, recording proxies and ARTEX runner have
no published ports. The supervisor closes target egress before starting a stack,
pauses stored tasks, removes stale workers, configures the selected scope, and
then creates or resumes its recorded task. A cleanup failure stops the sequence.

The installed firewall unit runs before Docker. The recovery timer checks for
a dead supervisor every 30 seconds. Recovery touches only this
integration's Compose services, ARTEX workers, Strix sandboxes, replay containers and
firewall table. Existing host firewall tables stay in place. To cancel a known
run or recover after an interrupted host session:

```sh
sudo python3 /opt/vulnops/scripts/live-engines.py cancel --run RUN_ID
sudo python3 /opt/vulnops/scripts/live-engines.py recover
```

Discovery publications live in
`scans/<application>/live-assessments/<run>/`. They contain normalized findings,
Markdown, execution receipts, replay evidence, metrics and source-review leads.
The audit operator owns the published files. Only the supervisor can read
AntiFox's original DOCX in private engine storage. A subsequent source audit snapshots these
leads before ThreatModel. It must review current source and bind a lead to a
source-backed hunt question before giving it source-finding authority.

## Reading the evidence

Read the operator's `report.md` and `results.json` first. Verification publications live under `scans/<application>/live-verifications/<run>/`. The table lists files in a scoped publication.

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

The four representative remote lab cases require separate qualification.
Record authenticated access control, a service-to-service path, a deployment
configuration issue, and a correctly enforced control. Compare accepted results
and actual operator minutes with direct testing. Before publishing a run, write
the measured inputs to `operator-metrics.json` in its returned replay workspace:

```json
{
  "operator_minutes": null
}
```

Record actual minutes or leave the measurement unknown. Use
`resource-metrics.json` with `run`, `source` (operator, instrumentation or billing)
and the available counters listed in [live_metrics.py](../../scripts/live_metrics.py).
Only a billing measurement can supply `verified_charge_usd`. The supervisor's
CPU and child high-water readings exclude independently running containers.
Use host instrumentation for the full cost. Keep target requests, errors and
service degradation separate from engine traffic references.

An independent [evaluator](../../tests/live_benchmark.py) compares equivalent
direct and engine trials. Report a 25% operator-time saving or one additional
independently proven material consequence, including under the same finding
ID. Neither threshold blocks release. Report unmeasured or unmatched trials
as inconclusive. The investigator cannot declare a direct miss.
