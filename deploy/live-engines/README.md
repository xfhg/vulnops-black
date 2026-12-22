# BlackArch live engines

## After an audit

On a prepared host, sign in once for audits. ARTEX, AntiFox and Decepticon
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
/verify-live --engine decepticon --case audit:F-001
```

Use `artex` or `antifox` to select another engine. Case IDs begin with
`audit:`, `advantage:` or `sast:`. The selection must match an eligible case.
Without `--case`, an explicit engine receives all eligible cases. The session finds
the completed audit and linked Advantage report. It checks the gateway,
starts the selected stack, collects results, stops the stack, independently
replays decisive observations and publishes the linked report. With zero
eligible cases it publishes immediately and starts nothing.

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

Use `/scan-live --engine decepticon` for discovery. Without source, specify
`application` in the same file or give the first service a valid application ID.
`both` runs ARTEX and then AntiFox.

## Engine completion

Let the engine finish. Reaching a URL does not close a task. VulnOps adds no
default time, token, turn, traffic, worker, CPU, memory or process quota.
The audit gateway matches concurrent responses by request ID. Native engine
and provider limits still apply. Long runs can consume substantial model
quota and host resources. Cancel the run if needed.

ARTEX verifies delivery by reading its own report in the worker directory.
Traffic binding uses captured requests. VulnOps can answer a worker's
environment question with fixed sandbox instructions. It refuses clear
out-of-scope target requests. It leaves access decisions to the operator.
An unresolved approval or a stalled planner is a limitation. A saved report
does not establish an exploit.

ARTEX and AntiFox renew an expired local API session on HTTP 401 and retry
the rejected call once. Login failures and access denials remain errors.

Decepticon 2.2.2 starts the pinned LangGraph server with automatic code reload
off. Its worker factory keeps each worker's summary and session ID private.
Specialist results and transcripts still return to the controller. A summary
offset from a longer worker conversation can otherwise hide new tool results.
On a supervised continuation the step warning counts messages from that
continuation. LangGraph starts a new run on the same thread. The full history,
native warning thresholds and native recursion limit remain in effect.

Decepticon can resume a native graph recursion failure or its explicit
unfinished OPPLAN checkpoint after measurable progress. The adapter keeps the
original run ID, thread and active search. It resumes the loaded plan at the
active objective or asks for the next ready objective. Repeated plan reads
do not count as progress. Cancellation follows the active run. A repeated
checkpoint without progress, another error or an interrupt stops recovery.
An active search needs a terminal receipt for the same thread and search.
The adapter explains the native hypothesis and attack plan status values
at startup and on continuation. Decepticon decides the disposition and
validates the evidence. A rejected report cannot establish a blocker.
A blocked search or an exhausted native budget remains visible in the report.
Independent replay is required even for findings the engine marked verified.

A zero `deadline_unix` in a receipt means the supervisor has no deadline.
Existing receipts retain their original deadlines. On upgrade, VulnOps
restores the pinned ARTEX and AntiFox worker default on stores that still
have the old single-worker setting. The previous stock pair of 1,800 seconds
and 8 GiB is ignored when reading `[harness.live]`. Other explicitly set
`timeout_seconds` and `min_free_disk_gib` values remain in effect. Neither
setting is required.

## Audit authentication

The supervisor starts a temporary gateway as the audit operator. It checks the
exact model in OMP's catalog and makes a small tool call before starting an
engine. Containers get a temporary bearer restricted to that model. OMP keeps
the provider login and handles refresh. The supervisor closes the gateway on
completion, failure or cancellation. AntiFox opens a new one only when a
report needs generation. Direct verification and empty audits skip it.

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

The [image lock](images.lock.json) pins twelve Linux AMD64 images and Compose.
The [Decepticon release](https://github.com/BitterSecurity/Decepticon/releases/tag/v2.2.2)
supplies four images. Its PostgreSQL and Neo4j dependencies have separate pins.
The supervisor checks the pinned digest and platform, then checks the installed
LangGraph package version. It uses the native client inside the container.
No Decepticon service publishes a host port. No Decepticon container mounts the
Docker socket. A separate proxy network keeps gateway credentials out of the
target sandbox. The read-only engagement rules and host firewall enforce scope.

On EC2, restrict systemd-networkd's physical network match to `Driver=ena`
to avoid claiming Docker bridges. On a new connected host, run the following
once. On a preloaded image, use `install --offline` during provisioning.

```sh
sudo python3 /opt/vulnops/scripts/live-engines.py install
sudo python3 /opt/vulnops/scripts/live-engines.py bootstrap --engine both
sudo python3 /opt/vulnops/scripts/live-engines.py bootstrap --engine decepticon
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
a dead supervisor or an explicit deadline every 30 seconds. Recovery touches only this
integration's Compose services, ARTEX task containers, replay containers and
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

The four authorized remote lab cases require separate qualification.
Record authenticated access control, a service-to-service path, a deployment
configuration issue, and a correctly enforced control. Compare accepted results
and actual operator minutes with direct testing. Before publishing a run, write
the measured inputs to `operator-metrics.json` in its returned replay workspace:

```json
{
  "operator_minutes": null,
  "baseline_operator_minutes": null,
  "material_findings_missed_by_direct": []
}
```

Replace the null values with actual minutes. The optional finding IDs must refer
to independently reproduced results in that run. The publisher combines these
inputs with engine time, model usage, duplicates and failed reproductions in
`metrics.json`. A 25% reduction in operator time, or one material confirmed
finding missed by direct testing, meets the pilot criterion. Missing
measurements remain `pending`.
