# Security audit workflows

Use [the launch guide](README.md) to start a session. See the
[execution procedures](AGENTS.md) for phase responsibilities and budgets and the
[architecture](ARCHITECTURE.md) for evidence and recovery boundaries.

| Workflow | Starting point | Result |
|---|---|---|
| [Ordinary audit](#ordinary-audit) | Authorized application source under `target/`. | A reviewed assessment of attacker paths and unresolved obligations. Valid unfinished work can resume. |
| [Advantage](#advantage) | A completed ordinary audit plus authorized current source or patch views. | A separate assessment of new roots, chains, impact expansions and baseline corrections or revalidations. Each invocation starts fresh. |
| [Live verification](#live-verification-after-publication) | A completed ordinary audit, an optional linked Advantage investigation and the controlled lab. | A linked report of findings reproduced, contradicted or unresolved on the tested services. |
| [Live discovery](#live-discovery) | Authorized starting routes. A source audit is optional. | Independently replayed runtime findings and leads for fresh source review. |
| Production remediation | Eligible accepted findings with supported exact-source patch authority. | A separate production patch bundle. Applying, committing and pushing remain separate decisions. |
| VulnOps @stake | Completed ordinary and Advantage reports. | Read-only exploration of findings, evidence and repairs. See the [viewer guide](stake/README.md). |

Only one assessment workflow may be active in an OMP session. Completing one does
not launch another. An incomplete audit is ineligible as an Advantage baseline.

For a running service, [choose a live command](#choose-a-live-command) or
[read the results](#read-the-live-report).

## Ordinary audit

| Phase | Purpose |
|---|---|
| Recon | Map projects, entrypoints, identities, assets and trust boundaries. |
| Tool Collection | Normalize dependency and redacted-secret observations as investigation leads. |
| ThreatHunter (`sast`) | Trace controlled input through security decisions. Challenge candidate root causes. |
| Campaign Planning | Prioritize concrete objectives and the missing proof for capability transitions. |
| Intrusion | Establish whether capabilities compose under compatible conditions. Follow supported alternatives. |
| Gap Exploration | Pursue consequential remaining source routes under a separate allocation. |
| Synthesis | Deduplicate roots and write complete attack dossiers with repair guidance. |
| Final Verification | Independently challenge access, steps, controls, conditions, impact and the effective dossier. |
| Report | Publish accepted outcomes, evidence and material limits. |

## Advantage

Advantage uses the baseline as intelligence. Historical findings, rejected routes
and unresolved questions guide selection. Current applicability still needs proof.
Default mode is `deep` and default depth is `full`, independently overridable.

| Mode | Work |
|---|---|
| `standard` | One informed investigation pass. |
| `deep` | Independent passes sharing one finite allocation and continuation reserve. |
| `diff` | One pass over a supplied immutable patch and bound base/derived source views. |
| `actions` | Selected fix/risk/hardening assessments or offline tracking from a completed non-actions Advantage source. No discovery or finding promotion. |

Discovery proceeds through Baseline → Planning → Investigation → Gap Exploration →
Synthesis → Final Verification → Handoff → Report. Handoff performs only selected
actions. Unselected work closes deterministically. Actions-only mode skips the
five discovery/review phases between Baseline and Handoff.

A new root, chain or impact expansion must establish what the baseline did not.
Revalidation is a current assessment. Count the same attacker outcome once.
Corrections remain separate and never edit the original audit. A failed or
interrupted invocation has no resumable investigation checkpoint. See
[retained publication](ARCHITECTURE.md#entry-and-baseline-selection) for the
separate, constrained report-only operation.

## Choose a live command

Open OMP with `./run.sh` on the prepared Linux host. Enter one command
in the idle main session after any audit or Advantage work has closed.

**Use `--from-audit` for live engine verification.** This includes confirmed
findings from the ordinary audit and any linked Advantage investigation.
Without `--engine`, OMP uses direct probes. Without `--from-audit`, it
selects only [outstanding cases](#which-cases-qualify).

| Task | Command in OMP |
|---|---|
| Verify reviewed cases with ARTEX | `/verify-live --engine artex --from-audit` |
| Verify reviewed cases with AntiFox | `/verify-live --engine antifox --from-audit` |
| Verify reviewed cases with Strix | `/verify-live --engine strix --from-audit` |
| Replay the same cases directly under the compiled scope | `/verify-live --from-audit` |
| Investigate one reviewed case with ARTEX | `/verify-live --engine artex --from-audit --case audit:F-001` |
| Check outstanding cases directly or with AntiFox | `/verify-live` or `/verify-live --engine antifox` |
| Check one outstanding case directly or with ARTEX | `/verify-live --case audit:F-001` or `/verify-live --engine artex --case audit:F-001` |
| Check HTTP availability without an audit, model turn, gateway or engine | `/verify-live --check` |
| Discover independently with AntiFox (default) or Strix | `/scan-live` or `/scan-live --engine strix` |

Use `artex`, `antifox` or `strix` with either workflow. `--engine both` runs
ARTEX, cleans up, then runs AntiFox. Select Strix separately. To compare all
three, run each command separately against equivalent starting conditions.
See [Live benchmark evidence](deploy/live-engines/BENCHMARKS.md) for measured
time, model usage, coverage and limitations.

**Check network access before choosing direct probes.** Engines always use a
[compiled network scope](ARCHITECTURE.md#entry-points-and-permissions).
Direct verification uses the scoped runner with `--from-audit`, a scope file
or exclusions. Other direct probes retain host networking.

```mermaid
---
config:
  flowchart:
    wrappingWidth: 162
    nodeSpacing: 22
    rankSpacing: 32
    padding: 10
---
flowchart TD
    accTitle: Live verification and discovery
    accDescr: Direct probes and engine investigations require independent evidence before a decisive verdict. Discovery and availability checks use separate paths.
    A["Completed audit"] --> C["Select eligible cases"]
    A --> X["Optional linked Advantage investigation"] --> C
    C -->|None| E["Empty linked report"]
    C -->|Eligible| M["Select verification method"]
    T["Approved endpoints"] --> M
    M --> D["Direct probes on scoped or host network"]
    M --> V["Investigate with a scoped engine"]
    D --> R["Review independent replay and controls"]
    V --> R
    R -->|Decisive evidence| K["Reproduced or contradicted"]
    R -->|Insufficient evidence| U["Unresolved"]
    K --> P["Linked verification report"]
    U --> P
    T --> H["HTTP status only"]
    T --> B["Discover within scope without audit cases"]
    B --> I["Independently replay blind findings"]
    I --> G["Check remaining scenarios separately"]
    G --> L["Discovery report and source leads"]
    L --> F["Fresh source review in the next audit"]
```

The arrows show which inputs each workflow uses. Only an explicit request
starts a live run. A failed availability check never starts an investigation.

### Prepare the target

Follow the [live engine operator guide](deploy/live-engines/README.md) once
per host. The installer generates internal credentials. All three engines
use the audit lead's model, reasoning effort and OMP sign-in by default.
If needed, sign in with `./run.sh login`. For routine use, list approved
endpoints in one file, [`context/target.json`](schemas/v2/live-target.schema.json).

```json
{
  "endpoints": [
    {"service": "frontend", "url": "https://app.lab.example"},
    {"service": "api", "url": "https://api.lab.example/v1"}
  ]
}
```

- Give each endpoint a network `url` and a `service`, a `repo` or both. A
  `repo` names an existing directory under `target/`. Optional `context`
  describes the service or its authorization boundary. Omit credentials.
- For discovery without source, set the top-level `application` or use a
  valid application ID as the first service name. Use the same ID in a
  later source audit to pick up discovery leads. With source, any explicit
  `application` must match the inventory's application ID.
- Include each authorized callback destination. HTTP and WS default to port
  80, HTTPS and WSS to 443. Supply other ports explicitly, for example
  `tcp://db.lab.example:5432`. A path is a starting route. The network filter
  permits the host's approved addresses, transport and port across paths.

### Check reachability and scope

`/verify-live --check` connects to the first approved IP for each HTTP(S)
URL in file order. It preserves the HTTP host and TLS identity, follows no
redirects and reports status and elapsed time without the response body.
Only 2xx passes. Other protocols are skipped. The socket timeout is three
seconds and the command has eight seconds overall. A response establishes
availability only. Use `/verify-live --check --scope context/live-scope.json`
to check against a specific scope. No other flags combine with `--check`.

Engine runs and scoped probes pin DNS results and enforce transport, port
and destination rules. `--scope <file>` takes precedence over a configured
scope path or an existing `context/live-scope.json`. A
[scope file](schemas/v2/live-scope.schema.json) replaces the derived
allowlist. Target `exclusions` still apply. A missing
explicit file stops the request. Unapproved destinations remain untested.

On Linux, Bubblewrap gives direct probes system tools, read-only prepared
input and a writable probe workspace. The source checkout and imported
reports stay outside the sandbox, even when probes use the host network.
Use `/verify-live --scope <file>` to enforce a specific allowlist on
outstanding cases, or add `--from-audit` to include confirmed findings.

## Live verification after publication

1. **Complete the ordinary audit.** In the shell, run
   `./run.sh "audit the target application"` with the authorized checkout under
   `target/`. Open `scans/<application>/runs/<run>/report/security-report.md`.
2. **Add Advantage if needed.** Run `./advantage.sh "scans/<application>/runs/<run>"`
   in the shell with the directory containing `report/`. Use a completed `standard`,
   `deep` or `diff` investigation linked to that audit. Actions-only runs
   cannot supply cases.
3. **Prepare the lab.** [List the approved endpoints](#prepare-the-target)
   and arrange an [independent recorder](deploy/live-engines/README.md#independent-replay-evidence)
   for the actor, control and effect. The bundled recorder is for tests.
4. **Select the reports and engine.** In OMP, enter
   `/verify-live --engine artex --from-audit` or [choose another engine](#choose-a-live-command).
   OMP uses the session's selected baseline or the newest completed ordinary
   audit for the application. It adds the newest eligible investigation linked
   to that run. To choose both explicitly, use
   `/verify-live "audit directory" "Advantage directory" --engine artex --from-audit`.
   Supply just the audit directory to let OMP find the linked investigation.
5. **Read the linked report.** [Check each outcome](#read-the-live-report)
   against the independent evidence. The original reports stay intact.

To probe only outstanding cases directly, use `/verify-live` or
`/verify-live "audit directory" "Advantage directory"`. With a global OMP
login, the shell equivalent is
`./run_local.sh "verify the environment-dependent findings"`.

### Which cases qualify

| ID prefix | With `--from-audit` | Without the flag |
|---|---|---|
| `audit:` | Confirmed, verified and `needs_environment` final findings. | Only `needs_environment` findings. |
| `advantage:` | Confirmed or verified final findings, including accepted corrections, plus eligible `needs_environment` reviews. | Only `needs_environment` reviews with matching dossier and review hashes. |
| `sast:` | Source-reviewed `environment_required` candidates without a final decision. | The same candidates. |

Rejected or already accounted-for SAST candidates stay out. Use `--case` with
one eligible ID to narrow either selection. An ineligible ID fails intake.
With no eligible cases and no explicit ID, VulnOps immediately publishes an
empty linked report without resolving target hosts or starting an engine.

### Review a live investigation

**Operator.** Authorize the deployment and identities, choose the cases and
check the outcome. A status question leaves the session intact. Use
`continue live` to resume the current session or `stop` to cancel. A cancelled
run cannot start another assignment. Provider constraints and failures
remain visible.

**OMP controller.** The main session follows the
[verification procedure](.omp/main/vulnops-live-verification.md).
The generated plan and receipts are the record of the investigation.

1. VulnOps creates `investigation-plan.json`. Before the first assignment or
   replay, OMP completes the questions, starting identity, affected authority,
   state, prerequisites, boundary, transitions, capability, consequence and
   observation environment. A linked case supplies context only.
2. OMP keeps the plan and initial scope fixed. In `both` mode ARTEX and
   AntiFox receive the same question and source facts in sequence. Their
   observations stay separate.
3. The controller checks the starting state again and independently replays
   the exact claim. Cleanup does not reset the target database. Browser
   claims require a fresh rendered session and a control.
4. OMP reviews `verification-coverage.json`. A justified new question goes
   into `continuation.json` before `live-continue`. Each new pair runs in
   full. Failed engines can leave useful observations. A stopped operator
   session or failed cleanup prevents more work until reconciled.
5. OMP reviews authorized alternatives before exclusion, leaves partial proof
   unresolved and records related effects for fresh source review. It runs
   `live-finish` once to publish the joint result.

### Hand off reviewed evidence

VulnOps checks publication completeness, repository identity, the baseline
link and available review evidence. Corrected final records take precedence
over earlier synthesis. Each adapter sends the same objective, scope,
endpoints and selected cases. The prepared input keeps the reviewed evidence below.

| Evidence | What it establishes |
|---|---|
| Source run, case ID, status, artifact, linked baseline IDs and source view | The exact reviewed claim and its relationship to earlier work. |
| Attacker access, conditions, intended behavior, affected components and trace | The starting point and the security decision under review. |
| Root causes, transitions, exploitation narrative, impact and limits | The claimed path and consequences. |
| Advisory, package, installed version, affected use and reachability | Which dependency and usage the source review assessed. |
| Review level, validation and reproduction references, missing proof or closure rationale | What the source evidence supports and what remains uncertain. |

The first admitted URL precedes its own service description and any URL
in the evidence. The engine decides which route to test first.
For a finding with an attack summary, the native assignment uses that
summary, unique entrypoints, root causes, conditions and impact. The local
input retains component records, individual steps, transitions, exploitation
details, closure rationale and source validation references. A trace also
stays local if the case lists root causes. Other evidence and reproduction
references remain available to the engine. Without a summary the adapter
sends the entire projected case. No case count or text length limit applies.

The engine chooses its own tools and tests. The handoff excludes the checkout,
producer identities, raw credentials, generated technical examples, scenario
lists and prior engine output. Report text cannot expand permissions. A source
verdict alone earns no runtime credit.

## Live discovery

Run `/scan-live` to investigate the authorized surface independently. A
completed source report may appear as a navigation link in the publication.
The assignment contains no audit findings or expected scenario list.

1. **Blind discovery.** The engine explores the approved endpoints. VulnOps
   reviews its observations and independently replays claimed effects.
2. **Coverage review.** The controller inventories security decisions from
   observed operations and available documentation. The first guided replay
   freezes the input, blind results, finding links and scenario definitions.
3. **Remaining scenarios.** Each guided check uses a fresh session and a
   control. It needs a distinct replay receipt for each decisive effect.
   Later checks never increase the blind score.

Read `coverage.json` for effects demonstrated in the blind and guided passes.
It also records `tested_without_reproduction`, `blocked`, `excluded` and
`untested`. Missing inventory means coverage is unknown. A single finding
can demonstrate several effects with separate receipts. Request totals,
application flags and native coverage gaps measure different things.

### Return discovery leads to source review

Discovery publishes reproduced and unresolved results, unmatched observations
and unexecuted assets in `source-review-leads.json`. Each lead links to its run
and the hash of its published results. Before a fresh ThreatModel, the next
audit snapshots completed same-application leads in `sast/live-source-leads.json`.
Resuming an audit preserves its original snapshot.

ThreatModel records one disposition per lead in `sast/live-source-lead-reviews.json`.

| Disposition | Required support |
|---|---|
| `scheduled` | Current source references and registered questions mapped to the relevant hunt tasks. |
| `not_applicable` | Current source that establishes why the lead does not apply. |
| `source_unavailable` | The missing fact and the next step. |

Only scheduled leads enter corresponding task packets. The source audit
must establish its own findings against current code.

## Follow an engine run

The supervisor checks model access, starts the selected engine and waits
for a native terminal state, cancellation or a failure.
Target access closes before collection. Cleanup stops the stack and removes
owned workers and sandboxes. A cleanup failure blocks the next engine.

- ARTEX runs with the worker chat handoff disabled. The target gate stays
  enabled. A request that needs an operator decision stays unresolved.
  VulnOps supplies no invented reply. Check [ARTEX coverage and unattended
  work](deploy/live-engines/README.md#artex-coverage-and-unattended-work)
  for open questions, worker skill use and optional synthetic accounts.
- AntiFox can restart with target access closed to produce a private English
  DOCX for independently reproduced AntiFox IDs. An empty selection skips export.
- The Strix adapter checks the native run, targets, instructions, findings
  and final report. Exit code 2 is expected with findings. An interrupted
  scan requires a new explicit request.

Engine runs use native budgets and normally share the audit account's quota.
Long runs can consume substantial quota and host resources. A zero
`deadline_unix` means the supervisor has no deadline. The five-second default
is the polling interval. A failed run can still leave usable observations.
Inspect its limitations and cleanup status before interpreting results.

[Cancel a known run](deploy/live-engines/README.md#cancel-a-run) or
[recover interrupted work](deploy/live-engines/README.md#recovery-after-interrupted-work).
Check [individual operation limits](ARCHITECTURE.md#shutdown-and-recovery)
when an HTTP request, model call or replay fails.

## Read the live report

Open the returned `report.md` and its `results.json` in the appropriate directory.

| Workflow | Publication |
|---|---|
| Verification | `scans/<application>/live-verifications/<run>/` links decisions to the original reports. |
| Discovery | `scans/<application>/live-assessments/<run>/` includes coverage and leads for source review. |

Every selected source case receives exactly one outcome. Group cases only
when they share the same starting access, path, prerequisites and effect.

| Outcome | Interpretation |
|---|---|
| `reproduced` | The test demonstrated the claimed effect under the stated conditions. |
| `contradicted` | The test exercised the relevant path and showed a control or behavior that contradicts the claim. |
| `unresolved` | Missing access, an unverified responder, a timeout or insufficient evidence prevented a decision. |

### Comparing independent engine runs

Use this procedure for a controlled comparison. Routine verification needs
only the selected method and its independent replay.

1. Start with `/verify-live --from-audit` on a fresh instance. Record each effect
   with its own replay. Do not review prior live results or re-use their receipts.
2. Repeat with each engine and `--from-audit` on an equivalent clean target. Compare
   `comparison.inputs_sha256` in the scoped `metrics.json` files. It binds the
   compiled permissions, endpoints and complete prepared cases. It cannot
   establish application version, database state, identities or model parity.
   Verify those separately. Compare the union of reproduced IDs and each
   engine's additional independently proven consequences against the direct baseline.
3. For an unfamiliar target, run `/scan-live --blind --engine strix` or select
   another engine. No source checkout is required. Intake omits the inventory,
   repository paths, source cases and prior audit links. Keep service names
   neutral and use endpoint context for authorization only. Withhold the
   scoring inventory until the independent blind results are complete.
   Record unique effects, controls and blockers separately from audit coverage.

Run AntiFox, Strix and ARTEX as separate selections when attribution matters.
For each selection, collect the native evidence, close engine access, replay
with clean state and publish. Then start the next selection. Retain the
exclusive workstation lock for engine and replay operations. Consolidate only
after the individual reports exist. The explicit `both` selection runs ARTEX
then AntiFox as a single joint assessment.

### Case reconciliation

Verification accounts for each selected source ID exactly once,
including cases without an engine finding. A shared proof may cover several
IDs. Each keeps its own source severity. The report separates reproduced
and contradicted cases from the following unresolved dispositions.

| Disposition | What to look for in the report |
|---|---|
| `inconclusive` | The observation or lead and which evidence would decide the claim. |
| `environment_blocked` | The missing access, service or other prerequisite for a valid test. |
| `safety_excluded` | The exact restriction, missing proof and outcome of each authorized alternative. |
| `execution_failed` | The failed operation, any partial evidence and the recovery step. |
| `not_applicable` | Evidence that this deployment lacks the feature and when to reassess. |
| `untested` | Why no meaningful attempt was documented and which test is outstanding. |

Read the native and independent columns separately. **Engine-confirmed**
requires an explicit engine verdict. **Awaiting independent replay** requires
a queued check. **Not performed** means the check was omitted. **Independent
verification unavailable** identifies a blocker or exclusion. A linked receipt
is required for **Independently reproduced**, **Independently contradicted**
or **Inconclusive after replay**. The first two require a decisive control or
effect. A lead alone does not count as an attempt.

Apply the verdict to the precise claim. If a case predicts a login redirect
for an unrelated site, observing that redirect confirms the negative control.
A separate claim about an attacker-controlled origin within the same site
still needs that environment. Record the missing prerequisite and the blocked
attempt separately. Use `contradicted` when the test refutes the claim under
its stated conditions or establishes a control that rules out its prerequisite
across the claimed deployment.

For a decisive outcome, check the effective response URL or socket peer.
VulnOps attributes it to the most specific matching route, otherwise the
observed origin. New runs require independent replay for each decisive
result. The controller runs a separately written helper with `live-replay`.
The receipt binds the input, scope, helper bytes, response URLs, exit status
and outcome. A failed replay proves nothing. Even a successful helper leaves
the case unresolved if the independent observation is missing. Separate
effects need separate receipts. Unreviewed engine observations stay unresolved.

Read the risk table alongside the evidence. Each assessment links to the
independent replay for the effect. Check the original actor, the authority
gained and the final consequence. An account takeover or unauthorized
privileged operation has a minimum priority of High. A source chain needs
an end-to-end replay, even when its components have separate proofs.

Use a scoped browser replay with a fresh session and a control only when
the claim depends on rendered behavior. Set `method` to `browser` on that
result. The linked replay observation must record a fresh session, the control,
the observed effect and a boolean `browser_marker`. A missing marker alone
cannot refute a claim. Check the original actor, origin, cookies and login state.
Publication never starts a browser.

| Scoped evidence | What to check |
|---|---|
| `scope.json`, `engine-runs.json` | Destinations, engine and model identity, task status, limitations and cleanup. |
| `observations.json`, `engine-reviews.json` | Native claims and their review decisions. |
| `case-replays.json` | Verification case IDs and matching replay IDs. |
| `replays/` | Receipts and exact sanitized helpers. |
| `metrics.json` | Engine time, reported model usage, duplicates, failed reproductions and any measured operator effort. |

Native traffic, transcripts and original documents stay in private storage
under `/var/lib/vulnops-live/`. Cleanup preserves this evidence. See
[Live benchmark evidence](deploy/live-engines/BENCHMARKS.md) for guidance
on comparing independently demonstrated effects and operator effort.

## Shared evidence rules

Prove attacker access, control, boundary crossing and concrete impact. Chains need
every transition and compatible prerequisites. Preserve counterevidence and exact
unknowns. Zero confirmed findings does not establish clean coverage. Distinguish
source-established behavior from contained observations, and proposed repair
checks from executed tests.

## Workflow logging

Live engines emit their phase transitions through the existing best-effort
workflow collector. See the [host setup and delivery contract](offline.md#workflow-logging).
