# VulnOps architecture

VulnOps traces attacker-controlled input through security decisions to a concrete
sensitive effect. Models investigate and review; deterministic tools allocate work,
admit evidence and publish accepted conclusions.

This document explains the boundaries between those responsibilities.
[README.md](README.md) covers setup and entrypoints; [WORKFLOWS.md](WORKFLOWS.md)
compares the workflows; [AGENTS.md](AGENTS.md) owns execution procedures, commands,
retry rules and phase budgets. [config.toml.example](config.toml.example) owns the
configuration reference.

## Evidence model

| Concept | Meaning |
|---|---|
| Objective | An actor's desired effect and exact success condition. |
| Question | A specific route or proof obligation needed to assess that objective. |
| Observation | A source, scanner or experiment result whose security implications still need investigation. |
| Capability | An operation the actor can perform over a defined resource scope under stated conditions. |
| Finding | A complete control failure, with source support, causal steps, impact and repair guidance, submitted for independent review. |

A finding must establish starting access, controlled material, the failed authority
decision, propagation to a sensitive consumer, the resulting effect and its
conditions. Disclosure also needs a return path to the attacker. Source citations
support this explanation; adjacency in a graph does not establish causality.

The investigator's source visibility and baseline knowledge grant no credentials
or access to the modeled attacker. Legitimate features can supply capabilities
without being vulnerabilities. Scanner matches remain leads until affected use,
reachability, attacker control and impact are established.

Questions preserve established facts, counterevidence, missing facts and next
actions. A contradicted route does not close every route to an objective. Local
uncertainty, an external prerequisite, an allocation limit and execution failure
remain distinct outcomes; none implies clean coverage.

<a id="three-executions-different-authority"></a>

## Workflow authority

| Execution | Input and purpose | Authority boundary |
|---|---|---|
| Ordinary audit | Discover and assess attack paths in the current application source namespace. | Reviewed assessment under `scans/`; accepted unfinished work can resume. |
| Advantage | Investigate from a completed ordinary audit plus authorized current source or patch views. | A separate linked assessment; every explicit investigation invocation starts fresh. |
| Live verification | Use `--from-audit` to test confirmed and environment-dependent findings from the completed audit and any linked Advantage investigation. | A separate report records observations on the tested deployment and links them to the original verdicts. |
| Live discovery | Discover runtime weaknesses within a compiled network scope, with an optional link to a source report. | Independent VulnOps replay controls runtime acceptance. A later audit must review each lead against current source. |
| Remediation | Produce production patches from eligible accepted findings and supported exact-source authority. | A separate `remediations/` bundle; it does not alter the assessment or apply patches. |

Each workflow requires its own explicit request. Completing one never launches
another. Report consumption in [VulnOps @stake](stake/README.md) is read-only and
creates no new assessment or repair authority.

## Source scope and trust boundaries

One application may contain several Git repositories under `target/`. Repository
directory prefixes remain part of source references, and Recon represents every
repository. Cross-repository claims require evidenced producer/consumer,
configuration, identity and deployment relationships.

| Location or capability | Boundary |
|---|---|
| `target/` | Read-only input: no generated files, indexing state, package installation, builds, tests or direct execution. |
| `scans/` | Durable sanitized audit and Advantage evidence, reports, and linked live results. |
| `.harness/` | Runtime contexts, configuration, caches and temporary tool/navigation state. |
| `work/` | Disposable source, patch and experiment workspaces. |
| `remediations/` | Published patch bundles and receipts. |
| Configured LLM service | Receives required prompt/source context; local scanners do not make model analysis local. |
| Host workflow collector | Receives lifecycle metadata through a nonblocking local FIFO. The service owns its spool, AWS credentials and S3 retries. [Host setup](offline.md#workflow-logging) |
| `/var/lib/vulnops-live/` | Private native ARTEX, AntiFox and Strix task, traffic and transcript storage, plus supervisor receipts. The engine APIs are loopback-only. |
| Target execution | Disabled by default; available only through explicitly enabled, functional safe containment. |

Ordinary and Advantage investigation stay offline except for the configured LLM
endpoint. Advisory snapshots are prepared before the audit. Egress policy and
enforced OS isolation are separate settings. Policy-only mode leaves network
enforcement to the host.

Current inventory governs new work. Retained evidence keeps its producing attempt
and assessed source scope. Source changes neither erase accepted checkpoints nor
make historical conclusions apply to the new checkout.

## Live verification and discovery

The operator declares starting routes in `context/target.json`. Source reports
supply claims to investigate. Live tests establish what the deployed service
actually permits. The original source verdict stays intact.

See the [live workflows](WORKFLOWS.md#choose-a-live-command) for
command selection, the [operator guide](deploy/live-engines/README.md) for host
preparation and [Live benchmark evidence](deploy/live-engines/BENCHMARKS.md)
for measured coverage, time, resource use and qualification limits.

### Entry points and permissions

The [OMP command handler](.omp/guards/live-verification.mjs) binds the request
to its main session. Each path uses a different level of host access.

| Request | Execution boundary |
|---|---|
| Engine verification with `--from-audit` | The supervisor enforces the compiled network scope for the selected engine and independent replay. `both` runs ARTEX followed by AntiFox. Strix runs separately. Omitting `--from-audit` narrows case selection but retains this boundary. |
| Direct verification with `--from-audit`, exclusions or a scope file | The scoped runner gives probes a filtered network namespace. |
| Direct verification without any of those three conditions | Probes retain host networking. |
| `/verify-live --check` | The HTTP client connects to an approved address, preserves the host name and TLS identity and follows no redirects. It returns status and timing without a model turn, gateway, engine or finding verdict. |
| `/scan-live` | Discovery uses the compiled network scope, defaults to AntiFox and needs no source checkout. |

Without a named engine, verification uses direct probes. In both direct
modes, Bubblewrap exposes system tools, read-only prepared input, a writable
probe workspace and a private temporary home. The host environment, device
tree, operator home, audit login, checkout and imported reports stay outside.

The `--from-audit` flag adds confirmed and verified findings to the
environment-dependent cases and eligible SAST candidates awaiting a final
decision. `--case` narrows that selection. An ineligible ID fails intake.
With no explicit ID and no eligible cases, VulnOps publishes an empty linked
report without resolving hosts or starting an engine.

Intake checks the repository, completed publications, baseline link and
available review bindings. It uses corrected final findings and verifies
unresolved Advantage reviews against their recorded dossiers.

Blind discovery with `--blind` skips source inventory and report lookup.
It excludes local repository paths while retaining the approved service
routes and operator authorization. Scoped reports hash the case list,
endpoints and permissions for comparison. Browser-dependent results
reuse the independent receipt validator for a fresh session, a control,
an observed effect and the measured marker.

The prepared input binds the selected cases and reviewed evidence to the run.
All three adapters serialize the same assignment. The first admitted endpoint
URL precedes its description and any address quoted in a report. An engine
that extracts the first URL as a starting asset therefore sees an authorized
destination. The firewall enforces the actual network boundary.

With `--from-audit`, the native task includes source IDs, prerequisites,
impact limits, dependency facts and evidence references where available.
A reviewed attack summary and unique entrypoints replace component records,
detailed steps, transitions and the exploitation narrative in that task.
Closure rationale and source validation references also stay local. The task
retains a trace unless it already lists root causes. Cases without a summary
retain the entire projected record. The local input preserves the detailed
evidence for review and replay.

The ARTEX service opens worker files with the executor's identity. The
root-owned data mount grants the executor group read and traversal (0750)
to open task directories. Traffic and transcript directories stay private.
The writable leaf belongs to a task. The supervisor's state directory stays
private (0700), and the native file tools enforce their workspace boundary.

The installer prepares three ARTEX images. The worker uses the pinned
Python runtime, HTML parser and browser. The proxy preserves the egress
policy. The controller builds the recorder from digest-checked source.
When TLS has no server name, a numeric CONNECT destination supplies the
IP for origin validation and for the recorder's certificate. A name mismatch
blocks the connection. The supervisor selects each image by local ID.
The worker's HTTP proxy sends requests through ARTEX's native recorder
and then the task's original egress policy. Two Unix sockets on the
existing private audit mount connect these services. The worker has
neither this mount nor a direct route to the target. Recorder failure
closes the connection. The supervisor checks capture, binding and the
upstream proxy before dispatch. It publishes only the original exchange
reference, evidence role and binding digest from a matching snapshot.
A native binding alone cannot confirm a finding. The adapter removes only the worker binding for
`ask_operator` and verifies that change before the task starts. It neither
grants permissions nor answers a human challenge.

Each separate verification run can publish once its own evidence has been
reviewed. A comparison reads completed publications. It does not own the
workstation lease or gate individual replays. The requested `both` mode
keeps one joint assignment and one publication.

The engine chooses its own tests. The assignment excludes the checkout,
generated examples, scenario inventories and other engines' findings.
Discovery may link an audit for navigation but sends no cases. Neither
report text nor an engine request can expand the network scope.

### Scoped execution

The diagram shows the engine path. The supervisor grants the engine and the
independent replay helper access to the authorized network at separate times.

```mermaid
flowchart TD
    T[Target file and optional scope] --> S[Compiled destinations and exclusions]
    S --> F[Host firewall]
    S --> A[Engine assignment]
    C[Reviewed source cases] -. verification only .-> A
    A --> E[Selected engine]
    E -->|model requests| G[Temporary audit gateway]
    G --> O[OMP as audit operator]
    E -->|target traffic| F
    F --> L[Authorized lab services]
    E --> N[Native observations and execution receipt]
    N -->|after cleanup| R[Independent replay helper]
    R -->|target traffic| F
    N --> P[Publisher checks private records]
    R -->|replay receipt| P
    P --> V[Linked verification report]
    P --> D[Discovery report and coverage]
    D -. leads for review .-> H[Next source audit]
```

The [scope compiler](scripts/live_contract.py) resolves names at intake and
records the approved addresses, TCP or UDP transport, ports and exclusions.
An explicit `--scope` takes precedence over a configured or existing legacy
scope file. A legacy allowlist replaces the one derived from endpoints.
Target exclusions still apply. URL paths are starting routes. The network
filter operates on addresses, transport and ports. Callbacks need their own
permission.

The privileged [supervisor](scripts/live_supervisor.py) validates the prepared
run, paths and scope digest. It closes target egress before starting a stack,
pauses old tasks and verifies task ownership before opening access. The
`inet vulnops_live` nftables table filters the dedicated Docker bridge. It
blocks metadata addresses and exclusions first, permits required infrastructure
traffic such as DNS and the model gateway, protects internal service networks
and drops traffic outside the remaining allowlist. Other host tables stay in
place. Strix uses a separate output rule for its controller UID. Its target
sandbox receives pinned host mappings and no DNS or model gateway exception.

### Runtime components and credentials

The [Linux AMD64 image lock](deploy/live-engines/images.lock.json) pins seven
image digests. Four serve ARTEX, one supplies AntiFox, one supplies the Strix
sandbox and PostgreSQL 16.16-alpine supplies two separate databases. Compose
5.8.1 and the Strix 1.8.1 CLI archive have independent download checksums.
Offline installation requires these cached artifacts. The
[offline tool lock](config/offline-pack.linux_amd64.lock.json) pins OMP and its
native module at 19.7.0. Host preparation requires Docker, systemd, nftables,
Bubblewrap, namespace utilities and administrative access.

| Component | Trust boundary and completion |
|---|---|
| ARTEX 0.7.1 | The API binds to `127.0.0.1:8787`. The trusted private runner has the host Docker socket. Workers require a sandbox and egress proxy. The target gate can approve an isolated request only for a matching task, declared TCP endpoint and approved addresses. Redirects, changed addresses, prior refusals and tool permissions require review. A blocked planner or required operator decision remains visible as a limitation. |
| AntiFox 2.1.0 | The API binds to `127.0.0.1:8797`. The service uses direct egress through the firewall and offline npm. Only mapped, independently reproduced finding IDs qualify for a native DOCX. Export can restart the service with model access and target egress closed. The original stays private. An export failure leaves replay outcomes intact. |
| Strix 1.8.1 | The non-interactive CLI runs as UID 50491 in Bubblewrap. A per-run Docker interface restricts image, network, container identity and operations. The controller can reach the model gateway and its intercept proxy. The sandbox has no host mounts, published ports or provider credentials. Completion requires matching instructions, targets, native records, final Markdown and exit status 2 with findings or 0 without. Missing native coverage is a limitation. Incomplete native coverage fails the task. |

The [installer](scripts/live_host.py) generates service credentials in
root-owned `/etc/vulnops-live/engines.env` with mode `0600`. Both REST engines
disable external web search and model pooling, enable traffic capture and
renew an expired local API session on HTTP 401 before retrying the call once.

The default [gateway](scripts/live_gateway.py) starts as the non-root audit
operator and uses `omp auth-gateway stdio` with the audit home. It checks the
exact model in `llm.routing.audit_lead` and verifies support for `persistent`
when requested. A tool call tests actual access before engine startup. A random
bridge port and temporary bearer expose only Chat Completions for that model
with the selected reasoning effort. Concurrent replies match by request ID.
Closing the supervisor pipe ends access. Provider credentials and refresh stay
in OMP. Usage counts against the audit account. A separate external gateway
requires all three `LIVE_LLM_*` values. Partial overrides fail closed.

### Receipts and independent proof

The supervisor keeps native records and receipts under `/var/lib/vulnops-live/`.
The operator can inspect sanitized copies in the probe workspace. Publication
reads the private records again and checks the [receipt schema](schemas/v2/live-engine.schema.json).

| Record | What the publisher checks |
|---|---|
| `engine-runs.json` and `observations.json` | Run, engine, task and finding identities, prepared input and scope hashes, observation count and digest. Receipts also record image, model, timing, usage, limitations and cleanup state. |
| `replays/` | Each replay binds its run, input and scope to the helper's SHA-256, exit status, response URLs and result. The runner checks the helper before and after execution. Publication checks the archived and referenced helper bytes against the receipt. |
| `engine-reviews.json` and verification's `case-replays.json` | Each source case has one disposition. Decisive reviews must agree with the case and cite its proof. Unreviewed observations remain unresolved. One receipt cannot prove separate effects. |

The [plan builder](scripts/live_investigation.py) derives stable investigations
from the selected cases and binds the deployment. The main session specifies
observable requirements and their rationale. The [assignment store](scripts/live_assignments.py)
freezes the plan before execution. Each [justified follow-up](scripts/live_gaps.py)
has a predecessor and its own native task namespace. The original run owns
the assignment history and all replays. Only the selected question and bound
source facts enter the native assignment. Workspace mirrors confer no authority.

The [proof reviewer](scripts/live_proof.py) matches independent measurements
against the planned values, links them to the owning case and checks the
control and execution environment. It reconstructs the ledger at publication.
A reviewer must assess the accuracy of the helper and the stated values.
Structured matching cannot establish that a helper actually measured what it
claims. The [metrics](scripts/live_metrics.py) record prior native facts only
when an independent measurement and an accepted review both link them.

The verification publisher rejects missing, duplicate and foreign case IDs.
It expands grouped results by prepared ID in `metrics.json`, joins the source
severity from intake and keeps the native ratings separate. New verification runs
require an explicit disposition, observation and next step for unresolved
cases. Older inputs can finish without these fields. Their missing dispositions
remain visible as legacy unresolved cases.

Decisive results require successful independent replays covering every
claimed responding URL in scope. A demonstrated effect is `reproduced`. A
control that refutes the claim yields `contradicted`. Missing access, timeouts
and inconclusive evidence leave the result `unresolved`. Publication never
launches a browser. A scoped helper can test rendered behavior explicitly.

The [risk assessment](scripts/live_risk.py) runs after receipt validation.
It binds the reviewer's effect and reason to one successful replay of the
same result. Chain assessments retain source links and require end-to-end
evidence. The reviewer determines what the replay demonstrates. The publisher
checks receipt identity and scope and applies the critical-service priority
floor. It does not interpret prose or recalculate the engine's CVSS score.

The [publisher](scripts/live_bundle.py) stages sanitized evidence under the
audit operator's identity and renames the completed directory into
`scans/<app>/live-verifications/<run>/` or `scans/<app>/live-assessments/<run>/`.
The report links its results to responding services. `metrics.json` separates
reported engine usage and elapsed time from optional operator measurements.
Raw traffic, credentials and native documents stay out of the published tree.

### Discovery coverage and source feedback

Discovery records its original findings before checking remaining scenarios.
The first guided replay freezes hashes of the prepared input, blind results,
scenario definitions and finding links. The [coverage ledger](scripts/live_coverage.py)
checks those hashes and requires a distinct replay for each decisive effect.
Guided checks and browser scenarios require fresh-session evidence and a
control. `coverage.json` separates blind and guided demonstrations from tests
without reproduction, blocked, excluded and untested scenarios. Guided
evidence cannot change the blind score.

Verification exports [related discoveries](scripts/live_related.py) separately.
Discovery exports reproduced and unresolved leads, including unreviewed
observations and unexecuted assets, in `source-review-leads.json`. Before
ThreatModel, the next fresh audit checks each lead's application, run and
report digest and snapshots the set in `sast/live-source-leads.json`. Resume
keeps that snapshot. A scheduled lead needs current source references and
registered questions. The hunt plan sends it only to packets with matching
questions. A `not_applicable` review requires source evidence. A
`source_unavailable` review preserves the gap. A runtime lead alone carries
no source-finding authority.

### Shutdown and recovery

A host lock and a lease recording PID and process start time serialize scoped
work. The supervisor leaves scheduling and worker counts to each engine. A
new live run has no investigation deadline. Existing receipts keep their
recorded deadlines. Provider limits and host capacity still apply.
Individual network operations keep their timeouts. The gateway admits requests
up to 8 MiB. The default artifact limit is 16 MiB per record. Large replay
evidence can span indexed, digest-checked parts. An incomplete record or
missing part cannot establish a decision.

The supervisor closes target egress before collection and retains valid
partial observations when possible. It stops services and removes owned
workers, sandboxes and probe containers. Cleanup failure blocks the next
engine. Normal shutdown preserves private databases, logs and receipts.

The firewall service runs before Docker. After the initial boot delay, the
[recovery timer](deploy/live-engines/vulnops-live-recover.timer) checks every
30 seconds for a dead supervisor. Cancellation persists a run-level stop
and checks process identity before signalling its owner. A lost response
requires reconciliation against the original native task. Recovery never
creates a replacement task. Recovery closes egress,
reconciles task identities and records incomplete work. An interrupted Strix
run cannot silently restart.

## Ordinary audit flow

```mermaid
flowchart LR
    R[Recon] --> T[Tool Collection] --> S[ThreatHunter]
    S --> P[Campaign Planning] --> I[Intrusion] --> G[Gap Exploration]
    G --> Y[Synthesis] --> V[Final Verification] --> O[Report]
```

| Phase | Responsibility | Main artifact relative to the run |
|---|---|---|
| Recon | Map projects, inputs and trust boundaries through three parallel workers; preserve source-backed handoffs and unknowns. | `repo-context/repo-context.json`, `security-surfaces.json` in the same directory |
| Tool Collection | Run Wraith and Poltergeist through deterministic wrappers; normalize observations and receipts. | `tool-collection/collection.json` |
| ThreatHunter (`sast`) | Build contextual questions, investigate source paths, review candidates and perform bounded gapfill. | `sast/verified-findings.json` |
| Campaign Planning | Select capability-led, gap-driven and direct-validation questions from accepted evidence and source inspection. | `campaign-planning/campaign-plan.json` |
| Intrusion | Establish compatible capability transitions and investigate justified continuations in accepted waves. | `intrusion/intrusion-results.json` |
| Gap Exploration | Investigate consequential remaining source routes under a separate allocation. | `gap-exploration/results.json` |
| Synthesis | Deduplicate roots, resolve composition and author complete dossiers. | `synthesis/findings.json` |
| Final Verification | Challenge each effective dossier in fresh context; accept, correct, reject or retain precise uncertainty. | `final-verification/findings.json` |
| Report | Render accepted conclusions, accounting and limits without new model reasoning. | `report/security-report.json` and `.md` |

The lead accepts phases in order. Coordinators own their declared workers, while
deterministic scripts own normalization, allocation and publication. Accepted
Recon remains unchanged; later discoveries become attributed phase-local
amendments. Legacy ordinary runs retain their recorded phase set.

Empty campaign, synthesis and review paths use deterministic closure only when
their obligations are resolved. An empty result is valid; missing required work is
not an empty result.

### Source investigation and composition

ThreatHunter derives questions from actual actors, surfaces and boundaries rather
than a subsystem × attack-class cross-product. Objectives and questions retain
stable identities through packets, source expansion, review and gapfill. Packets
bound assignments, not access to relevant dependencies inside the authorized
source namespace. Each assigned cell receives its own disposition.

The evidence index includes findings, rejected routes, unresolved questions,
scanner observations and contextual capabilities. Campaign selection protects
source questions from scanner volume and balances consequence, actionability and
comparable-priority actor/boundary coverage. Initial and continuation allowances
are application-wide, not multiplied by repository count.

Each chain transition must establish the producer grant, attacker control,
compatible identity/resource/deployment scope, preserved influence, the consumer's
authority, ineffective intervening controls and jointly satisfiable conditions.
Rejecting a chain does not erase an independently established component weakness.

Intrusion consumes accepted prior-wave evidence. A continuation names its parent,
triggering evidence, changed hypothesis or actionable alternative, next question
and remaining allocation. It is distinct from retrying a failed operation. New
capabilities must be composed, continued or explicitly deferred.

### Scanner admission

Clean and findings-present scanner outcomes can both succeed. Duplicate
normalization is normal processing; `match_count` and unique `candidate_count`
remain separate. Invocation, parse, schema, count or integrity failure closes Tool
Collection as failed rather than producing a successful empty/degraded scan.

Dependency advisories need affected use and reachability. Secret observations need
source-backed exposure and impact; no live credential use is implied. Durable
secret values are exactly `<redacted>`; raw output, recoverable fragments and proof
tokens are excluded.

## Gap Exploration and protected cohorts

Gap Exploration is supplementary, source-only work after the main investigation.
It selects consequential new branches or unresolved local obligations; it cannot
resolve an external prerequisite by repeating local work. Its allowance is separate
from original investigation and does not multiply by repositories or passes.
Workers return at most two candidates, use optional Codegraph navigation and have
no recursive continuations or borrowed dynamic-experiment budget.

Original Synthesis closes before supplementary authoring; original Final
Verification closes before supplementary review. These are cohorts within the
existing phases, with one canonical result. Mixed-origin claims retain original
review allocation. Supplementary-only claims use the extra allowance.

Accepted originals and admitted peers survive an unusable supplement. Unaccepted
combined output can be discarded by its owner, while missing reviews leave their
dependent claims unconfirmed. A zero-time allowance is a deferral; an actually
failed task remains a failure. Unsafe access or corrupted authority cannot use
optional-failure closure.

Gap worker drafts do not own `admission` metadata. Admission and native
reconciliation exclude only that publisher-owned field and apply the same
attribution/assessment normalization. Terminal hashes still bind the complete
original draft bytes, and packet, provenance and receipt checks remain separate.
This preserves analytical equality without rewriting saved runs. See
[`gap_exploration_contract.py`](scripts/gap_exploration_contract.py) and
[`gap_dossier.py`](scripts/gap_dossier.py).

## Dossiers and independent review

Synthesis is the sole pre-verification finding authority. A dossier contains:

- actor, starting access, controlled material, prerequisites and objective;
- affected components, source locations and evidenced service bindings;
- ordered steps, mechanisms, expected results and supporting evidence;
- reviewed typed examples, impact limits and chain transitions where applicable;
- repair actions linked to the steps they interrupt, with proposed rejection and
  legitimate-behavior checks;
- producing attempts, assessed scope and evidence lineage.

Unknown service labels remain unknown; missing essential reachability remains a
proof gap. Standalone findings deduplicate by root cause, chains by ordered
primitives and terminal impact. Source examples must match their citations except
for explicit safe substitutions. Source-established expectations remain distinct
from executed observations.

Final Verification challenges the complete effective dossier, including corrections,
examples, transitions, severity and repairs. The review binding prevents an old
approval from confirming changed content. It proves which dossier was reviewed,
not that the reviewer's reasoning is correct. Unresolved/rejected claims cannot
mark objectives achieved.

**Weakness classification.** [CWE mapping](.omp/skills/vulnops-cwe-mapping/SKILL.md)
is optional within Synthesis and independent source review. Reviewers
check the primary weakness for code findings and each step in order for
chains. A correction preserves the previous ID. Secret rules and package
advisories supply their own mappings. A finding can stand without a label
when the catalog, evidence or review is unavailable. An explicit
`no_precise_cwe` decision means the reviewer found no precise match.
Classification alone cannot change a verdict, select a live case or establish
replay evidence. [Read CWE labels in Stake](stake/README.md#reviewed-weaknesses)

All shipped routes use GPT-6.2 Astra at High effort through OMP sign-in.
OMP requests Daybreak Blue when the signed-in account has access on that model
and `llm.codex_daybreak` is enabled.
Diversity is evaluated against all relied-upon contributors, preserving historical
attribution. Effort changes or a different lead/synthesizer do not create diversity.

## Advantage

### Entry and baseline selection

Terminal launchers and the prepared OMP `--in-session` initializer converge on the
[same controller](.omp/main/vulnops-advantage-main.md). Only one workflow can be
active. Initialization requires an unambiguous completed ordinary baseline and
returns an immutable temporary `input_path` containing source/evidence roots,
routes, mode, depth and allocations. It does not replay the baseline's source
investigation or start a second OMP.

Every explicit investigation request creates a fresh destination and independent
limits, including after interruption. Earlier Advantage queues, attempts and
checkpoints are not resumed. Completed historical products remain readable under
their recorded phase set.

Retained report publication is a separate deterministic operation in
`render-advantage-report.py --retained <base> --mode standard|deep`. It accepts only
base-source evidence with unselected actions and sufficient saved review,
assignment, dossier and provenance authority. It claims exclusive ownership,
rejects live or existing report destinations, writes companions and installs
canonical JSON last. A hash-bound receipt records the retained evidence closure
and separate publication time; no native phase acceptance is reconstructed, no
source is executed, and missing historical scope remains unknown. See
[`advantage_publication.py`](scripts/advantage_publication.py).

Mode defaults to `deep`, depth to `full`; they are independent selections:

| Mode | Operation |
|---|---|
| `standard` | One fresh informed investigation pass. |
| `deep` | Independent passes sharing one initial allocation and continuation reserve. |
| `diff` | One pass over immutable patch bytes and explicitly bound base/derived source views. |
| `actions` | Selected assessments/handoffs from a completed non-actions Advantage source; no new discovery or promotion. |

### Planning, investigation and handoffs

Discovery follows Baseline → Planning → Investigation → Gap Exploration →
Synthesis → Final Verification → Handoff → Report. Actions-only runs record skips
for the five discovery/review phases between Baseline and Handoff.

Baseline intake exposes available canonical cohorts with execution-qualified
references, including counterevidence and unresolved work. Missing cohorts remain
unknown, and malformed citations limit their dependent claims. Historical
knowledge becomes a current capability only through current proof.

Planning records actor access, controlled material, unavailable privileges, desired
effect, success condition, source view, counterevidence and stop conditions. The
builder validates this authored plan and derives immutable packets. Reopening a
contradicted route requires evidence addressing its decisive control.

Initial deep passes cannot read each other's hypotheses/results. After native work
stops, semantic admission validates exact ownership and byte bindings before
publishing per-task results. Continuations explicitly consume an admitted
predecessor in the same pass and inherited question. They require new evidence or
an actionable alternative; blind retries of externally blocked work are not
continuations. Actual allocations come from
[`advantage_config.py`](scripts/advantage_config.py), shared across passes and
repositories.

Synthesis reconciles every eligible candidate with the baseline. Final Verification
reviews both the effective attack and the claimed advancement:

| Classification | Meaning after independent acceptance |
|---|---|
| `new_root` | A distinct exploitable control failure. |
| `new_chain` | Compatible transitions establish distinct exploitability, a boundary crossing or greater effect. |
| `impact_expansion` | A proven capability/effect beyond the baseline. |
| `baseline_correction` | A material correction, reported separately from added outcomes. |
| `baseline_revalidation` | Current confirmation of the prior root/impact, not an added outcome. |

Baseline reconciliation preserves reused, revalidated, contradicted and unvisited
historical findings without changing the original audit. An investigation-only
revalidation cannot supply independently confirmed authority.

Diff preparation binds the supplied patch to one selected repository/base and
creates a disposable derived view under `work/`. Base and derived citations stay
distinct, including deleted paths; the target is unchanged.

Handoff performs only selected fix verification, patch-risk assessment, hardening
or tracking. Discovery-mode patch assessments are authored during Investigation
and imported by Handoff. Actions-only reasoning uses the completed Advantage
source linked to the same ordinary baseline. It requires accepted selected IDs
and a patch where the selected assessment needs one. Tracking produces sanitized
local records without contacting a provider. Unexpected hypotheses require a
separate investigation, and no handoff applies a patch or grants merge approval.

### Failure and publication

Native hooks retain live phase ordering, task handles and outcomes in process
memory. Advantage has no persisted scheduler, manifest or recovery ledger. Phase
acceptance requires semantic validity, correct order and no live/queued work;
a successful terminal-envelope boolean is not an additional evidence gate.

Original synthesis projected after its native author stops gains canonical
authority only through the existing publication observation: the immutable input,
assigned route and all terminal draft hashes must still match, and the original
finalizer must succeed with the fixed, non-redirected canonical output. Observation
adds that output's hash to the author's existing artifacts without changing its
terminal outcome. The downstream original loader still requires the exact native
hash; file existence alone grants no authority.

| Fault | Result |
|---|---|
| Claim-level proof gap | Withhold that conclusion and preserve usable neighboring evidence. |
| Missing, malformed or unadmitted child output | Discard it as evidence; retain healthy work and precise missing-proof accounting. Retry/exhaustion is not required for closure. |
| Corrupted authoritative ownership, unsafe access, secret disclosure or forbidden execution | Stop the affected execution. |

`execution_failed` requires an actual failed/cancelled native task. Missing proof
from unadmitted output is `locally_unresolved`; never-launched work is not a failed
execution. A valid aggregate may advance with limitations, while a failed top-level
attempt without accepted closure cannot advance merely because files exist.

The report leads with new roots, chains and impact expansions. Assessed-confirmed
counts can also include independently revalidated roots and therefore differ from
added-outcome counts. Up to five consequential unfinished terminal routes are
selected for the human view; complete accounting remains in canonical evidence.
Top-level failure/cancellation ends the invocation. Later investigation starts
fresh; retained report publication follows the separate boundary above.

## Runtime and recovery

OMP provides task dispatch, worker contexts and terminal outcomes. The harness
provides canonical actors, model routes, deadlines and evidence gates. The lead
retains overall ownership; coordinators fan out only declared workers. Messages,
progress cards and spawn acknowledgements do not accept evidence.

One top-level phase runs at a time, with bounded worker concurrency. Deadlines are
armed through the launcher's private configuration overlay. Children cannot
extend them or substitute actors/routes. Twelve routing groups resolve controller
and nested-worker assignments; defaults and overrides live in configuration.

Controller instructions live in `.omp/main/`, worker responsibilities in
`.omp/agents/`, methods in `.omp/skills/`, and deterministic mechanics in `scripts/`.
Skill references stay with their owning skill. Maintainer planning tools are
separate from the production audit workflow.

Ordinary audits and remediation retain unfinished recovery. Initialization claims
the intended run before mutation, preserves accepted predecessors and consumed
allocations, and assigns current source/routes/limits only to new work. A removed
selected directory is a stale pointer; malformed state in an existing directory
is an error. Explicit fresh work creates a distinct run without deleting evidence.

Acceptance, not file existence, distinguishes durable evidence from owner drafts.
Recovery preserves accepted artifacts and required support; only their owner may
remove unaccepted/dependent output. It never resets consumed work to evade limits
or rewrites upstream evidence to pass a downstream gate.

Completed readers use publication identity and canonical evidence without today's
source, graph caches or mutable controls. Supported legacy records normalize in
memory; completed bundles are not migration targets. Canonical output remains
schema `2.0`. Local hashes bind specific scanner output, reviews, patches or
receipts; they are not a universal source-fingerprint gate on audit resume.

## Navigation and contained experiments

Codegraph indexes a disposable source copy outside the target. Preparation has one
finite budget covering copying/indexing; ordinary failure or timeout cleans owned
work and falls back to source-only investigation. Unsafe paths, cancellation or
failed shutdown/cleanup remain errors. Operational settings are in
[AGENTS.md](AGENTS.md).

Typed graph queries suggest source to inspect. Only relied-upon results need
owned receipts and source-backed answers. Empty or skipped navigation proves no
absence of attack paths.

An investigative experiment answers a named uncertainty before or after a candidate
exists. It records the question, why static reasoning is insufficient, approved
inputs, expected supporting/contradicting observations and interpretation limits.
It cannot establish deployment facts outside its setup.

Target execution requires opt-in safe mode and a successful functional Linux
Bubblewrap probe. There is no Docker, macOS or direct-shell fallback. Resource and
parallel limits apply; reservations survive ordinary resume. Disabled/unavailable
execution records the missing capability. Raw output and proof tokens are
discarded; only permitted sanitized observations/support remain.

## Remediation

[Admission](scripts/init-remediation.py) requires a single repository with
matching ownership, revision and source fingerprint. The
[authority check](scripts/remediation_common.py) accepts supported legacy
exact-source records. It rejects attempt or assessment provenance, historical
findings and unresolved applicability before checking the fingerprint.
A completed audit alone cannot authorize patching.

A failed admission stops the request before planning. Establish the findings
independently on the intended patch base and obtain explicit authorization
for manual remediation. Assign multi-repository fixes to their respective
owners. Never fabricate a fingerprint or alter a completed report.

For an admitted run, the planner reads accepted effective dossiers. Rejected
claims cannot produce patches. Secrets, environment-dependent items and
other manual-only findings receive no automated patch. Workers edit
production source or configuration in disposable copies without executing
the target, building, using package managers or running tests.

The bundle binds the report and final-findings digests. A `manual_required`
item explains why the planner or worker left it for engineering review.
A `patch_ready` item passed permitted-path checks, secret hygiene and
`git apply --check --whitespace=error-all` against the authorized source.
Applying the patch, verifying the repair and running regression tests remain
separate engineering tasks. Committing and pushing require their own decisions.

## Reports and consumption

Deterministic renderers take confirmed finding authority from Final Verification.
Other phases supply accounting and limitations. Markdown provides attacker
outcomes, complete dossiers and step-linked repair guidance; JSON retains the
full evidence and attribution. Assessment scope/date stays distinct from
publication date. Republishing neither revokes the accepted verdict nor assesses
later source.

Confirmed severity totals exclude explicitly unconfirmed environment-required
dossiers even when `summary.total` includes them. Overlapping coverage categories
are not additive vulnerability counts. Canonical JSON/Markdown do not clip accepted
dossiers by byte size; bounded display cohorts retain exact totals and references.
Consumers such as @stake apply their own documented import resource limits.

Typed example content and substitution `original`/`replacement` values are literal
data, including accepted whitespace-only values. Descriptions still require
substantive prose. Size, secret-hygiene, source-match and review bindings remain
applicable. Publication does not trim literals to satisfy a prose check.
Copy completed reports byte for byte. A reviewed HTTP example can contain
CRLF line endings within Markdown. Normalizing them to LF changes the
[validated report bytes](tests/test_report_dossiers.py) even when the
rendered text looks identical.

Execution ownership is shared by producer-route collection and completed-bundle
reading. Local string references identify local producers; typed
`{execution_id, artifact_ref}` references and attributed contributors retain
baseline/action-source ownership. Unknown, conflicting, ambiguous or unsafe
bindings fail; inherited evidence is not reinterpreted as a local artifact.

Deliver the canonical run tree and sanitized supporting evidence with its relative
layout. Publication metadata carries original identity, scope and routes, so
current completed reports do not need runtime ledgers or a checkout. Markdown
alone is insufficient. Exclude credentials, target code, runtime contexts, raw
scanner/proof output and recovery scratch.

@stake has separate local-server and static-browser adapters. The server reads
admitted folders; the browser admits a ZIP pair and stores it in IndexedDB, with
atomic replacement and restore validation. Neither reruns an assessment. See the
[viewer guide](stake/README.md) for import limits and source/evidence navigation,
and [Sites guide](stake/SITES.md) for isolated app-only publication.

## Evaluation and assurance

| Check | What it establishes |
|---|---|
| Deterministic regression test | The asserted boundary or failure behavior for its fixtures. |
| Authored workflow scenario | Builders, lifecycle gates and renderers consume supplied evidence correctly; not autonomous model discovery. |
| Native OMP/tool probe | The installed dispatch, cancellation, parsing or tool behavior actually exercised. |
| Launcher smoke test | The selected entrypoint reaches the observed startup boundary; not a completed audit. |
| Model-led audit | One assessment completed with its recorded findings/limits; not exhaustive coverage. |
| Contained experiment | Behavior under the recorded conditions; not untested production reachability. |
| Patch apply-check | Applicability to the authorized source; not semantic repair or regression safety. |

Tests should assert consumer-visible artifacts, state transitions or refusals.
Recovery scenarios must include accepted predecessors and abandoned downstream
output, not only empty happy-path destinations. Report observed checks rather than
using test count, authored fixtures or binary presence as assurance claims.

Useful entrypoints include [investigation acceptance tests](tests/test_investigation_acceptance.py),
[workflow scenarios](tests/test_redteam_workflow.py), [native lifecycle probes](scripts/probe-omp-lifecycle.py)
and [toolchain probes](scripts/probe-toolchain.sh). [Image verification](offline.md#verify-and-configure-an-installed-image)
checks the installed inventory. Live provider readiness requires a separate check.

## Implementation map

| Concern | Main owners |
|---|---|
| Ordinary source selection and lifecycle | [`run-audit.sh`](scripts/run-audit.sh), [`target-inventory.py`](scripts/target-inventory.py), [`run_lifecycle.py`](scripts/run_lifecycle.py), [`recover-run.py`](scripts/recover-run.py) |
| Recon and dependency inputs | [`finalize-recon.py`](scripts/finalize-recon.py), [`dependency_contract.py`](scripts/dependency_contract.py) |
| Scanner orchestration | [`collect-tools.py`](scripts/collect-tools.py), [`normalize-wraith.py`](scripts/normalize-wraith.py), [`normalize-poltergeist.py`](scripts/normalize-poltergeist.py) |
| Source hunting and review | [`build-hunt-plan.py`](scripts/build-hunt-plan.py), [`sast_contract.py`](scripts/sast_contract.py), [`finalize-sast.py`](scripts/finalize-sast.py) |
| Campaigns and accepted waves | [`build-evidence-index.py`](scripts/build-evidence-index.py), [`build-campaign-plan.py`](scripts/build-campaign-plan.py), [`build-intrusion-wave.py`](scripts/build-intrusion-wave.py), [`finalize-intrusion.py`](scripts/finalize-intrusion.py) |
| Ordinary synthesis/review | [`finalize-synthesis.py`](scripts/finalize-synthesis.py), [`finalize-verification.py`](scripts/finalize-verification.py) |
| Advantage intake and native lifecycle | [`advantage_baseline.py`](scripts/advantage_baseline.py), [`advantage_contract.py`](scripts/advantage_contract.py), [`init-advantage.py`](scripts/init-advantage.py), [`advantage_lifecycle.py`](scripts/advantage_lifecycle.py), [native guard](.omp/guards/target-readonly.ts) |
| Advantage plans, passes and review | [`advantage_config.py`](scripts/advantage_config.py), [`build-advantage-plan.py`](scripts/build-advantage-plan.py), [`build-advantage-wave.py`](scripts/build-advantage-wave.py), [`advantage_pipeline.py`](scripts/advantage_pipeline.py) |
| Supplementary evidence/cohorts | [`gap_exploration_contract.py`](scripts/gap_exploration_contract.py), [`gap_dossier.py`](scripts/gap_dossier.py) |
| Actions, reports and retained publication | [`advantage_actions.py`](scripts/advantage_actions.py), [`advantage_reporting.py`](scripts/advantage_reporting.py), [`advantage_publication.py`](scripts/advantage_publication.py), [`report_bundle.py`](scripts/report_bundle.py) |
| Live intake and permissions | [OMP guard](.omp/guards/live-verification.mjs), [`live-verification.py`](scripts/live-verification.py), [`live-assessment.py`](scripts/live-assessment.py), [`live_intake.py`](scripts/live_intake.py), [`live_contract.py`](scripts/live_contract.py), [`live_check.py`](scripts/live_check.py) |
| Live host and engine lifecycle | [`live-engines.py`](scripts/live-engines.py), [`live_host.py`](scripts/live_host.py), [`live_gateway.py`](scripts/live_gateway.py), [`live_supervisor.py`](scripts/live_supervisor.py) |
| Engine adapters | [`live_api.py`](scripts/live_api.py), [`live_artex.py`](scripts/live_artex.py), [`live_strix.py`](scripts/live_strix.py), [`live_strix_docker.py`](scripts/live_strix_docker.py) |
| Runtime proof and source feedback | [`live_replay.py`](scripts/live_replay.py), [`live_bundle.py`](scripts/live_bundle.py), [`live_coverage.py`](scripts/live_coverage.py), [`live_handoff.py`](scripts/live_handoff.py) |
| References and attribution | [`evidence_refs.py`](scripts/evidence_refs.py), [`model_routing.py`](scripts/model_routing.py), [`model_identity.py`](scripts/model_identity.py) |
| Navigation and experiments | [`setup-codegraph.sh`](scripts/setup-codegraph.sh), [`codegraph_contract.py`](scripts/codegraph_contract.py), [`run-investigation-experiment.py`](scripts/run-investigation-experiment.py), [`run-safe-reproduction.sh`](scripts/run-safe-reproduction.sh) |
| Production patches | [`build-remediation-plan.py`](scripts/build-remediation-plan.py), [`publish-remediation-patch.py`](scripts/publish-remediation-patch.py), [`validate-remediation.py`](scripts/validate-remediation.py) |
| Runtime readiness and routing | [`validate-config.sh`](scripts/validate-config.sh), [`validate-omp-agents.py`](scripts/validate-omp-agents.py), [`set-omp-deadline.py`](scripts/set-omp-deadline.py) |

Extend an existing owning method or question before adding a phase. A new phase
needs a distinct responsibility, output authority, zero-item behavior and actual
consumers. Changes must preserve accepted evidence, ordinary recovery, fresh-only
Advantage and the separate exact-source remediation boundary.
