# Security audit workflows

Use this guide to choose the work. [README.md](README.md) provides launch commands;
[AGENTS.md](AGENTS.md) defines execution procedures and budgets;
[ARCHITECTURE.md](ARCHITECTURE.md) explains evidence and recovery boundaries.

| Workflow | Starting point | Result |
|---|---|---|
| Ordinary audit | Authorized application source under `target/`. | A reviewed assessment of attacker paths and unresolved obligations. Valid unfinished work can resume. |
| Advantage | A completed ordinary audit plus authorized current source or patch views. | A separate assessment of new roots, chains, impact expansions and baseline corrections/revalidations. Each invocation starts fresh. |
| Live verification | A completed ordinary audit, an optional linked Advantage investigation and the controlled lab. | A linked report of findings reproduced, contradicted or unresolved on the tested services. |
| Live discovery | Explicit live scope and starting routes; a source audit is optional. | Independently replayed runtime findings and leads for fresh source review. |
| Production remediation | Eligible accepted findings with supported exact-source patch authority. | A separate production patch bundle; no automatic apply, commit or push. |
| VulnOps @stake | Completed ordinary/Advantage reports. | Read-only exploration of findings, evidence and repairs. See the [viewer guide](stake/README.md). |

Only one assessment workflow may be active in an OMP session. Completing one does
not launch another. An incomplete audit is not an Advantage baseline.

## Ordinary audit

| Phase | Purpose |
|---|---|
| Recon | Map projects, entrypoints, identities, assets and trust boundaries. |
| Tool Collection | Normalize dependency and redacted-secret observations as investigation leads. |
| ThreatHunter (`sast`) | Trace controlled input through security decisions; challenge candidate root causes. |
| Campaign Planning | Prioritize concrete objectives and the missing proof for capability transitions. |
| Intrusion | Establish whether capabilities compose under compatible conditions; follow supported alternatives. |
| Gap Exploration | Pursue consequential remaining source routes under a separate allocation. |
| Synthesis | Deduplicate roots and write complete attack dossiers with repair guidance. |
| Final Verification | Independently challenge access, steps, controls, conditions, impact and the effective dossier. |
| Report | Publish accepted outcomes, evidence and material limits. |

## Advantage

Advantage uses the baseline as intelligence. Historical findings, rejected routes
and unresolved questions guide selection; current applicability still needs proof.
Default mode is `deep` and default depth is `full`, independently overridable.

| Mode | Work |
|---|---|
| `standard` | One informed investigation pass. |
| `deep` | Independent passes sharing one finite allocation and continuation reserve. |
| `diff` | One pass over a supplied immutable patch and bound base/derived source views. |
| `actions` | Selected fix/risk/hardening assessments or offline tracking from a completed non-actions Advantage source. No discovery or finding promotion. |

Discovery proceeds through Baseline → Planning → Investigation → Gap Exploration →
Synthesis → Final Verification → Handoff → Report. Handoff performs only selected
actions; unselected work closes deterministically. Actions-only mode skips the
five discovery/review phases between Baseline and Handoff.

A new root, chain or impact expansion must establish what the baseline did not.
Revalidation is a current assessed conclusion, not an additional attacker outcome.
Corrections remain separate and never edit the original audit. A failed or
interrupted invocation has no resumable investigation checkpoint; see
[retained publication](ARCHITECTURE.md#entry-and-baseline-selection) for the
separate, constrained report-only operation.

## Live verification after publication

Live probes need Bubblewrap on the Linux auditor host. In `context/target.json`,
map starting services by network URL. An optional `repo` names an existing
directory under `target/`. This example maps an API route and a TCP service.

```json
{
  "endpoints": [
    {"url": "https://shop.audit.internal/api", "repo": "backend", "service": "orders-api", "context": "Order creation and lookup"},
    {"url": "tcp://db.audit.internal:5432", "service": "orders-db"}
  ]
}
```

For reachability alone, enter `/verify-live --check` in OMP. It sends one
GET to each in-scope HTTP(S) URL and reports status and time in file order.
It skips other protocols, follows no redirects and starts no model turn,
engine or audit. A status check never closes a finding.

For findings, enter `/verify-live` in OMP or start with
`./run_local.sh "verify the environment-dependent findings"`. To select specific
completed reports, use `/verify-live "audit directory" "Advantage directory"`.
Direct verification is the default. For a finding that needs more investigation,
use `/verify-live --engine artex --case audit:F-001` with the selected case ID.
The [live engines](deploy/live-engines/README.md) also support `antifox`,
`strix` and `both`. Omitting `--case` selects all eligible cases.
The session finds the completed audit and
linked Advantage investigation. All three engines use the audit lead's model
and OMP login. Only `context/target.json` needs live configuration. The gateway
check and cleanup run automatically.
Only unscoped direct probes can follow arbitrary lab routes. A configured scope
or any target exclusion applies to direct probes too. The target application
must match the selected audit.
Eligible cases are ordinary and linked non-actions Advantage findings marked
`needs_environment`, plus source-reviewed ordinary SAST cases marked
`environment_required` that Final Verification has not already decided.
Use `/verify-live --engine strix --from-audit` to include confirmed findings from
both publications with their reviewed evidence. This works with any explicit
engine. Use `--case` to narrow the handoff. No generated test plan is attached.
With zero eligible cases the command publishes an empty follow-up immediately.

The operator's host tools and custom probes can follow redirects, callbacks and
other services across the lab. A decisive result records the actual response
URL or socket peer. The publisher attributes it to the most specific matching
configured route, or to the observed origin when the route cannot be identified.
Find `report.md`, `results.json` and any attached helpers under
`scans/<application>/live-verifications/<run>/`. The report links back to the
original publications.

## Live discovery

Use `/scan-live` in a prepared Linux OMP session for AntiFox. Use
`--engine artex` or `--engine strix` for a separate investigation. A completed audit is optional. For discovery without source,
set `application` in `context/target.json` or use the first service as its ID.
Engine runs derive the network scope from the listed hosts, protocols and
ports. Discovered destinations outside this scope remain unexecuted leads.
Explicit `--scope` and existing legacy scope files still work.

One host supervisor owns all three adapters, their private stores,
cancellation, recovery and cleanup. It uses each engine's native budgets and
worker settings. `both` runs ARTEX and then AntiFox.
The supervisor closes target egress before startup, recovers stale work, and
installs the selected destination and port rules in its own nftables table.
The temporary gateway runs as the audit operator and closes when engine work ends.
See the [installation and operator procedure](deploy/live-engines/README.md).

Engine findings require an independently executed VulnOps replay before they
receive a decisive outcome. The immutable bundle is published under
`scans/<application>/live-assessments/<run>/`. It contains JSON, Markdown,
execution receipts, replay evidence, metrics, and source-review leads.

The verifier uses a scoped browser session only when the claim depends on
rendered behavior. Publication does not launch a browser or select inputs.

The controller saves independently reproduced blind findings first. Then it
checks gaps derived from observed workflows and available application documentation.
The first guided replay freezes the findings and scenario list. Read
`coverage.json` for blind and guided counts, negative results, blocked
checks, exclusions and untested cases. A missing inventory means coverage
is unknown. Count effects, not URLs, training grades or lessons.
 Accepted
AntiFox finding-node IDs can produce an English DOCX in private engine storage.
An empty selection skips generation. Before a new ThreatModel, the hunt-plan
builder snapshots the prior leads. Each lead then needs a fresh source-review
disposition before it can guide a source-backed hunt question.

## Shared evidence rules

Prove attacker access, control, boundary crossing and concrete impact. Chains need
every transition and compatible prerequisites. Preserve counterevidence and exact
unknowns; zero confirmed findings does not establish clean coverage. Distinguish
source-established behavior from contained observations, and proposed repair
checks from executed tests.

## Workflow logging

Live engines emit their phase transitions through the existing best-effort
workflow collector. See the [host setup and delivery contract](offline.md#workflow-logging).
