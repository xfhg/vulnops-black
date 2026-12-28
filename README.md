<p align="center">
  <img src="assets/logo.svg" alt="VulnOps logo" width="240">
</p>

# VulnOps V5.X.BlackArchLinux

VulnOps audits application source, tests findings against authorized services and independently verifies what a live engine can demonstrate. Each report shows the attacker’s starting access, the conditions required, the potential impact, and the code or control changes that break the attack path.

| Workflow | Use it for | Entry point |
|---|---|---|
| [Ordinary audit](#ordinary-red-team-audit) | Assess an application or resume unfinished work | `./run.sh` |
| [Advantage](#advantage-audit) | Investigate further using a completed audit as intelligence | `./advantage.sh` |
| [Live verification](#live-verification) | Reproduce audit and Advantage findings on approved services | `/verify-live` in OMP. [Setup and examples](WORKFLOWS.md#live-verification-after-publication) |
| [Live discovery](#live-discovery) | Discover and independently replay weaknesses in an explicitly scoped lab | `/scan-live` in OMP. [Engine installation](deploy/live-engines/README.md) |
| [Remediation](#production-remediation) | Generate production patches in a separate execution | `./remediate.sh` |
| [VulnOps @stake](#vulnops-stake) | Explore completed reports, code references and repair instructions | [Viewer guide](stake/README.md) |

[Master Red Team workflow](#master-workflow) · [Engine selection](#engine-selection-and-containment) · [Benchmark evidence](deploy/live-engines/BENCHMARKS.md)

## Checkout prerequisites

If `offline-pack-manifest.json` is present, follow the [image verification and configuration guide](offline.md#verify-and-configure-an-installed-image) and skip the checkout steps below.

Use macOS ARM64 or Linux AMD64 with Bash, Git, curl and Python 3.11+. On first install, copy `config.toml.example` to `config.toml`. Keep your existing configuration on updates.

- **Tools and data.** `scripts/install-tools.sh` installs the pinned tools. Versions and checksums are in `config/offline-pack.<platform>.lock.json`. `scripts/fetch-osv-db.sh` provisions the local advisory database.
- **Configuration and login.** `scripts/bootstrap-omp.sh` configures the checkout. Use `./run.sh login` for provider sign-in and `scripts/validate-config.sh` to check readiness.

<details>
<summary>Advisory database maintenance</summary>

The fetch verifies the local advisory databases against `config/osv-snapshot.lock.json`. To refresh all 12 ecosystems, use `scripts/fetch-osv-db.sh --refresh-lock <snapshot-id>`. Review and commit the updated lock. [Snapshot maintenance](offline.md#osv-snapshot-maintenance)

</details>

- **Logging.** After host setup, audits submit controller and worker lifecycle metadata through a nonblocking local FIFO. The collector streams it to S3 by default. [Host setup](offline.md#workflow-logging)
- **Artifact format.** VulnOps V5 uses [schema 2.0](schemas/v2/).
- **License.** [FSL-1.1-ALv2](LICENSE) © 2026 xfhg. Each version receives an additional Apache 2.0 license two years after release.

## Ordinary Red Team audit

| Phase | What it does | Evidence handed forward |
|---|---|---|
| **01 · Recon** | Map the application and identify where trust changes. | A source map of projects, identities, assets, entrypoints and trust boundaries. |
| **02 · Tool Collection** | Collect dependency observations and redacted indicators of exposed secrets. | Normalized dependency and redacted-secret observations with collection receipts. |
| **03 · ThreatHunter** | Review candidate weaknesses against the source and record counterevidence. | Source-reviewed candidates with their supporting evidence and outstanding questions. |
| **04 · Campaign Planning** | Identify the objectives and open questions the audit will assess. | A campaign plan that identifies objectives and missing evidence for each proposed transition. |
| **05 · Intrusion** | Assess whether the available evidence supports a proposed chain or an alternative route. | Results that record which transitions have compatible conditions and which alternatives have support. |
| **06 · Gap Exploration** | Examine consequential questions left open by the earlier phases. | Results for the remaining paths, including unresolved conditions. |
| **07 · Synthesis** | Group findings by root cause and link each proposed repair to the behavior it addresses. | A dossier for each distinct root cause or supported chain, with repairs linked to the steps they interrupt. |
| **08 · Final Verification** | Independently challenge the claimed access, controls, conditions and impact. | Independent verdicts, corrections, rejections and the evidence still needed for uncertain claims. |
| **09 · Report** | Publish the reviewed findings with their scope and limitations. | Markdown and JSON publications containing the reviewed findings, evidence, repair guidance and limits. |

```mermaid
---
config:
  htmlLabels: false
  themeCSS: |
    .node .label tspan[font-weight="normal"] { fill: #dedee4 !important; font-size: 0.94em; }
    .node .label tspan[font-weight="bold"] { font-size: 1.08em; }
  flowchart:
    htmlLabels: false
    wrappingWidth: 208
    padding: 12
    subGraphTitleMargin:
      top: 4
      bottom: 12
    nodeSpacing: 20
    rankSpacing: 28
---
flowchart TB
    accTitle: Ordinary Red Team audit
    accDescr: Nine phases carry source evidence through investigation, independent review and publication.
    subgraph MAP["SOURCE EVIDENCE"]
        direction LR
        A1["`**01 · Recon**
Projects, entrypoints and trust boundaries`"]
        A2["`**02 · Tool Collection**
Dependency and redacted-secret leads`"]
        A3["`**03 · ThreatHunter**
Source investigation and candidate review`"]
        A1 --> A2 --> A3
    end
    subgraph INVESTIGATE["CAMPAIGNS"]
        direction LR
        A4["`**04 · Campaign Planning**
Attacker objectives and capability transitions`"]
        A5["`**05 · Intrusion**
Pursue campaigns, chains and alternate routes`"]
        A6["`**06 · Gap Exploration**
Investigate consequential remaining paths`"]
        A4 --> A5 --> A6
    end
    subgraph PUBLISH["REVIEW AND PUBLICATION"]
        direction LR
        A7["`**07 · Synthesis**
Deduplicate roots and assemble attack dossiers`"]
        A8["`**08 · Final Verification**
Challenge access, controls, conditions and impact`"]
        A9["`**09 · Report**
Findings, evidence, repair actions and open questions`"]
        A7 --> A8 --> A9
    end
    MAP --> INVESTIGATE --> PUBLISH

    classDef stage fill:#18181b,stroke:#71717a,color:#fff
    classDef campaign fill:#830000,stroke:#bc0202,color:#fff
    classDef output fill:#18181b,stroke:#ff1d58,color:#fff
    style MAP fill:transparent,stroke:#71717a
    style INVESTIGATE fill:transparent,stroke:#71717a
    style PUBLISH fill:transparent,stroke:#71717a
    class A1,A2,A3,A7,A8 stage
    class A4,A5,A6 campaign
    class A9 output
```

The audit lead accepts each phase’s evidence before the next phase begins. [Phase responsibilities and artifact paths](ARCHITECTURE.md#ordinary-audit-flow)

## Advantage audit

Advantage requires a completed ordinary audit as its baseline. Investigation uses all eight phases. Actions-only uses phases 01, 07 and 08.

| Phase | What it does | Evidence handed forward |
|---|---|---|
| **01 · Baseline Intelligence** | Read the completed ordinary audit, including prior findings, defeated routes and unresolved questions. | A baseline that identifies the original assessment and the scope of each prior conclusion. |
| **02 · Planning** | Set fresh objectives for the current source and identify what evidence would change the baseline assessment. | A plan with the scope, review questions and criteria for answering them. |
| **03 · Investigation** | Assess whether the current source supports an alternate entrypoint, a new chain or greater impact. | Candidate outcomes with source references, conditions and counterevidence. |
| **04 · Gap Exploration** | Review overlooked consumers and missing transitions that could change an outcome. | Additional evidence or a record of what remains unresolved. |
| **05 · Synthesis** | Compare each candidate with the baseline and reconcile overlapping claims. | Dossiers that distinguish new outcomes, material corrections and revalidations. |
| **06 · Final Verification** | Independently review both the finding and its claimed difference from the baseline. | A verdict on each claim, with objections and outstanding evidence requirements. |
| **07 · Handoff** | Complete the selected fix verification, patch-risk assessment, hardening review or offline tracking work. | Assessment records linked to the selected findings and any supplied patch. |
| **08 · Report** | Publish what the investigation added or corrected, with remediation priorities and remaining limits. | A report linked to the ordinary audit. An actions-only report covers the selected assessments. |

```mermaid
---
config:
  htmlLabels: false
  themeCSS: |
    .node .label tspan[font-weight="normal"] { fill: #dedee4 !important; font-size: 0.94em; }
    .node .label tspan[font-weight="bold"] { font-size: 1.08em; }
  flowchart:
    htmlLabels: false
    wrappingWidth: 208
    padding: 12
    subGraphTitleMargin:
      top: 4
      bottom: 12
    nodeSpacing: 20
    rankSpacing: 28
---
flowchart TB
    accTitle: Advantage informed-attacker audit
    accDescr: Investigation uses all eight phases. Actions-only takes selected records from Baseline Intelligence directly to Handoff, then Report.
    B1["`**01 · Baseline Intelligence**
Prior findings, defeated routes and unknowns`"]
    subgraph SCOPE["CURRENT SOURCE"]
        direction LR
        B2["`**02 · Planning**
Fresh objectives against current source`"]
        B3["`**03 · Investigation**
Alternate entrypoints, chains and greater impact`"]
        B4["`**04 · Gap Exploration**
Pursue overlooked consumers and missing transitions`"]
        B2 --> B3 --> B4
    end
    subgraph REVIEW["BASELINE COMPARISON"]
        direction LR
        B5["`**05 · Synthesis**
Separate new outcomes, corrections and revalidations`"]
        B6["`**06 · Final Verification**
Validate the attack and claimed advancement`"]
        B5 --> B6
    end
    B7["`**07 · Handoff**
Selected fix, risk, hardening and tracking assessments`"]
    B8["`**08 · Report**
Linked outcomes, remediation priorities and limits`"]
    B1 -->|"Standard · Deep · Diff"| SCOPE
    SCOPE --> REVIEW --> B7 --> B8
    B1 -->|"Actions-only"| B7

    classDef stage fill:#18181b,stroke:#71717a,color:#fff
    classDef campaign fill:#830000,stroke:#bc0202,color:#fff
    classDef output fill:#18181b,stroke:#ff1d58,color:#fff
    style SCOPE fill:transparent,stroke:#71717a
    style REVIEW fill:transparent,stroke:#71717a
    class B1,B2,B5,B6,B7 stage
    class B3,B4 campaign
    class B8 output
```

| Mode | Work and evidence |
|---|---|
| **Standard** | One investigation pass against current source. |
| **Deep** | Independent passes share one allocation. |
| **Diff** | One pass assesses an immutable patch against its base and derived source. |
| **Actions-only** | Uses selected records from a completed non-actions Advantage assessment linked to the same ordinary audit. |

Only new roots, new chains and expanded impact count as additional outcomes. Baseline corrections and revalidations are recorded separately. [Advantage modes and handoffs](WORKFLOWS.md#advantage)

## Live verification

Start with direct verification for an open finding. Select an engine when it needs to investigate a path across the deployed services. For availability alone, use `/verify-live --check`.

```mermaid
---
config:
  htmlLabels: false
  themeCSS: |
    .node .label tspan[font-weight="normal"] { fill: #dedee4 !important; font-size: 0.94em; }
    .node .label tspan[font-weight="bold"] { font-size: 1.08em; }
  flowchart:
    htmlLabels: false
    wrappingWidth: 208
    padding: 12
    nodeSpacing: 24
    rankSpacing: 28
---
flowchart TB
    accTitle: Post-audit live verification
    accDescr: An explicit request selects unresolved cases and can include confirmed findings. Eligible cases receive lab outcomes. Zero eligible cases produce an empty linked report.
    L0["`**Request live verification**
Select completed assessments`"]
    L1["`**Final Verification findings**
Ordinary or linked Advantage`"]
    L2["`**Ordinary ThreatHunter cases**
Source-reviewed and still undecided`"]
    Q{"`**Any eligible cases?**`"}
    PROOF["`**Review the evidence**
Independently replay decisive engine claims`"]
    LAB["`**Live red-team verification**
Direct or selected engine`"]
    OUTCOME["`**Case outcome**
Reproduced · Contradicted · Unresolved`"]
    EMPTY["`**Empty follow-up**
Zero eligible cases`"]
    REPORT["`**Linked report**
report.md and results.json`"]

    L0 --> L1 & L2
    L1 --> Q
    L2 --> Q
    Q -->|Yes| LAB --> PROOF --> OUTCOME --> REPORT
    Q -->|No| EMPTY --> REPORT

    classDef stage fill:#18181b,stroke:#71717a,color:#fff
    classDef output fill:#18181b,stroke:#ff1d58,color:#fff
    class L0,L1,L2,Q,LAB,PROOF,OUTCOME,EMPTY stage
    class REPORT output
```

On the prepared Linux host, add the approved services to **`context/target.json`** once. All three engines use the existing audit model, reasoning effort and OMP sign-in. Service secrets are generated on the host. Keep provider credentials out of the endpoint file.

```json
{
  "endpoints": [
    {"service": "frontend", "url": "https://app.lab.example"},
    {"service": "api", "url": "https://api.lab.example"}
  ]
}
```

| What you need to know | Command in OMP | What runs |
| --- | --- | --- |
| Is the service responding? | `/verify-live --check` | One GET per eligible HTTP(S) URL. No redirects, inference or containers. |
| Can I settle an open source finding directly? | `/verify-live` | Direct probes against the lab. No autonomous engine. |
| Does one case require investigation? | `/verify-live --engine artex --case audit:F-001` | A single eligible case. Substitute its actual report ID. |
| Can an engine resolve the remaining cases? | `/verify-live --engine antifox` | All eligible cases that still need the environment. |
| What can a direct test establish for the complete audit? | `/verify-live --from-audit` | Scoped baseline with the same eligible cases as the engines. Starts no engine. |
| How can I keep source and earlier reports out of a trial? | `/scan-live --blind --engine strix` | Use only the authorized endpoints and scope. Keep service names neutral and context limited to authorization. |
| Which reviewed findings can an engine demonstrate on the deployment? | `/verify-live --engine strix --from-audit` | Also includes confirmed findings and their supporting source evidence. |
| What can an engine discover on its own? | `/scan-live` | AntiFox by default. No completed source audit required. |

Select `artex`, `antifox` or `strix` for any single-engine investigation or discovery. Select `both` for ARTEX followed by AntiFox. Strix runs separately. Each workflow requires an explicit request. An empty verification publishes a linked report without starting an engine.

### How the audit reaches the engines

VulnOps selects the completed ordinary audit and its linked Advantage investigation. Standard verification takes `needs_environment` findings and reviewed ThreatHunter cases marked `environment_required` that still lack a final decision. Add `--from-audit` to include confirmed cases with either direct verification or a selected engine.

Every selected case keeps its reviewed evidence. The controller identifies the proof needed for each claim before execution. Follow the [investigation workflow](WORKFLOWS.md#review-a-live-investigation) to trace a decision, continue a justified question or review a blocked case.

| Step | Evidence passed forward |
| --- | --- |
| 1 · Select | Check the application, publication identity, baseline link and review records. Retain the source ID, run, status and any linked baseline IDs. |
| 2 · Prepare | Collect starting access, affected components, source locations, trust decisions, conditions, impact and remaining proof from the selected reports. Preserve verified dependency and reproduction references where available. |
| 3 · Investigate | All three clients put approved endpoints first. Each receives the same case IDs and reviewed summaries. Detailed proof records stay available locally. The engine chooses its tools and attack path. The adapter supplies no benchmark checklist, example payloads or scripted worker replies. |
| 4 · Review | Independently replay the claim under its stated identity, conditions and environment. Follow material gaps until the evidence resolves them or an actual restriction prevents further work. |
| 5 · Publish | Mark every case **reproduced**, **contradicted** or **unresolved**. Preserve the original source reports and write `report.md` and `results.json` under `scans/<app>/live-verifications/<run>/`. |

### Source-assisted verification on NodeGoat

The full audit found 49 source-confirmed cases and one that needed a live environment. Deep Advantage added five chains and two impact expansions. All three native tasks received the same 57 reviewed cases. Each ran against a separate seed of the audited application with the same model and authorization. The [case counts, elapsed time, token use and evidence limits](deploy/live-engines/BENCHMARKS.md#owasp-nodegoat-source-audit-and-live-verification) separate engine claims from independent proof.

| Source pass | Time | Cases sent | Total tokens including cached input |
| --- | ---: | ---: | ---: |
| Ordinary audit | 3h 13m 48s | 50 | 171,253,257 |
| Deep Advantage | 1h 39m 31s | 7 | 67,058,939 |

The initial non-browser replay reproduced **17 distinct cases**, including seven chains. AntiFox and Strix shared 38 positive source IDs. ARTEX's positive cases overlapped the other engines. All three completed unattended. Each decisive case has its own replay receipt.

| Engine | Elapsed | Native records | Audit cases claimed | Initial non-browser reproductions | Total tokens |
| --- | ---: | ---: | ---: | ---: | ---: |
| AntiFox | 4h 37m 34s | 39 | 39 | 14 | 131,869,972 |
| Strix | 29m 45s | 24 | 41 | 16 | 200,501,129 |
| ARTEX | 2h 28m 10s | 19 | 16 | 6 | 88,833,626 |

The engines reported positive effects for 42 of 57 cases. A separate browser follow-up reproduced the other 25 leads in fresh sessions. The combined evidence covers **42 distinct cases and 18 chains**. Each new receipt belongs to the follow-up, so it leaves the per-engine scores above intact. See the [evidence and scope limits](deploy/live-engines/BENCHMARKS.md#engine-evidence-from-the-source-assisted-trial) before comparing engines.

The [matched direct run](deploy/live-engines/BENCHMARKS.md#matched-direct-verification-on-nodegoat)
reproduced **45 of 57** cases in **21m 41s**, including the 42 IDs above and
three more. No engine added a unique source ID in this trial. The browser
follow-up also showed execution in an administrator's session for F-029,
where the direct check used another ordinary reader. These results measure
one source-assisted comparison. Use separate blind trials to assess discovery.

In a separate [blind API trial](deploy/live-engines/BENCHMARKS.md#vampi-blind-api-discovery),
AntiFox, Strix and ARTEX each covered the same **five of six** eligible
effects without the source audit or a checklist. All three missed the
difference between invalid login responses for registered and absent users.
Later controls verified the difference and left the blind scores unchanged.

### Engine selection and containment

| Engine | Runtime on BlackArch | What to inspect |
| --- | --- | --- |
| [ARTEX](https://github.com/BaaRai/ARTEX) 0.7.1 | Planner, private runner, sandboxed Python and Chromium workers, egress proxy and a dedicated database | Workers run without chat handoffs. Target permissions and evidence checks stay active. |
| [AntiFox](https://github.com/AntiFox-AI/antifox) 2.1.0 | Investigation service, captured traffic and a separate database | Task observations and replayed effects. The native DOCX remains in private storage. |
| [Strix](https://github.com/usestrix/strix) 1.8.1 | Unprivileged non-interactive CLI with a per-run Docker interface and a pinned sandbox | Native finding records, final report, run identity and coverage gaps. |

The supervisor verifies the audit gateway and issues temporary access to the chosen model. It runs one stack at a time and closes target access during cleanup. No default scan timer, token allocation or worker count is imposed by VulnOps. Native engine settings, explicit operator limits, model quotas and available resources still apply. The session can consume substantial quota.

**Network boundary.** Engine runs enforce approved destinations, protocols, ports and exclusions. URL paths are starting routes. Direct probes use the scoped runner with `--from-audit`, a scope file or exclusions. Other direct probes retain host network access. A status check cannot establish a vulnerability. Publishing a report starts no browser. When an effect needs rendering, an independent helper uses a fresh browser session inside the lab. Its receipt must identify the control and the measured effect. Publication never starts an automatic browser pass.

[Prepare the host](deploy/live-engines/README.md#host-preparation) · [Verification workflow](WORKFLOWS.md#live-verification-after-publication) · [Trust boundaries](ARCHITECTURE.md#live-verification-and-discovery) · [Image pins](deploy/live-engines/images.lock.json)

**Comparing engines.** Run each engine separately. Replay and publish its evidence
before starting the next one. Only the combined comparison needs all reports.
An engine's confirmation is a native verdict. The independent column shows
a measured outcome, a pending check, an unavailable check or **Not performed**.
For example, the [NodeGoat benchmark](deploy/live-engines/BENCHMARKS.md#owasp-nodegoat-source-audit-and-live-verification)
reproduced 17 distinct leads without a browser. The [browser follow-up](deploy/live-engines/BENCHMARKS.md#independent-browser-validation-of-nodegoat)
independently reproduced the remaining 25 under their tested conditions.

**Critical-service risk.** ARTEX, AntiFox and Strix keep their native severity
and CVSS scores. VulnOps assigns at least **High** priority to reproduced
unauthorized privileged access or takeover of an account, session, server or
other resource. A chain needs a replay of its final effect. Reports distinguish
case outcomes from engine diagnostics such as missing coverage entries.
Each verification report retains the source severity for every case,
even when no engine reports it. [Case reconciliation](WORKFLOWS.md#case-reconciliation)
explains what prevented a decision and which safe test or prerequisite comes next.

## Live discovery

Use `/scan-live --engine strix` or another engine to explore approved services without supplying source findings. The operator can start with endpoints alone. A later source audit can use the resulting leads.

```mermaid
flowchart TB
    accTitle: Runtime discovery and source review
    accDescr: Discovery starts from approved services. A reviewed lead needs current source evidence before it enters the hunt plan.
    S["Approved endpoints"] --> E["Native engine discovery"]
    E --> R["Review leads and replay effects"]
    R --> P["Discovery report and coverage"]
    R -. "Freeze blind results" .-> G["Separate checks for remaining scenarios"]
    G --> P
    P -. "Next source audit" .-> T["ThreatModel checks current source"]
    T --> H["Supported hunt questions"]
    T --> U["Inapplicable or source unavailable"]
    classDef stage fill:#18181b,stroke:#71717a,color:#fff
    classDef output fill:#18181b,stroke:#ff1d58,color:#fff
    class S,E,R,T stage
    class P,G,H,U output
```

The publication under `scans/<app>/live-assessments/<run>/` contains observations, independent replay evidence, `metrics.json`, `coverage.json` and `source-review-leads.json`. Blind results and scenario definitions are frozen before guided checks. Later checks receive separate credit. Source reviewers must trace a lead in the current checkout before scheduling a hunt. Runtime evidence alone cannot create a source finding.

### Measured discovery outcomes

Historical BlackArch trials used GPT-6.3 Astra persistent and the existing audit login. Each fraction counts distinct checklist effects that an engine reported and an independent test reproduced. Related effects can share a finding. Combined results count each effect once.

| Engine | WebGoat 2026.5 | Engine time | Juice Shop 20.5.0 | Engine time |
| --- | ---: | ---: | ---: | ---: |
| ARTEX | 96 / 155 | 3h 53m 09s | 12 / 29 | 1h 23m 02s |
| AntiFox | 60 / 155 | 1h 55m 03s | 18 / 29 | 1h 50m 40s |
| Strix | 27 / 155 | 51m 10s | 15 / 29 | 31m 51s |
| **Combined** | **122 / 155** | | **20 / 29** | |

Nine Juice Shop effects required guided checks across all three runs. In a separate availability test, ten HTTP checks took a median of **166 ms** in the handler and started zero containers. Use the availability path for status checks. The discovery trials used different builds and state. They cannot establish production recall or the value of an audit-assisted run.

[Full results, replay matrix, token use and limitations](deploy/live-engines/BENCHMARKS.md) · [Discovery workflow](WORKFLOWS.md#live-discovery) · [Cancellation and recovery](deploy/live-engines/README.md#host-preparation)

## Production remediation

| Step | What it does |
|---|---|
| **Admission and planning** | Check each accepted finding against one repository and the exact source revision authorized for patching. Missing authority can stop admission. For multi-repository assessments, assign each fix to its owning repository. |
| **Production patch work** | Prepare the proposed production change in a disposable copy of the authorized source. |
| **Safety and applicability checks** | Check paths, secrets, whitespace and patch applicability against the authorized base with `git apply --check`. |
| **Remediation outcome** | A `patch_ready` item contains a patch that passed the publication checks. A `manual_required` item identifies the missing prerequisite or engineering work. Applying a patch and running functional or regression tests are separate engineering actions. |

```mermaid
---
config:
  htmlLabels: false
  themeCSS: |
    .node .label tspan[font-weight="normal"] { fill: #dedee4 !important; font-size: 0.94em; }
    .node .label tspan[font-weight="bold"] { font-size: 1.08em; }
  flowchart:
    htmlLabels: false
    wrappingWidth: 208
    padding: 12
    nodeSpacing: 24
    rankSpacing: 28
---
flowchart TB
    accTitle: Separate production remediation
    accDescr: Eligible findings with exact-source authority can produce checked patches. Manual items record the missing prerequisites.
    R0["`**Request remediation**
Completed ordinary or Advantage audit`"]
    R1["`**Admission and planning**
Eligible findings and exact-source authority`"]
    R2["`**Production patch work**
Changes in disposable source copies`"]
    R3["`**Safety and applicability checks**
Patch hygiene and git apply --check`"]
    READY["`**Patch ready**
Patch and applicability receipt`"]
    MANUAL["`**Manual prerequisite**
Missing authority or engineering work`"]
    R4["`**Remediation outcome**
Patch bundle or explicit manual prerequisites`"]

    R0 --> R1
    R1 -->|Eligible| R2 --> R3
    R1 -->|Manual prerequisite| MANUAL
    R3 -->|Checks pass| READY --> R4
    R3 -->|Retry exhausted| MANUAL --> R4

    classDef stage fill:#18181b,stroke:#71717a,color:#fff
    classDef output fill:#18181b,stroke:#ff1d58,color:#fff
    class R0,R1,R2,R3,READY,MANUAL stage
    class R4 output
```

[Remediation rules](ARCHITECTURE.md#remediation)

## VulnOps @stake

```mermaid
---
config:
  htmlLabels: false
  themeCSS: |
    .node .label tspan[font-weight="normal"] { fill: #dedee4 !important; font-size: 0.94em; }
    .node .label tspan[font-weight="bold"] { font-size: 1.08em; }
  flowchart:
    htmlLabels: false
    wrappingWidth: 208
    padding: 12
    nodeSpacing: 20
    rankSpacing: 28
---
flowchart TB
    accTitle: Explore findings and repair guidance in VulnOps @stake
    accDescr: From admitted reports, a reader can prioritize a finding, inspect recorded attack and code evidence, and read repair instructions and proposed checks.
    W["`**VulnOps @stake**
Findings and evidence`"]
    O["`**Overview**
Prioritize outcomes`"]
    AS["`**Assessment**
Inspect scope and open questions`"]
    F["`**Findings**
Filter and select a finding`"]
    E["`**Attack explorer**
Explore the recorded attack path`"]
    C["`**Code map**
Follow citations to affected code`"]
    DEV["`**Reproduce**
Read the recorded observations`"]
    FIX["`**Repair**
See which steps the fix interrupts`"]
    REM["`**Remediation**
Explore briefs and repair maps`"]
    V["`**Verify**
Read proposed checks`"]

    W --> O & AS & REM
    O --> F
    F --> E & C & DEV
    DEV --> FIX --> V

    classDef stage fill:#18181b,stroke:#71717a,color:#fff
    classDef output fill:#18181b,stroke:#ff1d58,color:#fff
    class O,AS,REM,F,E,C,DEV,FIX,V stage
    class W output
```

Open completed run folders locally. Browser import requires a ZIP with one ordinary and one non-actions Advantage publication. The viewer checks report ownership and agreement with final findings.

**Verify** shows proposed checks for attack rejection and legitimate behavior. The engineer applies the repair and runs the checks. [Viewer guide](stake/README.md#use-the-workspace)

## Master workflow

**Solid arrows** show publication or report use. **Dashed arrows** require a separate operator request.

```mermaid
---
config:
  htmlLabels: false
  themeCSS: |
    .node .label tspan[font-weight="normal"] { fill: #dedee4 !important; font-size: 0.94em; }
    .node .label tspan[font-weight="bold"] { font-size: 1.08em; }
  flowchart:
    htmlLabels: false
    wrappingWidth: 208
    padding: 12
    nodeSpacing: 24
    rankSpacing: 32
---
flowchart TB
    accTitle: Master Red Team workflow
    accDescr: The ordinary audit publishes the baseline for optional Advantage work. Published assessments supply eligible cases for live verification, authorized findings for remediation and evidence for the @stake viewer. Discovery can supply leads for a new source audit.
    O["`**Ordinary Red Team audit**
01–09 · Reviewed assessment`"]
    A["`**Advantage audit**
01–08 · Linked assessment`"]
    PUB["`**Published assessments**
Reports, final findings and evidence`"]
    L["`**Live red-team verification**
Linked lab outcomes`"]
    M["`**Production remediation**
Patch bundle or manual prerequisites`"]
    W["`**VulnOps @stake**
Attack, code and repair maps`"]

    D["`**Live discovery**
Approved services and independent replay`"]
    D -. "Review leads in next audit" .-> O
    O -. "Request + current source" .-> A
    O --> PUB
    A --> PUB
    PUB -. "Verify eligible cases" .-> L
    PUB -. "Request patches" .-> M
    PUB -->|"Open admitted reports"| W

    classDef stage fill:#18181b,stroke:#71717a,color:#fff
    classDef output fill:#18181b,stroke:#ff1d58,color:#fff
    class O,A,D stage
    class PUB,L,M,W output
```
