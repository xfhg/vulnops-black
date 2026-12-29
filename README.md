<p align="center">
  <img src="assets/logo.svg" alt="VulnOps logo" width="240">
</p>

# VulnOps V5.X.BlackArchLinux

VulnOps audits application source, tests findings against authorized services and independently verifies what a live engine can demonstrate. Each report shows the attacker’s starting access, the conditions required, the potential impact, and the code or control changes that break the attack path.

| Workflow | Use it for | Entry point |
|---|---|---|
| [Ordinary audit](#ordinary-red-team-audit) | Assess an application or resume unfinished work | `./run.sh` |
| [Advantage](#advantage-audit) | Investigate further using a completed audit as intelligence | `./advantage.sh <audit-run>` |
| [Live verification](#live-verification) | Reproduce reviewed audit and Advantage findings on approved services | `/verify-live --engine artex --from-audit` in OMP. [Choose an engine](WORKFLOWS.md#choose-a-live-command) |
| [Live discovery](#live-discovery) | Discover and independently replay weaknesses in an explicitly scoped lab | `/scan-live` in OMP. [Engine installation](deploy/live-engines/README.md) |
| [Remediation](#production-remediation) | Prepare patches for an authorized source revision | `./remediate.sh <source-run>` |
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

Place the authorized checkout under `target/<repo>/`. For an application that spans repositories, put each repository under `target/`. From the VulnOps root, start the audit in the shell.

```bash
./run.sh "audit the target application"
```

Open `scans/<app>/runs/<run>/report/security-report.md` when the audit completes. Replace `<audit-run>` or `<source-run>` with the **run directory** containing `report/`. For [live verification](#live-verification), enter the slash command in the idle OMP session on the prepared Linux host. Each follow-up requires a separate request.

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

Run `./advantage.sh <audit-run>` from the shell with the completed ordinary audit as the baseline. Investigation uses all eight phases. Actions-only uses phases 01, 07 and 08.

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
    .edgeLabel rect { fill: #e4e4e7 !important; opacity: 1 !important; }
    .edgeLabel text, .edgeLabel tspan { fill: #18181b !important; }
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

**Use `--from-audit` for live engine verification.** Each engine receives confirmed findings and outstanding cases from the completed audit and any linked Advantage investigation. You can also replay the same cases directly.

```mermaid
---
config:
  htmlLabels: false
  themeCSS: |
    .edgeLabel rect { fill: #e4e4e7 !important; opacity: 1 !important; }
    .edgeLabel text, .edgeLabel tspan { fill: #18181b !important; }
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
    accDescr: Audit-assisted verification includes confirmed and environment-dependent findings. Both direct and engine investigations require independent evidence. An empty selection produces a linked report.
    L0["`**Request live verification**
Select reviewed cases with --from-audit`"]
    L1["`**Final Verification findings**
Ordinary or linked Advantage`"]
    L2["`**Ordinary ThreatHunter cases**
Source-reviewed and still undecided`"]
    Q{"`**Any eligible cases?**`"}
    PROOF["`**Review the evidence**
Check independent replay and controls`"]
    LAB["`**Live red-team verification**
Selected engine or direct probes`"]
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

On the [prepared Linux host](deploy/live-engines/README.md#host-preparation), list approved services in **`context/target.json`**. The host generates internal service secrets. Engines share the audit model, reasoning effort and OMP sign-in. Keep provider credentials out of the endpoint file.

```json
{
  "endpoints": [
    {"service": "frontend", "url": "https://app.lab.example"},
    {"service": "api", "url": "https://api.lab.example"}
  ]
}
```

Before testing, arrange [independent recording](deploy/live-engines/README.md#independent-replay-evidence) on the target or in the test environment. A successful helper or engine run alone cannot prove the effect.

| Task | Command in OMP |
| --- | --- |
| Verify reviewed cases with ARTEX | `/verify-live --engine artex --from-audit` |
| Verify reviewed cases with AntiFox | `/verify-live --engine antifox --from-audit` |
| Verify reviewed cases with Strix | `/verify-live --engine strix --from-audit` |
| Replay the same eligible cases directly under the compiled scope | `/verify-live --from-audit` |
| Investigate one reviewed case | `/verify-live --engine artex --from-audit --case audit:F-001` |
| Probe only cases that need deployment evidence | `/verify-live` |
| Check HTTP availability only | `/verify-live --check` |

Use `/verify-live --engine both --from-audit` for ARTEX followed by AntiFox. Strix runs separately. The [command guide](WORKFLOWS.md#choose-a-live-command) covers narrower investigations and discovery. The availability check sends one unauthenticated GET per eligible HTTP(S) URL without redirects, inference or containers.

### How the audit reaches the engines

To include confirmed findings, specify `--from-audit` even when you name an engine. Without it, verification selects `needs_environment` findings and reviewed ThreatHunter candidates marked `environment_required` that lack a final decision. With only confirmed findings, omitting the flag can produce an empty linked report. Requesting an ineligible ID with `--case` stops intake.

**Example.** A source reviewer confirms that changing an order ID exposes another customer’s order. Select **CWE-639** in [Stake](stake/README.md#reviewed-weaknesses) to find that classification. If the finding ID is `F-001`, use the single-case command above. The label describes the weakness. Independent replay must still demonstrate the cross-account read on the approved deployment.

The controller preserves the reviewed evidence and defines what would prove each claim before testing. [Trace a decision, continue an investigation or review a blocker](WORKFLOWS.md#review-a-live-investigation).

| Controller step | Evidence passed forward |
| --- | --- |
| 1 · Select | Check the application, publication identity, baseline link and review records. Retain the source ID, run, status and any linked baseline IDs. |
| 2 · Prepare | Collect starting access, affected components, source locations, trust decisions, conditions, impact and remaining proof from the selected reports. Preserve verified dependency and reproduction references where available. |
| 3 · Investigate | All three clients put approved endpoints first. Each receives the same case IDs and reviewed summaries. Detailed proof records stay available locally. The engine chooses its tools and attack path. The adapter supplies no benchmark checklist, example payloads or scripted worker replies. |
| 4 · Review | Independently replay the claim under its stated identity, conditions and environment. Follow material gaps until the evidence resolves them or an actual restriction prevents further work. |
| 5 · Publish | Mark every case **reproduced**, **contradicted** or **unresolved**. Preserve the original source reports and write `report.md` and `results.json` under `scans/<app>/live-verifications/<run>/`. |

### Source-assisted verification on NodeGoat

In the [57-case NodeGoat comparison](deploy/live-engines/BENCHMARKS.md#owasp-nodegoat-source-audit-and-live-verification), the engines reported positive effects for **42 of 57** reviewed cases. Independent non-browser replay reproduced **17** distinct cases. A [separate browser follow-up](deploy/live-engines/BENCHMARKS.md#independent-browser-validation-of-nodegoat) reproduced the other **25** without changing the engine scores.

[Direct verification](deploy/live-engines/BENCHMARKS.md#matched-direct-verification-on-nodegoat) reproduced **45 of 57** in **21m 41s**, including all 42 IDs. The browser follow-up also demonstrated one effect in an administrator’s session where direct verification used an ordinary reader. These results describe one deployment. The [61-claim orchestration study](deploy/live-engines/BENCHMARKS.md#orchestration-qualification-on-27-december-2026) used different audit inputs and scoring.

### Engine selection and containment

| Engine | Runtime on BlackArch | What to inspect |
| --- | --- | --- |
| [ARTEX](https://github.com/BaaRai/ARTEX) 0.7.1 | Planner, private runner, sandboxed Python and Chromium workers, egress proxy and a dedicated database | Workers run without chat handoffs. Target permissions and evidence checks stay active. |
| [AntiFox](https://github.com/AntiFox-AI/antifox) 2.1.0 | Investigation service, captured traffic and a separate database | Task observations and replayed effects. The native DOCX remains in private storage. |
| [Strix](https://github.com/usestrix/strix) 1.8.1 | Unprivileged non-interactive CLI with a per-run Docker interface and a pinned sandbox | Native finding records, final report, run identity and coverage gaps. |

The supervisor verifies the audit gateway and issues temporary access to the chosen model. It runs one stack at a time and closes target access during cleanup. No default scan timer, token allocation or worker count is imposed by VulnOps. Native engine settings, explicit operator limits, model quotas and available resources still apply. The session can consume substantial quota.

**Network boundary.** Engine runs enforce approved destinations, protocols, ports and exclusions. URL paths are starting routes. Direct probes use the scoped runner with `--from-audit`, a scope file or exclusions. Other direct probes retain host network access. A status check cannot establish a vulnerability. When an effect needs rendering, an independent helper uses a fresh browser session inside the lab. Its receipt must identify the control and the measured effect. Publication never starts an automatic browser pass.

[Prepare the host](deploy/live-engines/README.md#host-preparation) · [Verification workflow](WORKFLOWS.md#live-verification-after-publication) · [Trust boundaries](ARCHITECTURE.md#live-verification-and-discovery) · [Image pins](deploy/live-engines/images.lock.json)

**Comparing engines.** Run each engine separately. Replay and publish its evidence
before starting the next one. Only the combined comparison needs all reports.
An engine's confirmation is a native verdict. The independent column shows
a measured outcome, a pending check, an unavailable check or **Not performed**.
[Compare runs under equivalent conditions](WORKFLOWS.md#comparing-independent-engine-runs).

**Critical-service risk.** ARTEX, AntiFox and Strix keep their native severity
and CVSS scores. VulnOps assigns at least **High** priority to reproduced
unauthorized privileged access or takeover of an account, session, server or
other resource. A chain needs a replay of its final effect. Reports distinguish
case outcomes from engine diagnostics such as missing coverage entries.
Each verification report retains the source severity for every case,
even when no engine reports it. [Case reconciliation](WORKFLOWS.md#case-reconciliation)
explains what prevented a decision and which safe test or prerequisite comes next.

## Live discovery

Use `/scan-live` for independent discovery on approved endpoints. AntiFox is the default. Select another engine with `/scan-live --engine strix` or `/scan-live --engine artex`. No source audit is required. For a blind trial, use `/scan-live --blind --engine strix`, neutral service names and authorization-only context. This omits source inventory and prior audit links. A later source audit can use the resulting leads.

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

Across the three engines, independent replay supported **122 of 155** eligible effects on [WebGoat](deploy/live-engines/BENCHMARKS.md#owasp-webgoat-20265) and **20 of 29** on [Juice Shop](deploy/live-engines/BENCHMARKS.md#owasp-juice-shop-2050). Nine Juice Shop effects required guided checks. In a separate [blind API trial](deploy/live-engines/BENCHMARKS.md#vampi-blind-api-discovery), each engine covered the same **five of six** VAmPI effects. These counts exclude later guided checks. They measure distinct effects on training applications and cannot establish production recall.

[Full results, replay matrix, token use and limitations](deploy/live-engines/BENCHMARKS.md) · [Discovery workflow](WORKFLOWS.md#live-discovery) · [Cancel a run](deploy/live-engines/README.md#cancel-a-run) · [Recover interrupted work](deploy/live-engines/README.md#recovery-after-interrupted-work)

## Production remediation

Run `./remediate.sh <source-run>` with the completed ordinary or Advantage run directory. A completed assessment alone does not authorize automated patching. The launcher checks ownership, revision and source fingerprint.

| Step | What it does |
|---|---|
| **Admission and planning** | Stop if the source lacks exact authorization or the audit spans multiple repositories. Assign multi-repository fixes to their owners for manual work. Plan each finding separately after admission. |
| **Production patch work** | Prepare the proposed production change in a disposable copy of the authorized source. |
| **Safety and applicability checks** | Check paths, secrets, whitespace and patch applicability against the authorized base with `git apply --check`. |
| **Remediation outcome** | A `patch_ready` item contains a patch that passed the publication checks. A `manual_required` item explains why an admitted finding needs engineering work. Applying a patch and running functional or regression tests are separate engineering actions. |

```mermaid
---
config:
  htmlLabels: false
  themeCSS: |
    .edgeLabel rect { fill: #e4e4e7 !important; opacity: 1 !important; }
    .edgeLabel text, .edgeLabel tspan { fill: #18181b !important; }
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
    accDescr: Admission requires one repository and exact-source authority. A rejected request stops. An admitted item can produce a checked patch or require manual work.
    R0["`**Request remediation**
Completed ordinary or Advantage audit`"]
    R1["`**Admission and planning**
One repository and exact-source authority`"]
    R2["`**Production patch work**
Changes in disposable source copies`"]
    R3["`**Safety and applicability checks**
Patch hygiene and git apply --check`"]
    READY["`**Patch ready**
Patch and applicability receipt`"]
    STOP["`**Stop before patching**
Resolve source or ownership mismatch`"]
    MANUAL["`**Manual work required**
Record why no patch is available`"]
    R4["`**Remediation outcome**
Checked patches and manual items`"]

    R0 --> R1
    R1 -->|Admission failed| STOP
    R1 -->|Eligible item| R2 --> R3
    R1 -->|Admitted, manual only| MANUAL
    R3 -->|Checks pass| READY --> R4
    R3 -->|Retries exhausted| MANUAL --> R4

    classDef stage fill:#18181b,stroke:#71717a,color:#fff
    classDef output fill:#18181b,stroke:#ff1d58,color:#fff
    class R0,R1,R2,R3,READY,MANUAL stage
    class R4,STOP output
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
    .edgeLabel rect { fill: #e4e4e7 !important; opacity: 1 !important; }
    .edgeLabel text, .edgeLabel tspan { fill: #18181b !important; }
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
Checked patches and manual items`"]
    W["`**VulnOps @stake**
Attack, code and repair maps`"]

    D["`**Live discovery**
Approved services and independent replay`"]
    D -. "Review leads in next audit" .-> O
    O -. "Request + current source" .-> A
    O --> PUB
    A --> PUB
    PUB -. "Verify with --from-audit" .-> L
    PUB -. "Request patches" .-> M
    PUB -->|"Open admitted reports"| W

    classDef stage fill:#18181b,stroke:#71717a,color:#fff
    classDef output fill:#18181b,stroke:#ff1d58,color:#fff
    class O,A,D stage
    class PUB,L,M,W output
```
