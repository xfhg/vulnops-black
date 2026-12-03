<p align="center">
  <img src="assets/logo.svg" alt="VulnOps logo" width="240">
</p>

# VulnOps V5.X.BlackArchLinux

VulnOps is an AI-driven Red Team platform that audits application source and independently reviews its findings. Each report shows the attacker’s starting access, the conditions required, the potential impact, and the code or control changes that break the attack path.

| Workflow | Use it for | Entry point |
|---|---|---|
| [Ordinary audit](#ordinary-red-team-audit) | Assess an application or resume unfinished work | `./run.sh` |
| [Advantage](#advantage-audit) | Investigate further using a completed audit as intelligence | `./advantage.sh` |
| [Live verification](#live-verification) | Test environment-dependent audit and Advantage findings across the target lab's services | `/verify-live` in OMP. [Setup and examples](WORKFLOWS.md#live-verification-after-publication) |
| [Remediation](#production-remediation) | Generate production patches in a separate execution | `./remediate.sh` |
| [VulnOps @stake](#vulnops-stake) | Explore completed reports, code references and repair instructions | [Viewer guide](stake/README.md) |

[Master Red Team workflow](#master-workflow)

## Checkout prerequisites

Use macOS ARM64 or Linux AMD64 with Bash, Git, curl and Python 3.11+. On first install, copy `config.toml.example` to `config.toml`. Keep your existing configuration on updates.

- **Tools and data.** `scripts/install-tools.sh` installs the pinned tools. Versions and checksums are in `config/offline-pack.<platform>.lock.json`. `scripts/fetch-osv-db.sh` provisions the local advisory database.
- **Configuration and login.** `scripts/bootstrap-omp.sh` configures the checkout. Use `./run.sh login` for provider sign-in and `scripts/validate-config.sh` to check readiness.

<details>
<summary>Advisory database maintenance</summary>

The fetch verifies the local advisory databases against `config/osv-snapshot.lock.json`. To refresh all 12 ecosystems, use `scripts/fetch-osv-db.sh --refresh-lock <snapshot-id>`. Review and commit the updated lock before packaging. [Snapshot maintenance](offline.md#1-build-on-the-connected-host)

</details>

- **Logging.** After host setup, audits submit controller and worker lifecycle metadata through a nonblocking local FIFO. The collector streams it to S3 by default. [Host setup](offline.md#workflow-logging)
- **Artifact format.** VulnOps V5 uses [schema 2.0](schemas/v2/).
- **License.** [FSL-1.1-ALv2](LICENSE) © 2026 xfhg. Each version receives an additional Apache 2.0 license two years after release.

## Ordinary Red Team audit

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

Advantage requires a completed ordinary audit as its baseline.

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
    accDescr: An explicit request selects environment-dependent cases. Eligible cases receive lab outcomes. Zero eligible cases produce an empty linked report.
    L0["`**Request live verification**
Select completed assessments`"]
    L1["`**Final Verification findings**
Ordinary or linked Advantage`"]
    L2["`**Ordinary ThreatHunter cases**
Source-reviewed and still undecided`"]
    Q{"`**Any eligible cases?**`"}
    LAB["`**Live red-team verification**
Controlled lab services`"]
    OUTCOME["`**Case outcome**
Reproduced · Contradicted · Unresolved`"]
    EMPTY["`**Empty follow-up**
Zero eligible cases`"]
    REPORT["`**Linked report**
report.md and results.json`"]

    L0 --> L1 & L2
    L1 --> Q
    L2 --> Q
    Q -->|Yes| LAB --> OUTCOME --> REPORT
    Q -->|No| EMPTY --> REPORT

    classDef stage fill:#18181b,stroke:#71717a,color:#fff
    classDef output fill:#18181b,stroke:#ff1d58,color:#fff
    class L0,L1,L2,Q,LAB,OUTCOME,EMPTY stage
    class REPORT output
```

Live verification accepts two kinds of cases after publication.

- A finding from an ordinary audit or linked non-actions Advantage assessment with the verdict `needs_environment`.
- A source-reviewed ordinary ThreatHunter case marked `environment_required` and still undecided by Final Verification.

A decisive result records the responding service’s URL or socket peer. [Report location](WORKFLOWS.md#live-verification-after-publication)

## Production remediation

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

- **Admission.** Automated patch work requires an accepted finding, one repository and verified authority for the exact source revision. For multi-repository assessments, assign each fix to its owning repository.
- **`patch_ready`.** The patch passed path, secret, whitespace and applicability checks. Applying it and running functional or regression tests are separate engineering actions.
- **`manual_required`.** The item identifies missing prerequisites or engineering work. Missing source authority can also stop the execution at admission. [Remediation rules](ARCHITECTURE.md#remediation)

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
    accDescr: The ordinary audit publishes the baseline for optional Advantage work. Published assessments supply eligible cases for live verification, authorized findings for remediation and evidence for the @stake viewer.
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

    O -. "Request + current source" .-> A
    O --> PUB
    A --> PUB
    PUB -. "Verify eligible cases" .-> L
    PUB -. "Request patches" .-> M
    PUB -->|"Open admitted reports"| W

    classDef stage fill:#18181b,stroke:#71717a,color:#fff
    classDef output fill:#18181b,stroke:#ff1d58,color:#fff
    class O,A stage
    class PUB,L,M,W output
```
