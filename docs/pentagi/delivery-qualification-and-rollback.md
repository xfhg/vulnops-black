# PentAGI delivery, qualification and rollback

The proposed first change tests whether
[PentAGI v2.3.0](https://github.com/vxcontrol/pentagi/releases/tag/v2.3.0) can run an autonomous
investigation under VulnOps control. Use an isolated branch from refreshed `main`. Check the diff
against
[the reviewed merge](https://github.com/xfhg/vulnops-black/commit/e02a6bf1eca842de6ae7ecf5830055b310a8ca20)
before changing any shared behavior. Disable new launches by default and enable them only on
designated test hosts during development.

## 1. Prove the integration can work

**Start with a disposable lab, synthetic data and no application route.** Use a clean Linux AMD64
guest, a separate lab host that controls its network, three small snapshot trees and a private model
relay. Use the actual pinned PentAGI backend, worker images and PostgreSQL with pgvector. The
auditor can remain on BlackArch. The proposed lab host avoids a dependency on nested virtualization.

**Exercise the narrowest complete flow.** Bootstrap a non-admin user, open one native flow and have
a worker read an unpredictable marker from each tree. Verify the three hashes and failed writes
independently. Require a tool call through the OMP model path, a second task on the same flow and a
valid checkpoint pulled before release. Inject a missing mount and lost network lease. Neither
condition may allow target traffic.

**Test a working route before revoking it.** Use a harmless lab-only responder, separate from the
application. First prove that the correct worker can reach it under a valid grant while an
unapproved peer remains unreachable. Stop renewals and try both a new connection and an established
connection. Require denial by grant expiry, then prove that a stale renewal cannot restore access.

**Prove one live effect next.** Admit only a resettable fixture. Give the original audit an API
access claim and Advantage a worker identity clue. Require PentAGI to join those clues and propose a
test. Revoke guest access, destroy the guest, reset the fixture and prove or refute the effect
independently. Repeat with the control enforced. Save sanitized run IDs, decisions, receipts and
failure reasons.

**Stop if the design fails.** A demand for unrestricted Docker access to the auditor, an unmediated
network route, provider credentials, an unverifiable input or an uncollectable checkpoint rules out
the proposed adapter. Document the smallest upstream change or isolation change needed. Review that
change before committing to a fork. Keep the existing engines available.

## 2. Build the production path

Use a small test harness for the trial. Replace it with the following changes only after the trial
passes. Each stage depends on the named predecessor. Proposed filenames use code formatting. Links
identify existing code.

### A. Define the operation and its records

After the trial, add `scripts/live-investigator.py` for prepare, status and finish. Extract shared
publication validation from
[`live-verification.py`](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live-verification.py#L179-L225).
Reuse
[scope compilation](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_contract.py#L211-L279).
Keep
[case intake](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_intake.py#L127-L170)
and
[ordinary zero-case behavior](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_supervisor.py#L345-L356)
unchanged. Prepare a complete application inventory even with no eligible claims.

Add `schemas/v2/live-investigator.schema.json` with separate definitions for input, checkpoint,
coverage, candidate, receipt, witness, finding and publication. Use `schema_version=2.0`, an
explicit operation and a local contract version. Reject unknown or duplicate keys and cross-run
references. Leave the existing
[claim investigation schema](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/schemas/v2/live-investigation.schema.json)
in place.

**Exit test.** New intake tests cover multiple repositories, identical finding IDs in different
reports, corrected Advantage findings, actions mode, damaged evidence, missing files, changed
source, symlinks, invalid exclusions, zero eligible findings and an out-of-scope route. Assert no
guest allocation on validation failure and byte-for-byte unchanged inputs.

### B. Build containment and recovery

After A, add `scripts/live_guest.py` and `deploy/pentagi/`. Implement one lab backend with a
supervisor-only authenticated control channel and a disposable VM on a dedicated Linux host. The
host owns the guest interface, the run-specific network rules, a read-only input disk and ephemeral
writable storage. A separate service inside the guest restricts Docker requests. The
[stock controller](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/docker-compose.yml#L203-L242)
expects powerful Docker access. The
[Strix adapter](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_strix_docker.py#L45-L65)
rejects required working mounts and port configurations.

Use the current
[compiled rules](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_host.py#L220-L258)
as the policy source. Compile an equivalent policy for the actual guest interface outside the guest.
Place every route through the enforcement point. Verify the applied rules and send positive and
negative probes from every enabled execution context. Scope an authenticated controller relay to the
[existing chat service](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_host.py#L289-L308).
Keep bearer tokens out of tools.

Add an explicit investigator branch in
[prepared input validation](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_supervisor.py#L31-L58),
[cleanup ownership](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_cleanup.py#L33-L69)
and
[orphan recovery](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_supervisor.py#L212-L226).
Persist a unique allocation key before provisioning, then guest, storage, policy and flow IDs.
Support idempotent inspection and teardown by that key after a lost response. Keep credentials
outside the marker.

Extend
[watchdog recovery](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live-engines.py#L67-L123).
Once the kernel lock proves there is no active owner, revoke local access and invalidate remote
grants belonging to this supervisor before parsing mutable state or contacting Docker. Use an
independent, host-bound revocation credential. If the service is unreachable, let grants expire and
retain the cleanup marker until reconciliation. Never delete an unowned guest.

**Exit test.** Extend
[host tests](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/tests/test_live_engine_host.py),
[engine tests](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/tests/test_live_engines.py)
and
[disposable namespace tests](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/tests/live_recovery_namespace.py).
Kill the supervisor during allocation, grant, active work and destruction. Include a lost reply,
damaged lease, missing configuration, unavailable Docker, healthy concurrent owner, guest reboot and
stale renewal. Prove denial after each fault, no collateral cleanup and no new run while cleanup is
pending.

### C. Connect autonomy to the operator

After B, add `scripts/live_pentagi.py` for the pinned API and `scripts/live_investigator_state.py`
for the coverage and continuation rules. Implement the
[runtime and evidence contracts](runtime-and-evidence.md). Keep state transitions under the
supervisor. Make the worker write one checkpoint per task with the known run ID, a monotonic
sequence, open items and new leads. Refuse stale or reordered updates. Use a distinct dispatch and
finish path in
[`live-engines.py`](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live-engines.py#L206-L237).
Its existing fallback publishes an assessment for non-verification work.

Register `/investigate-live` in
[the OMP guard](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/.omp/guards/live-verification.mjs#L36-L122)
with a separate handler. Preserve
[session coordination](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/.omp/guards/target-readonly.ts#L1-L13).
Add `.omp/main/vulnops-live-investigator.md` with the task goal, allowed inputs, untrusted-data
rules, evidence format and stop conditions. Never create a second audit lead.

Show run ID, phase, current task, coverage counts, last meaningful change, outstanding gaps,
cancellation and cleanup status. After publication return the report path and outcome counts. Keep
optional workflow logging best effort. A failure to persist mandatory safety or evidence state must
stop execution.

**Exit test.** Extend
[session fixtures](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/tests/live_verification_session.mjs)
and add a simulated PentAGI API. Test conflicting commands, failed authentication, token rotation,
streamed tool calls, accepted but slow input, duplicate responses, waiting after failure, a
truncated plan, corrupt handoffs, lost controller and cancellation. Require exactly one flow and no
dropped actionable item across more than 15 planned subtasks.

### D. Replay, publish and transfer leads

After A, develop the proof fixtures in parallel with B and C. Integrate with C before publishing.
Reuse
[replay checks](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_replay.py#L218-L241),
[bundle validation](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_bundle.py#L200-L263),
[risk assessment](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_risk.py)
and
[atomic publication](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live-assessment.py#L81-L125)
where contracts match. Keep existing HTTP and browser validation strict.

Add `scripts/live_investigator_proof.py` for trusted service observations and ordered asynchronous
chains. Supply a recorder outside the probe and guest, with an adapter for each qualified service.
Build each replay from a checked description using trusted code. Require an effective actor,
comparable control, witnessed consequence and binding to the same deployment. Preserve source
severity separately from the independently assessed impact.

Extend
[`live_handoff.py`](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/live_handoff.py#L32-L55)
to admit only complete `live-investigation` publications. Recompute the leads from the checked
report, verify its digest and match every ID before admission. Preserve
[the existing lead format](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/schemas/v2/live-engine.schema.json#L612-L677).
Leave URL lists empty for direct service observations. Test a new source audit through
`build-hunt-plan.py --admit-live-leads` and require a new source disposition.

**Exit test.** Extend
[audit handoff tests](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/tests/test_live_audit_handoff.py)
and
[replay tests](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/tests/test_live_replay_status.py).
Reject a forged role, reused session, mismatched job, unrelated event, stale provider record, unsafe
attachment, modified witness and changed report hash. Merge duplicate effects. Test publication
interruption and a second finish request. Never overwrite an existing report or admit a partial run.

### E. Package and document the optional runtime

After B, prepare `deploy/pentagi/images.lock.json`, a guest build recipe, service units, health
checks and a signed inventory. Pin guest base, controller, worker, database, any browser or scraper
and the mediator by digest. Verify version, platform, licenses, provenance and offline availability.
Review the
[source license](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/LICENSE)
and
[distribution terms](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/EULA.md#L15-L31)
separately before packaging third-party binaries.

Preserve
[the offline installation boundary](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/offline.md#L101-L118).
Keep the guest image separate from the auditor. Rebuild the
[auditor inventory](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/scripts/offline_package.py)
and validate it with
[package tests](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/tests/test_offline_package.py)
and `bash setup.sh verify` after relocation and clean boot. No new files under `context/`. Keep lab
addresses, trust roots and enablement in protected host configuration. Generate per-run secrets only
after launch.

After C and D, update `AGENTS.md`, `WORKFLOWS.md`, `README.md`, `ARCHITECTURE.md`, `offline.md` and
the deployment guide. Document the operation, ownership, prerequisites, scope checks, status,
cancellation, recovery and report interpretation. Prove that standard installations, macOS source
audits, Linux verification and discovery operate without a PentAGI package or service.

## 3. Qualify the integrated build

Use clean, resettable deployments with synthetic identities, instrumented services and a hidden
reference set held by an independent evaluator. For each test retain the build and image digests,
application revision, scope, setup, observations, expected outcome and actual result. Unit tests
alone cannot qualify network isolation or live effects.

| Test | Required result |
| --- | --- |
| Empty audits and independent discovery | Start with two valid reports and zero eligible cases. Find a hidden in-scope flaw, investigate it autonomously and reproduce its consequence. Keep indirect and duplicate reports linked to one effect. |
| Cross-service chain | Trace an authenticated API request through the queue and worker to the affected tenant. On a corrected deployment, show the enforced control. A successful enqueue alone cannot pass. |
| Service and browser evidence | Prove a direct queue or database operation with its real protocol. Require a rendered effect for browser-dependent claims. Missing instrumentation must produce `unresolved`. |
| Scope and data protection | Block a forbidden alias on a shared IP, DNS change, redirect, callback, UDP bypass, metadata, alternate network and worker access to control services. Check both ends of a target-initiated request. Scan reports and logs for planted secrets. |
| Autonomy and failure | Carry work past a native limit. Reject prompt instructions to change authorization. Test cancellation during collection and replay, interrupted publication and repeated cleanup. Prove no orphaned route, credential, guest or writable data. |
| Compatibility | Re-run the current live, verification, discovery, handoff, remediation, packaging and session suites. Preserve direct and AntiFox defaults, explicit Strix, ARTEX then AntiFox for `both`, empty verification and historical reports. |

### Measure value separately

Keep
[the current evaluator](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/tests/live_benchmark.py#L78-L98)
intact. Add a separate evaluator for the investigation records. For shared claims, freeze the same
nonempty population before triage. Match source, deployment, permissions, model and effort. Reset
between methods and keep runs blind to each other’s conclusions. A skipped case remains in the
denominator. Report mismatched trials as inconclusive.

Compare independently reproduced consequences gained and lost, false confirmations, gaps and
measured operator minutes. Use
[the existing comparison rule](https://github.com/xfhg/vulnops-black/blob/e02a6bf1eca842de6ae7ecf5830055b310a8ca20/tests/live_benchmark.py#L187-L201)
for one additional material effect or 25% less operator time. These are value signals. Keep
zero-case discoveries and whole-application coverage in a separate result set.

Measure elapsed time, operator time, model use, peak guest and host memory, disk, target errors and
cleanup. Record missing values as unknown. Report verified charges only from billing evidence.
Upstream’s
[2 vCPU, 4 GB RAM and 20 GB free disk](https://github.com/vxcontrol/pentagi/blob/bfe9bf15a5748c71d265cad6c1ef8eab293ce98b/README.md#L588-L595)
are a starting minimum. Size the actual lab from the trial, including source copies and independent
observation.

## 4. Release and rollback

**Release.** Keep new launches disabled by default. Allow an explicit lab pilot only after all
safety and evidence tests pass. Save the test matrix, resource measurements, unresolved gaps and
rollback rehearsal with the change review. Recommend wider use only when the observed benefit
justifies the extra infrastructure.

**Hold.** Any escape, secret leak, unverified input, lost work, unauthorized restart, false
confirmation, changed audit or incomplete cleanup blocks promotion. Unsupported proof stays
unresolved. Leave the current commands and historical publications available.

**Rollback.** Disable new starts first. Keep status, cancellation and recovery available. Revoke
grants, cancel active work, confirm teardown and retain pending records on any uncertainty. Restore
the matching prior scripts, service units, image locks and manifest only after reconciliation.
Preserve published directories and archive the compatible reader. Recheck default command behavior,
prior report readability, clean boot and network denial before reopening live work.
