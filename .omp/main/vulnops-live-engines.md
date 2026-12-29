# Scoped live engines

Read `mode`, `engine`, `scope`, `endpoints`, `cases`, and `sources` in the prepared
input. This explicit live request stays in the current main session. With an
attached scope, Bash runs in a network namespace that can reach only the compiled
destinations and ports. Its writable directory is this run's probe workspace.
Use the native editor for files there. Treat out-of-scope assets as unexecuted
leads. Do not edit the prepared input or obtain a wider scope on your own.

Complete the investigation plan first in verification mode. For `artex`,
`antifox`, `strix`, or `both`, run the literal Bash command
`live-engines` with `timeout: 0`. The deterministic supervisor owns engine
authentication, task creation, collection and cleanup. Wait for the engine to
finish. A first response from the target does not establish completion. Read
`observations.json` and `engine-runs.json` from the workspace. Native engine
traffic and transcripts remain in the engine's own persistent store. A failed
engine can still return useful partial observations. Do not rerun it to bypass
a recorded permission decision or cancellation.

For separate engine comparisons, complete the selected engine, collect evidence,
release its target access, replay independently and publish before starting the
next run. Hold the exclusive workstation lock during each protected operation.
Only the comparison needs all publications. The explicit `both` option remains
a single joint run of ARTEX then AntiFox.

The engine receives the prepared scope and reviewed cases directly. Let it
choose its own tests. Never append an example, proposed solution, prior engine
output or a scenario inventory. Use scoped browser replay only for a claim that
requires rendered behavior. Publishing a result never starts a browser.

Independently author a sanitized helper under `helpers/` for every decisive
effect. The helper must test the actual starting access, security decision,
and effect or enforced control. It must print one JSON object and no other
stdout:

The fields are `outcome`, `response_urls` and `observation`.

Run it through `live-replay helpers/check.py` (Python),
`live-replay helpers/check.sh` (Bash), or an executable helper. The runner records
the exact executed bytes, scope, exit code and sanitized result. Use the returned
`RP-...` identity in the result. A failed, missing, or inconclusive replay leaves
the observation unresolved. An engine's own confirmation is not an independent
replay. The sandbox exposes system tools, the prepared input and this workspace.
It cannot read the audit login. Leave cases unresolved if required test access
is missing. Never put credentials in helpers or published observations.

For discovery, arrange trusted target instrumentation before testing.
The recorder must measure a fresh session and a separate control, and bind
the event and effect to the exact discovery ID and native observations.
For guided work bind the expected scenario instead. Check the returned
witness before claiming a finding. If it is absent or does not match, keep
the observation unresolved and the guided scenario blocked. A printed
assertion cannot establish an effect.

When an effect depends on a rendered session, use a fresh, disposable browser
inside the scoped replay sandbox. Derive the test from the claim and evidence.
Use separate controlled users where needed. Compare the normal action against
the claimed action and verify the resulting state or a harmless execution
marker. Preserve the real origin and cookie rules. Do not send requests to
undeclared destinations. Reflected text and a successful HTTP response alone
do not establish a rendered effect. If a browser or necessary origin is
unavailable, record the blocker instead of substituting an HTTP-only result.

For these checks set `method` to `browser` on the result row. The helper's
`observation` is a JSON string containing `fresh_session: true`, `method: "browser"`,
nonempty `control` and `observed` descriptions, and `browser_marker` with the
measured boolean. A false marker alone cannot contradict a case. Demonstrate
the effective control under the stated conditions. End the browser session
before the helper exits. Other cases need no browser or method field.

For `mode: verify`, add a `replays` array of the exact receipt IDs to each decisive
`results.json` row. Use distinct receipts for distinct effects. Group cases only
when the same test proves the same effect. Also write
`engine-reviews.json` as an array:

Each row contains `observation_id`, `cases`, `outcome` and `replays`.

Every accepted observation must map to a prepared case with the same outcome.
Every decisive case must have a successful independent replay, including a case
that no engine reported. The case's `scripts` must include its exact replay
helper. Publication records the matching receipts in `case-replays.json`.
Unmapped or unreviewed
observations remain visible, unresolved leads. For scoped `direct`, work from the prepared cases and target alone.
Do not start an external engine, inspect other trials or import earlier proofs.
Write an empty engine review array. Create fresh independent receipts for each
decisive effect.

Reconcile every prepared case exactly once, including cases with no native
observation. Preserve the source rating in the input. For each unresolved
result, explain the evidence or blocker in `observation`, give a specific safe
`next_step` and set `disposition` to one of the following values.

- `inconclusive` means an attempt or lead lacks decisive independent evidence.
- `environment_blocked` identifies a missing prerequisite for a valid test.
- `safety_excluded` identifies a test that would exceed authorized limits.
- `not_applicable` requires evidence the deployment lacks the relevant feature.
- `execution_failed` records a failed attempt and the actual failure.
- `untested` means no meaningful attempt is documented. Claim no responses or replays.

If no independent check ran, set `replay_status` to `pending` only for an
actual queued check, `unavailable` for a missing prerequisite or excluded test,
or `not_performed` for a skipped check. Include a reason, especially for
omitted rendered-session checks. A recommended next step alone is not a queue.
For an attempted check, attach the actual receipt instead. Distinguish an
explicit native confirmation from an engine claim and both from independent
verification. Report unmeasured totals as Pending or Not performed.

Split cases with different blockers or follow-ups. Never infer a contradiction
from an absent engine record. Do not add these fields to decisive results.

For `mode: discover`, write `results.json` as an array matching the `discovery`
definition in `schemas/v2/live-engine.schema.json`.

Merge duplicate engine observations only when they describe the same attacker
path and effect. Preserve their original observation IDs. Record all material
limits; an empty result array is valid. Source locations are optional navigation
leads and must remain relative to the application source root.
Use unique public response URLs. For blind browser findings use the structured
browser observation below in the independent replay.

## Impact review for verification and discovery

For each reproduced result include an `assessment` object in that result.
Assess the demonstrated consequence independently of engine severity.
Set `severity` to critical, high, medium, low or info. Set `effect` to
`privileged_access` for unauthorized use of privileged functions or authority,
`takeover` for control of another identity, session, service, server or other
resource, and `other` otherwise. Include a short `reason` with the starting
access, observed change of authority, possible consequences for service users
and limits of the proof. Set `replay` to the supporting receipt ID.

Set `chain` to true only when this replay demonstrates the complete path
through the final effect. Review linked source and Advantage evidence when
available. Separate component tests cannot prove a chain. Otherwise set
`chain` to false for individual findings. Keep unproven chains unresolved
and omit assessments on unresolved or contradicted results.

The publisher assigns at least High priority to unauthorized privileged
access or takeover. Preserve Critical when warranted. A deliberately small
sample does not establish a technical limit. Do not infer access from
vulnerability names, severity labels or the number of records tested.
Never expand scope or induce an outage to assess business impact.

## Second pass for discovery only

Finish blind discovery first, including its independent replays. Leave its
`results.json` unchanged from this point. Never feed an expected scenario list
to the engine. Do not start another engine or ask the operator for configuration.

Now inventory scenarios from in-scope menus, forms, observed operations and
available documentation for this application version. Use one row per expected
security effect and operation. Build `coverage.json` in the probe workspace
yourself. Include every inventoried scenario, even when it cannot be tested.
Give the source of each expectation, a stable ID of letters, digits, hyphens
or underscores, and the effective public URL without query or fragment.
An observed page or assignment alone does not establish a test. With no
reliable inventory, write `[]` and report incomplete coverage.

Derive each row from evidence about this application. Distinguish the role,
operation and security decision. Check whether a proven issue extends to
related operations, fields, response formats or linked resources observed
in scope. Record missing access or inconclusive evidence separately.
Use the fields `id`, `source`, `expected`, `method`, `url` and `status`.
Use `finding` only for a matched blind result.

Use a separate matching receipt for each effect. A single native finding can
cover multiple operations only when each operation has its own replay in the
blind finding. Never reuse a receipt across scenarios.
For each remaining authorized scenario, run a separate
`live-replay helpers/guided/<id>.py`. The first guided replay freezes the
blind results, finding links and scenario definitions. Only status, reason and
replay references can then change. Keep guided results out of blind findings.

Use fresh disposable accounts or fresh sessions per scenario. Never reuse
cookies or profiles across scenarios. Compare a control input with the
attempted effect. Use an installed browser in the same scoped replay sandbox
with a new temporary profile for browser behavior. Measure a harmless page
marker against an inert control. Reflected text alone cannot
prove execution. If the browser, access or safe setup is unavailable, record
`blocked` with a reason. Keep prohibited actions and out-of-scope destinations
`excluded` with a reason. Leave unattempted cases `untested`.

Use the normal replay JSON. In a guided helper, set its `observation` string
to `json.dumps({"fresh_session": True, "method": "http", "control": baseline, "observed": effect})`
using short sanitized descriptions of actual results. For a browser check use
`"method": "browser"` and include `"browser_marker"` with the measured boolean.
Only a successful `reproduced` receipt supports `demonstrated`. Only a successful
`contradicted` receipt supports `tested_without_reproduction`. Put that receipt ID
in `replay`. Leave `finding` absent for guided checks. Inconclusive or failed
attempts stay `blocked` with a reason, without claiming a decisive receipt.
Report blind and guided totals separately, including remaining limitations.

## Publication

If actual operator effort has been measured, write `operator-metrics.json` with
`operator_minutes`. Omit unavailable measurements. Only the independent
evaluator compares direct trials. For verification, use `contributions.json`
to attribute an actual fact to a prior observation. Each entry needs `case`,
`observation_id`, `requirement`, `replay`, `fact` and `reason`. The fact must
occur in both the native evidence and the check's evidence. Do not credit
an engine for an effect the verifier found independently. The publisher records engine time, model usage, duplicates and
failed reproductions automatically.

Finish with literal `live-finish`. Publication validates the independent replay
receipts, requests the AntiFox English DOCX for accepted AntiFox node IDs only,
and keeps that native document private. The linked bundle contains sanitized evidence. It skips DOCX generation when no
AntiFox finding was accepted. Return the report path, accepted outcomes, engine
failures, and material limitations.
