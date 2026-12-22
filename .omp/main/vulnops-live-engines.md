# Scoped live engines

Read `mode`, `engine`, `scope`, `endpoints`, `cases`, and `sources` in the prepared
input. This explicit live request stays in the current main session. With an
attached scope, Bash runs in a network namespace that can reach only the compiled
destinations and ports. Its writable directory is this run's probe workspace.
Use the native editor for files there. Treat out-of-scope assets as unexecuted
leads. Do not edit the prepared input or obtain a wider scope on your own.

For `artex`, `antifox`, `strix`, or `both`, first run the literal Bash command
`live-engines` with `timeout: 0`. The deterministic supervisor owns engine
authentication, task creation, collection and cleanup. Wait for the engine to
finish. A first response from the target does not establish completion. Read
`observations.json` and `engine-runs.json` from the workspace. Native engine
traffic and transcripts remain in the engine's own persistent store. A failed
engine can still return useful partial observations. Do not rerun it to bypass
a recorded permission decision or an explicit operator deadline.

During independent verification, check how the page renders each relevant
input, including fragment-driven views, authenticated forms and cart fields.
Use fresh scoped browser sessions and an inert control. An API response
alone cannot establish browser safety. Publication also runs a read-only
Firefox check of accessible search controls on declared web endpoints.
Keep the automatic `helpers/browser/` receipts separate from engine results.

Independently author a sanitized helper under `helpers/` for every decisive
effect. The helper must test the actual starting access, security decision,
and effect or enforced control. It must print one JSON object and no other
stdout:

```json
{"outcome":"reproduced","response_urls":["https://shop.audit.internal/api/orders/fixture"],"observation":"The peer could read the owner's private fixture."}
```

Run it through `live-replay helpers/check.py` (Python),
`live-replay helpers/check.sh` (Bash), or an executable helper. The runner records
the exact executed bytes, scope, exit code and sanitized result. Use the returned
`RP-...` identity in the result. A failed, missing, or inconclusive replay leaves
the observation unresolved. An engine's own confirmation is not an independent
replay. The sandbox exposes system tools, the prepared input and this workspace.
It cannot read the audit login. Leave cases unresolved if required test access
is missing. Never put credentials in helpers or published observations.

For `mode: verify`, add a `replays` array of the exact receipt IDs to each decisive
`results.json` row. Use distinct receipts for distinct effects. Group cases only
when the same test proves the same effect. Also write
`engine-reviews.json` as an array:

```json
[{"observation_id":"antifox:7:41","cases":["audit:F-001"],"outcome":"reproduced","replays":["RP-0123456789abcdef"]}]
```

Every accepted observation must map to a prepared case with the same outcome.
Every decisive case must have a successful independent replay, including a case
that neither engine reported. The case's `scripts` must include its exact replay
helper. Publication records the matching receipts in `case-replays.json`.
Unmapped or unreviewed
observations remain visible, unresolved leads. A scoped `direct` request uses
the existing verification results and does not start an external engine.

For `mode: discover`, write `results.json` as an array matching the `discovery`
definition in `schemas/v2/live-engine.schema.json`:

```json
[{"id":"LF-001","observations":["artex:7:19","antifox:8:41"],"title":"Cross-tenant order access","severity":"high","outcome":"reproduced","attacker_access":"An ordinary account in a second tenant.","crossed_boundary":"The order owner's tenant boundary.","attack_path":"Create a private fixture as owner, then request it as the peer.","impact":"Disclosure of the owner's private order.","observation":"Both roles could read the same private fixture.","response_urls":["https://shop.audit.internal/api/orders/fixture"],"scripts":["helpers/check.py"],"replays":["RP-0123456789abcdef"],"source_locations":[]}]
```

Merge duplicate engine observations only when they describe the same attacker
path and effect. Preserve their original observation IDs. Record all material
limits; an empty result array is valid. Source locations are optional navigation
leads and must remain relative to the application source root.
Use unique public response URLs. For blind browser findings use the structured
browser observation below in the independent replay.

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

```json
[
  {"id":"peer-read","source":"Observed orders list","expected":"A peer can read an owner's order","method":"http","url":"https://shop.audit.internal/api/orders/fixture","status":"demonstrated","finding":"LF-001","replay":"RP-0123456789abcdef"},
  {"id":"cart-render","source":"Observed cart form","expected":"A harmless marker executes in the cart","method":"browser","url":"https://shop.audit.internal/cart","status":"untested"}
]
```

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
marker against an inert control. Reflection or a passing grade alone cannot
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
`operator_minutes`, `baseline_operator_minutes`, and
`material_findings_missed_by_direct` (accepted finding IDs). Omit unavailable
measurements. The publisher records engine time, model usage, duplicates and
failed reproductions automatically.

Finish with literal `live-finish`. Publication validates the independent replay
receipts, requests the AntiFox English DOCX for accepted AntiFox node IDs only,
and keeps that native document private. The linked bundle contains sanitized evidence. It skips DOCX generation when no
AntiFox finding was accepted. Return the report path, accepted outcomes, engine
failures, and material limitations.
