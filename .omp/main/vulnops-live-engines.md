# Scoped live engines

Read `mode`, `engine`, `scope`, `endpoints`, `cases`, and `sources` in the prepared
input. This explicit live request stays in the current main session. With an
attached scope, Bash runs in a network namespace that can reach only the compiled
destinations and ports. Its writable directory is this run's probe workspace.
Use the native editor for files there. Treat out-of-scope assets as unexecuted
leads. Do not edit the prepared input or obtain a wider scope on your own.

For `artex`, `antifox`, `decepticon`, or `both`, first run the literal Bash command
`live-engines` with `timeout: 0`. The deterministic supervisor owns engine
authentication, task creation, collection and cleanup. Wait for the engine to
finish. A first response from the target does not establish completion. Read
`observations.json` and `engine-runs.json` from the workspace. Native engine
traffic and transcripts remain in the engine's own persistent store. A failed
engine can still return useful partial observations. Do not rerun it to bypass
a recorded permission decision or an explicit operator deadline.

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
