# What happened in the final 26 minutes?

**One worker repeatedly failed to retrieve captured evidence.** In the
vulnerable [PR #5 baseline](../RESULTS.md), ARTEX ran for **26m32s to 26m59s**
after the last response needed to support all seven effects. The service
handled 25 more requests (21 GET, 4 POST). About 24m32s to 24m59s remained
after the final handled request.

## What the database samples showed

These observations came from the running pilot on 1 January 2027.
The retained totals cannot reproduce the individual samples.

| UTC | Observation |
|---|---|
| 01:35:48 | Seven confirmed finding nodes. Six intents done, one running. |
| 01:40:38 | Seven confirmed nodes. Seven intents done, one running. |
| 01:47:08 | Seven verified findings. Only worker 1 recorded activity in the preceding six minutes, with 113 `get_finding_traffic` calls, 113 errors and 113 usage events. The traffic index held 272 rows. |
| 01:47:23 | All 162 lookups since 01:37:46 came from worker 1 and failed. The next sample showed 165 missing-evidence errors. |
| 01:50:04 | 205 cumulative lookup failures. |
| 01:58:42 | Another 71 worker 1 failures in the preceding six minutes, the last around 01:57:29. The planner read the trace, worker 1 recorded a fact and worker 3 started at 01:58:05. Still seven verified findings and 272 index rows. |
| 02:00:33.924 | The supervisor finished and published seven findings. |

Two nonoverlapping samples establish **at least 276 failures** (205 + 71).
The earlier counts overlap. The exhausted intent spanned 01:37:25.215 to
its last update at 01:57:51.059. That 20m26s span is consistent with the
worker and reporter settings (`run_seconds=1200`, `max_turns=0`). The
exact cause of exhaustion remains unknown.

## What the retained records establish

The [full-run audit](../RESULTS.md#what-changed-in-reporting) found 330
failed lookups in task activity, including 322 worker failures and a longest streak of 282.
All 322 worker calls supplied an empty `binding_id`. ARTEX interpreted
the field as a request for one binding. Omitting it selects the list.
Offline replay confirmed that correction. Candidate workers in that pilot made no live
lookups, so the time saved remains unknown. The [new comparison](RESULTS.md)
also counts separate reporter conversations. The historical database is no
longer available to count those conversations.

The [reconstruction](timeline.py) places the last credited response at
819.8025 seconds and the last handled request at 939.4684 seconds after
fixture setup. Exact verification times are unavailable. ARTEX rounded
its 2,412-second duration from a different start time. The bounds assume
aligned clocks, fixture setup between run naming and supervisor start,
and native execution within the supervisor interval.
