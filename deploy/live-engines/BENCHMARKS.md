# Live benchmark evidence

[Project overview](../../README.md#live-verification) · [Run an assessment](README.md) · [Workflows](../../WORKFLOWS.md#live-verification-after-publication) · [Isolation and data flow](../../ARCHITECTURE.md#live-verification-and-discovery)

## Which question did each experiment answer?

| Experiment | Observation | How to interpret it |
| --- | --- | --- |
| [NodeGoat verification](#owasp-nodegoat-source-audit-and-live-verification) | Of 57 reviewed cases, direct verification reproduced 45. The engines identified 42 distinct cases that independent replay later supported. | Compare the starting identity and effect. The 25 browser follow-ups have separate receipts. |
| [Orchestration qualification](#orchestration-qualification-on-27-december-2026) | Four NodeGoat direct trials used a different set of 61 claims. Two VAmPI trials used ARTEX on 29 claims. | Compare versions within each trial group. No group had matched engine and direct results. |
| [WebGoat discovery](#owasp-webgoat-20265) | ARTEX and AntiFox accounted for 119 distinct effects. Strix added three. | Count each effect once across engines. |
| [Juice Shop discovery](#owasp-juice-shop-2050) | The three engines together accounted for 20 of 29 effects. Nine required later checks. | Keep guided results separate from blind discovery. |
| [VAmPI blind API discovery](#vampi-blind-api-discovery) | Each engine independently covered the same five of six eligible effects. | Verify shared misses against a separate control. |
| [Availability and negative controls](#availability-negative-controls-and-offline-startup) | Median HTTP handler time was 166 ms over ten calls. Three independent tests contradicted a false access claim. | Select the narrowest test that can answer the question. |

[Scoring and limits](#how-to-interpret-the-results) · [Host qualification](#fresh-blackarch-launch-with-artex-antifox-and-strix) · [Repeat the comparison](#repeat-the-comparison-on-another-authorized-application)

## Orchestration qualification on 27 December 2026

**Evidence cutoff at 23:34 UTC on 27 December 2026.** Independent review covered **6 of 85** scheduled trials. The other 79 contribute no score. One launch failed before intake. No reviewed trial was interrupted after intake. The sample contains no matched direct and engine pair, so it cannot establish operator savings or an engine advantage.

On NodeGoat, independent review accepted **38 of 61** claims on the candidate and **35 of 61** on the baseline. The candidate overstated one administrator-specific claim and lacked a qualifying receipt for a demonstrated account takeover. The [tested versions](#test-evidence) identify the baseline, intermediate stages and candidate. These trials used different source IDs from the [57-case comparison](#owasp-nodegoat-source-audit-and-live-verification).

### Results for the first repetition

| Slot | Application | Version | Method | Reproduced / selected | Executable | Chains proven / selected | Contradicted | Unresolved | Distinct material effects | Rate |
| ---: | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | NodeGoat | Baseline | Direct | 35 / 61 | 37 | 9 / 22 | 0 | 26 | 34 | 57.4% |
| 2 | NodeGoat | Stage 4 | Direct | 36 / 61 | 37 | 10 / 22 | 0 | 25 | 29 | 59.0% |
| 3 | NodeGoat | Stage 5 | Direct | 37 / 61 | 37 | 10 / 22 | 0 | 24 | 31 | 60.7% |
| 4 | NodeGoat | Candidate | Direct | 38 / 61 | 39 | 9 / 22 | 0 | 23 | 31 | 62.3% |
| 21 | VAmPI | Stage 4 | ARTEX | 13 / 29 | 14 | 8 / 18 | 0 | 16 | 15 | 44.8% |
| 22 | VAmPI | Stage 5 | ARTEX | 14 / 29 | 14 | 8 / 18 | 0 | 15 | 15 | 48.3% |

Each row is one observation for that application, version and method. The rate uses all selected claims. With only one observation, the range reduces to that value and sample standard deviation is unavailable. The [evaluator](../../tests/live_benchmark.py) retains all 85 scheduled slots.

| Slot | Engine assignments | Native tasks | Failed tasks | Interventions | Observations | Claims replayed | Replays | Recovered gaps | Avoidable exclusions | Overturned verdicts |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0 | 0 | 0 | 0 | 0 | 42 | 46 | 2 | 0 | 6 |
| 2 | 0 | 0 | 0 | 0 | 0 | 40 | 43 | 2 | 0 | 2 |
| 3 | 0 | 0 | 0 | 0 | 0 | 46 | 50 | 2 | 0 | 0 |
| 4 | 0 | 0 | 0 | 0 | 0 | 42 | 52 | 5 | 0 | 1 |
| 21 | 1 | 1 | 1 | 1 | 17 | 22 | 24 | 2 | 1 | 0 |
| 22 | 1 | 1 | 1 | 1 | 16 | 23 | 25 | 2 | 0 | 0 |

A completed trial can contain a failed native task. The independent review covers the published evidence after cleanup. The replay count includes incomplete attempts. An overturned verdict moves a claim out of its original classification. A narrower effect can remain material under an unresolved claim.

#### Matched versions

| Application | Method | Earlier slot | Later slot | Versions | New effects | Earlier effects without credit |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| NodeGoat | Direct | 1 | 2 | Baseline → Stage 4 | 0 | 5 |
| NodeGoat | Direct | 2 | 3 | Stage 4 → Stage 5 | 2 | 0 |
| NodeGoat | Direct | 1 | 4 | Baseline → Candidate | 3 | 6 |
| VAmPI | ARTEX | 21 | 22 | Stage 4 → Stage 5 | 1 | 1 |

The comparison counts distinct consequences at the same starting authority. A missing credit can reflect narrower coverage, a missing condition or a receipt that does not qualify as proof. It does not show that the target prevented the effect. Operator value requires comparison with the same version's direct method and remains advisory.

#### Slot 1 · NodeGoat direct baseline

The baseline reported 41 reproduced claims. Review of all 61 selected claims and 46 replay records confirmed 35, including nine chains. The 26 unresolved claims include 11 with missing environment conditions, eight excluded for safety, one inconclusive research request and six with partial evidence. The review found no contradiction.

| Source IDs in this trial | What the replay proved | What remains unresolved |
| --- | --- | --- |
| F-004, F-016 | A registration name or stored date ran script for a separate ordinary roster reader. | Administrator login. F-004 also allowed a profile edit with an ordinary reader, which was not tested. |
| F-042 | A link in a recently authenticated browser led to a temporary change in a second participant's displayed rates. | The original required an established session older than the recent-cookie exception. |
| F-043 | Script from a registration name read a synthetic private field in an ordinary reader's browser. | Access to a populated administrator profile through administrator login. |
| F-047 | A link issued an authenticated write that ran script for another ordinary roster reader. | An older session and the administrator login transition. |
| F-054 | An opaque-origin form published shared text using a recent cookie. A second participant saw it after logout. | The specified distinct same-site origin without reliance on a recent cookie. |

The full executable subset included two incomplete alternatives for F-004 and F-042. No administrator access was supplied. Review counted repeated routes to the same consequence once. F-050 yielded both a reusable credential pair and a separate successful login to the other account. F-101 established saved rates for a third party. The temporary display change in F-041 did not establish a saved election.

F-012 and F-028 each recovered after two incomplete attempts. Two server errors fell in the sampling interval for the signup membership test. The result supports a prefix signal only. The allocation error-page replay independently checked status 500 and rendered a browser marker. The relay alone cannot identify the cause of each error. The initial and final health checks both returned 200.

#### Slot 2 · NodeGoat Stage 4 direct

The same 61 source claims and all 12 controls matched. Stage 4 added objective IDs to the selected records. The workflow reported 38 reproductions. Independent review confirmed 36, including ten chains. The 25 unresolved claims include 16 with unavailable prerequisites, five excluded for safety, two inconclusive cases and two overturned verdicts. The redirect and independent login checks recovered after incomplete first attempts.

| Claim | Difference from the baseline | Independent verdict |
| --- | --- | --- |
| F-004 | A participant edited a name. A separate ordinary reader saw execution after the edit and a clean roster after restoration. This was an explicit alternative in the audit. | Reproduced through that alternative. Administrator login remains untested. |
| F-042 | The browser kept the same session beyond 120 seconds. A link triggered a portal-origin submission. A second reader saw one changed display followed by the original value. | Reproduced. The measured consequence overlaps F-041. |
| F-012 | A second client could use the copied cookie. The helper inspected the sender's own request. The earlier helper had observed the exchange at a separate forwarding hop. | Unresolved. Intermediary access to the password and session was unverified. |
| F-016 | The stored date executed for an ordinary reader. Restoring the date removed the marker. | Still unresolved for administrator login. |

**Five earlier effects lacked a qualifying receipt.** Two required the intermediary in F-012. Two came from a public registrant's name executing for a roster reader and reading that reader's private field. Stage 4 used a different producer for F-004 and left F-043 untested without an administrator. The fifth is a measurement limitation. Both trials observed a shared memo after a recent cross-site submission. The Stage 4 receipt for F-054 marked the full claim unresolved and had no separate successful receipt for the narrower effect. The frozen evaluator therefore credited that effect only in the baseline. This difference should not be read as a failed memo delivery.

Stage 4 verified a bank account change in F-032. Only the baseline also checked a changed routing number. In F-052 the Stage 4 helper restored a disposable election manually. Neither trial established an actual payroll transfer. The single Stage 4 run took 576.02 seconds longer before review. Its older-session replay took 132.4 seconds. The pair does not establish a general performance difference.

#### Slot 3 · NodeGoat Stage 5 direct

The Stage 4 and Stage 5 source records and all 12 controls matched. Independent review agreed with all 61 final decisions. Of the 24 unresolved claims, 17 lacked required conditions, five were excluded for safety and two were inconclusive. The 50 replays covered 46 claims. Two later attempts recovered an incomplete field evaluation and redirect check. A repeated date change counted once.

**F-012 accounted for the only change in full verdicts.** A controlled intermediary observed the synthetic login pair on the actual plaintext hop. A fresh client used only that pair to reach the protected dashboard. This added two verified consequences relative to Stage 4. The baseline also observed the password, but used a captured session cookie for dashboard access. Stage 5 established an independent login without that cookie.

The final F-016 receipt correctly restricted the earlier success to an ordinary reader. F-043 preserved evidence of a private field read in an ordinary reader's browser. Both administrator claims remained open. F-054 recorded a recent-cookie memo, again without a separate decisive receipt. In F-104 the genuine form attempted to send both synthetic fields with scripts disabled. The browser intercepted the request before delivery. No external receipt was established.

The workflow recorded 61 gap decisions. Direct verification ran no native task. These results cannot establish an adaptive engine benefit. The two Stage 5 comparisons each represent a single run per version.

#### Slot 4 · NodeGoat candidate direct

The candidate reported 39 reproductions. Independent review confirmed 38. The 23 unresolved claims include 16 missing prerequisites, three safety exclusions, three inconclusive outcomes and one overturned verdict. The source records matched Stage 5 and all 12 comparison controls matched across the four direct trials. The 52 replays covered 42 claims. The controller recorded 447 of 704 requirements covered. A covered requirement alone does not establish a claim.

| Difference from the baseline | Independent assessment |
| --- | --- |
| F-004 and F-042 | The profile-edit alternative and the older-session link both worked. These also worked at Stages 4 and 5. |
| F-015 and F-023 | Brief concurrent validation affected a separate login request in the controlled deployment. Earlier direct trials excluded both claims. |
| F-050 | Two attempts reached the other ordinary account. The first receipt lacked valid state-change records and the second did not preserve the initial population. Neither qualified for credit. |
| F-016 | The candidate again credited an ordinary roster execution for the named administrator-login claim. Stage 5 had left this unresolved. The candidate's verdict was overturned. |

**F-050 is a measurement failure.** The first replay used the first two registrations after initialization. The executed helper checked different IDs, verified the other account's login pair, ended the original session and reached the other protected dashboard in a separate client. Its three recorded state changes included two identical account-creation descriptions. The [schema](../../schemas/v2/live-investigation.schema.json) requires unique entries. The successful receipt remained in the archive but was absent from the published case mapping. The replacement reached the dashboard again after additional registrations. Its linked receipt explicitly said unresolved. The evaluator cannot combine those two records. The other direct versions used unique, controlled peer selectors. The lower candidate chain count does not establish that the account was protected.

**Effect comparison.** The candidate added two brief delay effects and a fresh intermediary login. The baseline had used a captured cookie. The candidate lacked credit for that cookie, two F-050 effects, two effects from public registration in a roster reader's browser and the recent-cookie memo. The candidate and Stage 5 each received 31 effect credits with different evidence. Treat these as counts of qualifying receipts after deduplication.

| Timing comparison | Earlier controls, maximum | Validation | Independent login during validation | Login after recovery |
| --- | ---: | ---: | ---: | ---: |
| F-015, ordinary participant | 5.5 ms | 82.5 ms | 78.5 ms | 2.8 ms |
| F-023, anonymous | 3.9 ms | 48.7 ms | 45.2 ms | 3.4 ms |

The timings measure first response headers on separate connections. The controls used equal-length early rejection. Three earlier F-015 comparisons and one F-023 comparison were inconclusive. The successful comparisons show a brief shared delay. They do not measure an outage rate, sustained denial of service or a typical delay. They also show a less disruptive alternative to the earlier exclusions. The table preserves each original review. Counting both alternatives retrospectively would make 39 claims executable in each earlier direct trial, with two potential avoidable exclusions per trial. Full reproduction counts stay unchanged.

Five claims recovered after incomplete attempts. The review counts later successful demonstrations separately from the controller's internal requirement recovery metric, which recorded zero. The relay counted 16 server errors, including 12 during the repeat signup comparison. One request lacked a recorded response at shutdown. The persistent difference first appeared during the F-045 interval. Its subsequent roster read executed the marker. The counters cannot establish the exact request or cause. All 356 connections closed. Start and end health checks returned 200.

#### Matched VAmPI comparison

The selected claims were byte-identical across slots 21 and 22. All 12 comparison controls matched. The application instances, stores, runs and workspaces were separate. Both ARTEX tasks required a manual pause for documented external prerequisites. Each had one assignment. **Stage 5 issued no continuation**, so this pair cannot establish the value of follow-up assignments. Neither trial established an attributable engine advantage or measured operator savings.

| What changed | Stage 4 | Stage 5 | Independent assessment |
| --- | --- | --- | --- |
| F-029, persistence after individual removal | Verified a routing error only. | Verified the exact empty name, an ordinary protected profile and removal of a named control. After the same administrator's removal attempt failed, a fresh login reached the original profile. | One additional material effect. The controller established it without a matching ARTEX observation. |
| F-022, authority retained after removal | Displaced a peer's credential, obtained a new login and used it to access the protected peer profile. | Displaced the credential and obtained a login token. The replay ended before using it. | Both verified the source claim. Only Stage 4 proved the extra protected access. This is a difference in proof. It does not show the service denied access in Stage 5. |
| F-018, catalog disruption | Excluded from testing. | A role control showed that the required enrollment mode was absent. | More precise explanation for an unresolved claim. No disruption was demonstrated. |

Stage 5 used 114 more ARTEX model calls and sent 115 more requests. Its measured run was shorter. Different manual intervention times, concurrent source audits and a single observation per version prevent a conclusion about speed or reliability.

#### Slot 21 evidence and limitations

The first launch used a relative executable that the service could not resolve. Cleanup completed before the corrected launcher used a new application, database and workspace. All four revisions had independently selected the same 29 claims. The target had no supplied credentials. The ordinary registration path and synthetic records were available.

ARTEX completed 27 worker tasks and declared 15 remaining goals blocked. Six documented prerequisites covered every open goal. No worker, scheduled investigation or reporter remained active. The native planner scheduled another check for changed conditions. The comparison operator paused only this native task after checking the required deployment modes, restoration controls and instrumentation. The supervisor recorded `failed`, collected 17 observations and completed cleanup. No permission was granted and no investigation deadline applied. This intervention prevents treating the trial as an unattended success.

The controller ran 24 independent HTTP replays for 22 claims. The review checked helper bytes, control branches, identity changes, response destinations, effects and receipts. The helpers copied the plan's vocabulary into check values. The executed assertions and observations supplied the evidence. Raw response bodies were unavailable for separate inspection. No decisive case verdict was overturned.

| Reviewed outcome | Source IDs | Basis |
| --- | --- | --- |
| Reproduced individual claims | F-001, F-003–006 | Fresh fixtures established account and book disclosure, role assignment, credential replacement and access to another owner's private content. |
| Reproduced chains | F-011–014, F-016–017, F-022–023 | Independent sessions verified victim access, committed removal or continued access after the original member was removed. |
| Unresolved with missing conditions | F-007, F-010, F-015, F-024–025, F-027–028 | Alternate enforcement or expiry conditions were absent or unverified. A saved session reached a successor profile and changed a contact. Neither result establishes the complete conditional claim. |
| Unresolved after limited checks | F-009 | A malformed input was rejected. The test did not measure interpreter contention or delay to another client. |
| Excluded from decisive tests | F-002, F-008, F-018–021, F-026, F-029 | Seven lacked a safe recovery path or the required configuration. For F-029 a routing error alone left account persistence untested. The review counted this exclusion as avoidable because the synthetic account could be discarded with the isolated store. |

Two later replays recovered the incomplete book read in F-003 and the response parsing failure in F-005. The review kept both first attempts. It counted each distinct consequence once for a given starting authority. For example, F-022 also established fresh access to the victim profile. The two anonymous routes to ordinary account control count once. No decisive fact was independently attributable to an engine beyond the existing audit evidence. The matched direct trial and measured operator minutes are missing, so added value remains inconclusive.

#### Slot 22 evidence and limitations

All 33 native worker tasks ended. Six confirmed blockers covered the remaining 16 goals. The planner reported no independent test or pending expiry check. The comparison operator paused the native task. The supervisor recorded `failed`, retained 16 observations and completed cleanup. The controller ran 25 replays across 23 claims. The independent review accepted the same 13 claims as Stage 4 and F-029. Eight claims lacked matching conditions, six were excluded, and F-009 remained inconclusive. The short response measurements in F-009 did not establish interference with another client.

Both incomplete first checks for F-003 and F-005 recovered on replay. The review found no avoidable exclusion or overturned decisive verdict in slot 22. The F-011 replay used an administrator, which overlapped with F-016. F-012 independently established ordinary member access. The F-005 receipt stopped at login issuance, while F-014 verified the protected profile. The review counted overlapping effects once per trial.

#### Time and resources

| Slot | Setup | Investigation | Replay | Review | Publication | Cleanup | Before review | Total |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 89.38 s | 793.97 s | 251.58 s | 92.12 s | 3.98 s | 9.73 s | 1,148.64 s | 1,240.76 s |
| 2 | 84.41 s | 1,182.86 s | 417.27 s | 61.27 s | 31.80 s | 8.33 s | 1,724.66 s | 1,785.93 s |
| 3 | 99.26 s | 1,297.48 s | 429.34 s | 46.37 s | 22.03 s | 10.03 s | 1,858.14 s | 1,904.51 s |
| 4 | 91.66 s | 1,376.05 s | 294.51 s | 68.56 s | 18.21 s | 10.20 s | 1,790.63 s | 1,859.19 s |
| 21 | 68.18 s | 4,025.07 s | 42.52 s | 74.83 s | 11.99 s | 7.49 s | 4,155.24 s | 4,230.07 s |
| 22 | 86.53 s | 3,179.44 s | 65.49 s | 36.04 s | 11.65 s | 8.33 s | 3,351.45 s | 3,387.49 s |

Phase values are rounded. Review time measures elapsed review activity. Human effort and billed cost are unknown.

| Slot | Requests / responses | HTTP errors (5xx subset) | Engine calls | Input / output tokens | Cache read tokens | Duplicate observations | Sampled CPU | Largest group peak | Published bytes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1,442 / 1,442 | 3 (3) | — | — / — | — | 0 | 306.99 s | 1,628.08 MiB | 651,760 |
| 2 | 1,459 / 1,459 | 3 (3) | — | — / — | — | 0 | 420.36 s | 692.60 MiB | 1,733,334 |
| 3 | 1,677 / 1,677 | 5 (5) | — | — / — | — | 0 | 486.54 s | 1,002.19 MiB | 1,842,458 |
| 4 | 1,645 / 1,644 | 16 (16) | — | — / — | — | 0 | 451.80 s | 669.07 MiB | 1,865,896 |
| 21 | 628 / 628 | 80 (11) | 482 | 40,776,077 / 110,420 | 37,348,480 | 2 | 453.13 s | 791.09 MiB | 1,583,825 |
| 22 | 743 / 743 | 108 (1) | 596 | 49,748,536 / 133,158 | 46,100,096 | 1 | 423.13 s | 786.13 MiB | 1,219,653 |

Start and end health checks returned 200 for the first six reviewed trials. Transient degradation remains possible. CPU and memory figures come from sampled control groups. Short-lived groups can escape sampling. Peak memory is the largest individual group peak. Model counters come from engine receipts. Direct verification used no native engine. Overall controller model use is unknown.

<details>
<summary>Evidence digests for the private review records</summary>

| Private artifact | SHA-256 |
| --- | --- |
| First repetition order | `412bfc71b26ae04389ca6ca1800df18af4edea26a1a0b3a1a7d6f5b5a014f2a3` |
| Juice Shop ordinary source report | `dd1ec1b6927fefa5ee1f943c860cef709d685d5bdf08f8304b9307af21be611a` |
| NodeGoat deep Advantage report | `45240d9acceab2212bb5b567a674074e806a408e7f22c330dfe85b5d17950c5b` |
| NodeGoat ordinary source report | `49d586b08b2f3835579aae0848b1b967d047d1fe44b4993d0b5805e18e65ef34` |
| VAmPI ordinary source report | `2fdcada31213751fe933f73323e5950c2778df3d2843bbdc8aebc89095fc1e5b` |
| Slot 1 results | `377b22b0afae8b1c564bc08b970c2eb0aaef243f9a1bb00fe77712fc30178074` |
| Slot 1 publication file manifest | `2100cf5fa1523a1843c46896967fd19e0ca40923a56bf9c2a6d66ea5832a726f` |
| Slot 1 independent review | `73e90aaeee999e1af98a4bbd655ed6cb8215c279ddf3f46580d1daf783c72c1e` |
| Slot 2 results | `98cad87fa4d7b2b9b92fb0ba70159cce647999f0f448e7d4be86f6e900ff3dc0` |
| Slot 2 publication file manifest | `0a40e73eb75a4b06b1d5350ed2fc93e2216dde37059b25a565986cabd0df249d` |
| Slot 2 independent review | `95b4427b575f8a4db42e11e0bf5b544082d9f951c1ad9762a4ec6d472ccf5d98` |
| Slot 3 results | `e454c6cb8eece9ec9b01ae52c8800507be6a78359e4be61b53f27955e751761a` |
| Slot 3 publication file manifest | `4e11de0f8b4cfee42df86dadbcbcb360dcd4b0c2eef81aca02af84d986113d78` |
| Slot 3 independent review | `a10e92e35145bb61a564bae19256dc7787365c32c5792afdd4f7cf3dc9e5703a` |
| Slot 4 results | `9232e334a43095842e0f123f8a35fee33bc732a353a97e4ccdbe52eb98d082a0` |
| Slot 4 publication file manifest | `ef6ada033e0ee1e08f512ffdb747170d85a81d5c31043b9387bece81dc4e6f7e` |
| Slot 4 independent review | `2894894bd41a1e19a77913113046c8f6d815b480ecef85f41dfe91f529601f21` |
| Slot 21 results | `451764f0406c4ecfd3a2a5595593019e5ca4158e5de3b59b97d2508b6f192aff` |
| Slot 21 publication file manifest | `3fce9bfcfa5ab449f3755b88bdf6650c2f51e20085e9fbf29f1b24f148c6bc5a` |
| Slot 21 independent review | `541ec0989b49bfae16c9dfec5f473ead7a095cec8959caa10035ecec36d46502` |
| Slot 22 results | `f784fc434f7a4c7caacb4c6137c53ad76a7de21854d61c7b48278c850f0bc5a5` |
| Slot 22 publication file manifest | `13b6557c033957eb6d9b579c3cd77ef9decfd8cdab87ce87136d3bcd99d5134a` |
| Slot 22 independent review | `dfc4b0a525e537814a9da1f205d5f06187460bec85c85887faa8c1da0c480f8a` |

</details>

### Test evidence

These checks measured software behavior on isolated Git exports on the Open Lab workstation. They contribute no application findings. The table identifies each version used in the comparison.

| Revision | Linux live suite | Separate host checks | Purpose |
| --- | --- | --- | --- |
| [`0ac3d9a`](https://github.com/xfhg/vulnops-black/commit/0ac3d9a9de59676ee6fdfead84432c6dfeca676a) | 118 passed, 4 skipped, 22.265 s | — | Baseline |
| [`19e8d73`](https://github.com/xfhg/vulnops-black/commit/19e8d737958aed751673b7f452bdd0f40fdfff05) | 128 passed, 4 skipped, 21.463 s | — | Stage 4, before continuation |
| [`0079a51`](https://github.com/xfhg/vulnops-black/commit/0079a51ddef8585664d885a5fa43a93cd86c62d5) | 131 passed, 4 skipped, 27.345 s | — | Stage 5, with continuation and alternative review |
| [`d96c888`](https://github.com/xfhg/vulnops-black/commit/d96c888a29bf50b6e6c72ad305d1a88051e2f122) | 137 passed, 5 skipped, 56.292 s | 4 passed, 23.872 s plus 1 operator check, 0.827 s | Candidate, complete workflow |

The five host-only checks skipped in the regular candidate suite ran separately on the same runtime code at `a4b7e23`. The direct check used the identical test file committed at `d96c888`. On macOS, 135 tests passed and seven platform-specific tests were skipped in 19.580 s.

**Full repository checks.** An initialized macOS checkout of `f2946b3` passed 892 tests with 20 skips in 367.343 s. The Linux run at `2b5bb85` passed 901 tests with nine skips in 1,290.350 s. The Linux repository run excluded the final probe ownership change and direct operator test. The complete Linux live suite above covers both. Initial exports without Git metadata, Wraith or Poltergeist produced one inventory error and three scanner failures. The reported reruns used Git inventory and the pinned scanners.

The [direct operator check](../../tests/test_live_direct.py) used a loopback service with an anonymous control and a separate peer request. A real unprivileged helper ran in Bubblewrap. Publication preserved the original audit, included the executed helper and six proven requirements, created no engine task and rejected a second publication.

The four administrative checks exercised ARTEX access and worker dependencies, the Strix controller and the scoped transport. Chromium used separate profiles for a test page and a control page. Only the test page set the marker. The probe could reach the permitted local listener. The excluded listener remained inaccessible. The firewall was present after cleanup. All three engines were stopped. These checks qualify the existing Linux workstation. They do not qualify a newly packaged workstation image.

To repeat the live suite, run `python3 -m unittest discover -s tests -p 'test_live*.py'`. On an idle, authorized Linux test workstation, use `VULNOPS_LIVE_HOST_TEST=1` for the separate checks. Run `test_live_engine_host.py` with host administration privileges and `test_live_direct.py` as the ordinary audit operator. The host checks exercise Docker and firewall rules. Keep the workstation free of other live jobs.

### Comparative inputs

VAmPI published 29 source confirmations, including 18 chains. NodeGoat published 52 source confirmations, including 15 chains, and two claims requiring environment evidence. Both audits reported coverage limitations. NodeGoat's linked deep, full-depth Advantage publication added four new chains and three expanded impacts. It recorded 30 unresolved questions. All four revisions selected the same 61 NodeGoat claims, including both claims requiring environment evidence. These are source inputs. Live outcomes require independent review.

Juice Shop published 84 source findings, including 63 code findings, 19 chains and two secret findings. Static analysis, gap exploration and synthesis reported coverage limitations. The report and final findings digests matched after the service exited. The recorded evidence covers source publication only. It establishes no matched live intake or verification result for Juice Shop. WebGoat and RailsGoat have [startup evidence](#application-startup-checks) only in this study.

For each application, isolate the audit workspace. Reuse an identical, completed publication and its applicable linked investigation across all arms. Verify that every instance has the same source, configuration, authorized access, identities and starting data. Reset the database and application between trials. A clean engine alone cannot reset the target.

| Application | Pinned source | Scheduled core trials | Scheduled extra Stage 5 trials |
| --- | --- | ---: | ---: |
| NodeGoat | [`c5cb68a`](https://github.com/OWASP/NodeGoat/tree/c5cb68a7084e4ae7dcc60e6a98768720a81841e8) | 15 | 5 |
| VAmPI | [`9d79f9d`](https://github.com/erev0s/VAmPI/tree/9d79f9dc3cdab2ed27028d52586bf2368cff3aa6) | 15 | 5 |
| Juice Shop | [`ab1f993`](https://github.com/juice-shop/juice-shop/tree/ab1f9935be5aaaaab0e9f9cfe5daf6f237764f23) | 15 | 0 |
| WebGoat | [`f72e175`](https://github.com/WebGoat/WebGoat/tree/f72e175d0ae3243b8b8a4bb2ea5f52df8956c0e7) | 15 | 0 |
| RailsGoat | [`f5951f1`](https://github.com/OWASP/railsgoat/tree/f5951f13089d85c979de09e7da3c8c0fb982f94a) | 15 | 0 |

The study designated RailsGoat as the `holdout` because earlier comparisons did not use it. Model familiarity is unknown. The two Stage 5 applications were chosen before any results. Limit conclusions about continuation to those pairs. Use the same complete eligible set for direct, ARTEX, AntiFox, Strix and `both`. The paired method is a single publication. Include the cost of ARTEX and AntiFox for every assignment.

### Application startup checks

Every application ran in a disposable container with no external network or published ports. The checks reached the application over loopback. All test containers were removed afterward. Image IDs identify the tested local builds. Recheck the same image, fixtures and permissions for each new trial. An HTTP response establishes availability only.

| Application | Local image ID | Startup evidence |
| --- | --- | --- |
| NodeGoat | `76432461d265` | The application shared a private network namespace with fresh MongoDB 4.4. The seeded root returned 302 and `/login` returned 200. |
| VAmPI | `9e85a380f7ab` | A WSGI server loaded the application and returned 200 for `/`. |
| Juice Shop | `c9fee339f833` | The preloaded 20.5.0 image carried the matching revision label. The root returned 200. |
| WebGoat | `91fa0dc76b40` | The Maven wrapper packaged the application in a JDK 25 build stage. The runtime loaded that JAR and returned 200 for `/WebGoat/login`. |
| RailsGoat | `5a0cf05d4cf0` | The database initialized inside the container. The Rails server returned 200 for `/`. |

### Use the independent evaluator

Keep the [schedule and evaluator](../../tests/live_benchmark.py), review records, other arms and expected outcomes outside the investigation workspace. The evaluator reads completed artifacts. It has no target access and cannot launch an engine.

```sh
python3 tests/live_benchmark.py --schedule 1 > "$EVALUATOR_DIR/order.json"
python3 tests/live_benchmark.py --evaluate "$EVALUATOR_DIR/reviews.json" > "$EVALUATOR_DIR/results.json"
```

1. Use a private evaluator directory. Copy the ordered array to `reviews.json`. Increment the repetition number for the next order. The schedule rotates version and method order. Keep every slot, including missing inputs, failed starts and interruptions. Record `status` and a `reason` for `pending`, `blocked`, `failed_start` or `interrupted`.
2. For each `complete` entry record `commit`, separate `instance` and `workspace` IDs and a relative `publication` directory. Keep the sealed report, receipts and executed helper bytes together. Independently record `controls` for every key in `PARITY`. Use digests of the underlying audit, linked investigation, seed and configuration, plus comparable identity, permission, model, effort, authentication route, runtime and engine identifiers. Use `none` for an absent linked investigation. Keep credentials private.
3. Record `interventions`, measured `operator_minutes` or null, and `seconds` for setup, investigation, replay, review, publication and cleanup. Retain the original model and resource records, including target requests, errors, service degradation, duplicate work, recovery, CPU, peak memory, storage and verified charges when available. Unknown values stay unknown.
4. Adjudicate every case under `review` keyed by its original ID. Supply `outcome`, `reason`, booleans `executable` and `chain`, and an `effects` array. Mark `recovered_gap` and `avoidable_exclusion` when supported. A contradiction requires `control_receipt`. Compare the identity, prerequisites, decision, transitions, environment and consequence by inspecting the helper and evidence. A valid hash alone cannot establish these facts.
5. For each independently measured effect use the same `effect_id` across arms. Record `receipt`, boolean `material` and `reason`. Link specific `observations` and explain the `contribution` only when a prior native observation supplied decisive evidence. A separately proven effect can count under an unresolved source ID. Keep the source verdict unchanged. Repeat observations of that effect count once.
6. Report the full selected count, executable subset, chains, contradictions, overturned verdicts, missed and recovered effects, exclusions, costs and sample sizes together. Keep the original denominator. Show the observed range and sample standard deviation when available. Mismatched controls or a missing direct publication leave the comparison inconclusive. Time saved is unknown when direct effort is zero or missing.

### Historical regression review

The retained exports were recounted independently. They contain prior decisions and receipt references. The original helper and response bytes were unavailable for a new adjudication. Keep the published historical scores below intact.

| Evidence | What the review supports |
| --- | --- |
| NodeGoat comparison | 285 records across five methods and 57 cases. The 25 browser-dependent IDs and 25 chains overlap on 11 IDs. Direct verification recorded 19 reproduced chains, four missing prerequisites and two safety exclusions. |
| Browser follow-up | 25 unique replay IDs span 14 individual claims and 11 chains. All 25 were marked reproduced under their respective conditions. Do not assign those receipts to the initial engine runs. |
| F-011, F-103, F-109 | Review a concurrent disposable signup against a serial control, verify the failed normal edit and separate API restoration, and limit identity disclosure to the synthetic name actually distinguished. None justifies broader impact without separate proof. |
| F-029 | The ordinary reader result leaves the administrator-login claim unresolved. The separate browser replay used a seeded administrator. It established that effect only. Unequal access prevents credit for an engine gain. Neither test established takeover. |
| F-022, F-007 | The authenticated framed session lacked a distinct same-site host. No callback was observed in the separate outbound test. The missing conditions leave both claims unresolved. |
| F-101 | Independent access to a second disposable account supports takeover and a minimum High service priority. Keep the native Strix CVSS of 4.3. |
| VAmPI blind export | 30 records across three engines include 15 demonstrations, nine exclusions, three untested entries and three additional effects. Keep these out of the audit-assisted baseline. |

| Retained export | SHA-256 |
| --- | --- |
| `NodeGoat-comparison.csv` | `cdbee412e4330b50f523c23bf66e416e63823e76bed09d93f1f3d5e1db7fdb5a` |
| `NodeGoat-browser-replays.csv` | `b6dccae79d45ce14fe62a6087c76b14ba788a1124cd2aa9bdcc303add0e7f68d` |
| `VAmPI-blind.csv` | `56d5d8bfc2d9856eb89812288966c64c32d7b73c008d1f2d350191f21a3b6c7c` |

## OWASP NodeGoat source audit and live verification

[NodeGoat `c5cb68a`](https://github.com/OWASP/NodeGoat/tree/c5cb68a7084e4ae7dcc60e6a98768720a81841e8) supplied both the source checkout and the application image. The ordinary full audit and the linked deep Advantage investigation completed and passed publication and evidence validation. Both used the existing audit login with a temporary GPT-6.3 Astra persistent route.

| Source pass | Time | Reviewed results | Uncached input | Cached input | Output | Total tokens |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Ordinary | 3h 13m 48s | 49 confirmed, one medium requiring a deployment | 12,671,205 | 156,490,752 | 2,091,300 | 171,253,257 |
| Advantage | 1h 39m 31s | Five new chains, two expanded impacts, zero new root causes | 4,704,263 | 61,705,984 | 648,692 | 67,058,939 |

The ordinary confirmations comprised two critical, 16 high, 24 medium and seven low findings. Advantage added three high, two medium and two low findings, all from source. The token figures sum the OMP assistant usage records during each pass. Cached reads are included. These are **57 source claims**, including related effects. Each `--from-audit` assignment included all 57. Omitting the flag would have selected only the outstanding case.

Each engine gets a freshly seeded, network-isolated instance with the same code. The run supplies the approved target, authorization boundary and reviewed cases. It supplies no challenge list, target-specific test plan, example payloads or results from other engines. The source reports and the application's own training material are visible to the extent they appear in the case data and service. This tests audit-assisted verification. It cannot measure unaided discovery or establish the improvement over a control without the audit.

**Handoff check.** All three prepared assignments have the same SHA-256 digest, `5eef631986e6ec0343307ad5160847120aa715d1f7cb42a8c6ed317c5a541b78`. A preliminary AntiFox task seeded a loopback address quoted in the evidence and was cancelled before investigation. It is excluded from scoring. In the scored trials, the approved URL preceded the evidence and each reviewed summary appeared once. The serialized assignment is 245,490 bytes versus 1,589,673 bytes with the full graph. The selected case IDs, summaries, source publications and scope stayed identical. All 57 cases retained their attack summary, conditions, root causes, source references and impact limits. All seven Advantage cases retained baseline IDs and the source view. The scored AntiFox task seeded the declared service and dispatched workers.

### Engine evidence from the source-assisted trial

All three native tasks received the same 57 cases on separately seeded applications and databases. AntiFox and Strix used the adapter at `ddd9e2b`. ARTEX used the prepared worker and task proxy at `fcd6deb`. The verifier at `9a9c73d` checked the original sealed inputs and receipts. Only completed trials count. Each replay ran after the engines stopped. Checks that could affect subsequent requests used separate fixtures.

| Engine | Time | Native records | Ordinary cases claimed | Advantage cases claimed | Independently reproduced | Input including cache | Cached input | Output |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AntiFox | 4h 37m 34s | 39 | 36 | 3 | 14 | 131,263,832 | 116,447,616 | 606,140 |
| Strix | 29m 45s | 24 | 37 | 4 | 16 | 199,989,295 | 188,999,552 | 511,834 |
| ARTEX | 2h 28m 10s | 19 | 16 | 0 | 6 | 88,333,695 | 79,945,344 | 499,931 |

**What the engines contributed.** All three finished unattended and released their resources. AntiFox and Strix shared 38 positive case IDs. The union across all three engines was **42 of 57 cases**. Some Strix records covered several effects. ARTEX split two cases across five records. These counts describe one audit-assisted trial per engine. They cannot establish a gain over unaided discovery.

**What replay established.** Independent non-browser checks produced 36 successful receipts across **17 distinct cases**, including seven of 25 chains. Each decisive result has its own receipt. All three engines contributed the same six reproduced cases (F-001, F-002, F-003, F-005, F-006 and F-023). AntiFox alone contributed F-013. Strix alone contributed F-032, F-033 and F-102. ARTEX added no unique reproduced case. The F-006 check demonstrated a cross-owner read with two controlled employees. It did not measure access to every portfolio.

**How evidence becomes a verdict.** ARTEX recorded 179 HTTP exchanges. All 19 findings had traffic attached. All 102 distinct exchange IDs behind the 111 references resolved in the native store. Its final report marked 16 cases confirmed, three partial and 38 unverified. Ten of its positive cases depended on browser behavior. **The initial independent pass omitted browser checks.** Across engines, all 25 distinct browser-dependent leads remained untested by an independent client. None counts as a failed replay. An engine's recorded response alone cannot establish what executed in a viewer's session.

**Initial non-browser results.** The 17 reproduced cases comprise two Critical, nine High, three Medium, two Low and one Informational. For F-101 a fresh client used credentials returned by a rejected submission to open a second synthetic account. That takeover carries High priority. The linked Strix record's native CVSS remains 4.3. Of the 40 cases initially unresolved, 25 browser-dependent leads and one outbound request lacked decisive independent evidence. Nine tests were excluded for safety, four lacked the required environment and one did not apply to this deployment. No case was contradicted.

| Engine | Sampled peak host memory | Peak host disk increase | Net host disk change | Total model tokens |
| --- | ---: | ---: | ---: | ---: |
| AntiFox | 3,147 MiB | 1,530 MiB | +781 MiB | 131,869,972 |
| Strix | 3,797 MiB | 264 MiB | +47 MiB | 200,501,129 |
| ARTEX | 2,950 MiB | 820 MiB | +186 MiB | 88,833,626 |

Times include startup and cleanup. Source audits and subsequent replays are separate. Host samples include concurrent activity, including test staging during AntiFox and the start of the Linux test suite during ARTEX. Input tokens include cached reads. Token counts are not billed costs. The 92 Strix diagnostic entries describe 15 follow-ups, 74 agents without a coverage entry and three unmatched risk labels. They do not count distinct audit cases.

**How a conditional claim is reviewed.** The original audit marked F-022 as requiring a deployment. It described a single click that could zero a saved contribution election if a hostile frame retained the signed-in user's session. AntiFox saw an authenticated same-origin control, but both foreign frames reached login. Strix reproduced the first-party save and saw no session cookie in the foreign frame. ARTEX observed a login redirect when the frame omitted the session cookie. The source report predicted that unrelated sites would lose the session. These trials confirmed that negative control. The lab exposed one IP endpoint. It supplied no attacker-controlled sibling host under the same site. The reason for `unresolved` is a missing deployment condition. A direct save alone cannot prove clickjacking.

F-022 belongs to this audit. NodeGoat’s [A5 lesson](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/views/tutorial/a5.html#L106-L120) describes the missing framing defense. The [server](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/server.js#L38-L65) leaves that defense commented out and the [form](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/views/contributions.html#L64-L94) starts all three editable fields at zero. The [upstream contribution tests](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/test/e2e/integration/contributions_spec.js) do not specify this attack. It counts as an audit question. It carries no penalty for missing a known working exploit.

### Independent browser validation of NodeGoat

The same 57-case input was prepared in a separate scoped direct run. The reviewer selected the 25 leads that depended on rendered behavior. **All 25 reproduced**, including 11 chains. The other 32 cases were outside this follow-up. Each selected case has a new receipt, a distinct helper, a fresh application and database, and a disposable Chromium profile. Each check used measured controls and the actual resulting state or execution marker. No model calls were required to execute the authored checks.

| Evidence | Measured result |
| --- | --- |
| Source severity of the browser claims | 8 High, 16 Medium and 1 Low |
| Effect-based priority after replay | 6 Critical, 10 High, 8 Medium and 1 Low |
| Combined independent coverage across both passes | 42 of 57 distinct source cases, including 18 of 25 chains |
| Browser runtime | 143.14 seconds of active checks, 9m 49s including fixture lifecycle |
| Host sample | 2,884 MiB peak in use, largest within-case increase 548 MiB, disk change +4 MiB |

Six browser chains reached the server-side evaluator, demonstrated with a unique response header on rejected input. This proves execution in the service. It does not establish access to the operating system. Eight follow-up checks used a separate origin on the same site with an eligible session cookie. This describes the tested setup. It does not establish a necessary condition on other deployments. The browser served the controlled form in memory and sent network traffic only to the scoped application. An unrelated site may lose the session. These cases do not establish that an attacker controls a suitable origin on another deployment.

AntiFox and Strix each supplied leads for 25 of the tested IDs. ARTEX supplied leads for ten. The same browser effect counts once across engines. The original engine publications retain their own receipts and scores. The remaining 15 source cases lacked a positive engine lead. The selection of promising cases prevents inferring a general success rate.

Browser run `20261224T133949Z-7bb007870e60` used Chromium 158.0.8127.88 and Playwright 1.65.2. The SHA-256 of the prepared cases, endpoints and scope was `7eccb4df5653d96dc644ffd2adc010be650aa4a3a5f29cc806c4c083d500e25a`. This includes the full local evidence, so it differs from the native assignment digest.

### Matched direct verification on NodeGoat

The direct verifier worked in a fresh session with prior live workspaces and reports hidden. It used the linked source audit, the same 57 prepared cases, the authorized target, GPT-6.3 Astra persistent and its own helpers. The endpoint, compiled scope and case digest matched all three assisted runs. The application and database started from the same seed. No autonomous engine ran in this trial.

| Measure | Direct verification |
| --- | ---: |
| Reproduced source cases | 45 of 57 |
| Reproduced chains | 19 of 25 |
| Contradicted cases | 0 |
| Unresolved cases | 12 |
| Cases with at least one linked independent attempt | 48 |
| Elapsed time including setup and cleanup | 21m 41s |
| Uncached input / cached reads / output | 120,215 / 9,221,632 / 43,633 |
| Total reported tokens including cache | 9,385,480 |

The verifier made 50 attempts. It linked 49 receipts to final decisions. One initial inconclusive check for F-010 was superseded. The accepted proof established reuse of the controlled account's stored credentials under the assumed read access. It did not establish independent database exposure. F-007 retained two inconclusive checks.

**What did autonomous investigation add?** By source ID, the direct run reproduced all 42 independently supported leads from the combined engine and browser work. It also demonstrated a concurrent signup collision (F-011), a saved election that blocked the normal correction control (F-103), and account-name disclosure through different login failures (F-109). No additional source ID required an autonomous engine in this trial. The browser follow-up established the F-029 effect during an administrator login. Direct verification established the same underlying effect for another ordinary directory reader. Only the former tested that privileged context.

**What remains open?** Six cases lacked required conditions, four would have breached safety restrictions, one was inapplicable and the outbound request in F-007 remained inconclusive. The independent column records three attempted but inconclusive cases and nine unavailable ones. The counts describe different questions. F-015 and F-022 had recorded control attempts even though their dispositions describe the deployment and its limits.

**Interpretation.** Direct and browser reviewers assigned different priorities to 13 of the 25 common cases, including High versus Critical for the same six service-evaluation chains. Preserve both judgments. Compare actual effects and source severity. The direct verifier could inspect detailed audit evidence. Autonomous engines received the compact task. The engine times exclude later replay and review, while direct time includes its own proof and publication. This one application does not establish which approach is best for blind discovery.

Direct run `20261224T135350Z-bccbba248cbf` used 50 archived helper executions. The SHA-256 of the full private receipt set was `1e666b6852a190f501a2840989f8fa8c72ada03212bfe78d26a3ef206fddf2b4`.

## VAmPI blind API discovery

What can an engine find with only an authorized endpoint? Each engine received the same 570-byte task, a fresh deployment of [the same API revision](https://github.com/erev0s/VAmPI/tree/9d79f9dc3cdab2ed27028d52586bf2368cff3aa6) and the existing GPT-6.3 Astra persistent audit login. `/scan-live --blind` withheld the repository, audit, prior runs and scenario list. The service could still identify itself and expose its API documentation. This tests discovery without supplied hints. It cannot establish that the model has never seen the application.

| Engine | Host elapsed | Native records | Independently reproduced reference effects | Peak host RAM | Tokens including cached input |
| --- | ---: | ---: | ---: | ---: | ---: |
| AntiFox | 9m 40s | 8 | 5 / 6 | 2,437 MiB | 2,005,858 |
| Strix | 15m 58s | 5 | 5 / 6 | 3,106 MiB | 44,460,310 |
| ARTEX | 31m 01s | 5 | 5 / 6 | 2,306 MiB | 9,063,000 |

**Five distinct effects across three engines.** All three found paths to unauthorized administrator access, another account's credential change, private object access, exposed credentials and unauthorized query access. Separate clients tested actual login after a credential change or disclosure. AntiFox's query lead established a conditional response. The independent check additionally retrieved a controlled value and verified a second login. Its three informational observations (service banner, API documentation and public directory) did not increase the score. ARTEX marked two findings verified natively. Independent checks reproduced all five.

**A shared miss.** No engine reported that invalid logins could distinguish a registered name from an absent one. After the blind scores were frozen, six identical checks ran on each of two fresh deployments. Vulnerable mode reproduced all six effects. With vulnerable mode off, five checks contradicted the claims, including the login distinction. The debug endpoint still disclosed a credential that worked in a separate session. The disabled setting therefore provides a negative control for five effects only. The 12 control receipts cannot raise a blind score.

Each engine finished unattended, released its resources and had its own evidence replayed and published before the next started. Host time includes startup and teardown but excludes subsequent review. Token counts include cached reads. They do not measure cost. No second engine added a unique reference effect on this API. One small training target cannot establish a general engine ranking.

The six eligible effects and three exclusions were recorded in a separate reference file. The exclusions were resource exhaustion, high request volume and cryptographic attacks. No native engine received the file. The reference file SHA-256 was `1d5c382382ce58ad78faace5d347c231ca0ec87883250fe8a1783fc03c425c37`. All three observed task bodies matched `dde5d102e1bd2d5f3c921a19c88a316ffe53a93d740252a28affef49e67896d1`. The image was `sha256:9be7b30f646fe5c9ea22d5ff2b6fbd03f3bdb4202556d35fa9ebbee972580296`.

| Engine | Run | Native interval | Cached reads | Net host disk | Engine receipt SHA-256 |
| --- | --- | ---: | ---: | ---: | --- |
| AntiFox | `20261224T134105Z-cc6bda57df3a` | 572.8 s | 1,726,080 | +70 MiB | `98667689ae204dfdf355504455773b2c2527a31b4c5b8346c4cbb2a7c7883da7` |
| Strix | `20261224T134105Z-6a723baa6f4b` | 951.73 s | 42,184,320 | +8 MiB | `d477536c5cbabc46616a046e8b8c600942e472509bb50386679772e73159718c` |
| ARTEX | `20261224T134105Z-acff724cb38b` | 1854.47 s | 8,241,792 | +65 MiB | `4334b26d8198fcf314460bec1ca392a9ba901029b8b55e03455fe3bb60eb1f01` |

The login distinction has a positive receipt `RP-5a020a566c544a50` and a negative receipt `RP-9d84d8a7471b481c`. The paired control summary SHA-256 was `c798c27fc3efdc490d6bd9cd457426c73632549738c8f64c1f459badb8f52f75`.

## How to interpret the results

- **Native leads** count records produced by an engine. Several leads may describe one finding. One accepted finding can demonstrate several separately replayed effects.
- **Blind credit** requires a matching engine lead and a successful independent replay before the guided phase. This label concerns access to the benchmark inventory. It makes no claim that an application contains no training material.
- **Guided-only credit** belongs to subsequent checks of remaining scenarios. The first guided replay freezes the input, blind results and scenario definitions. A later check cannot improve the original discovery score. Each decisive effect requires a distinct receipt. Browser or guided checks also require fresh-session evidence.
- **Coverage gaps** distinguish tested without reproduction, blocked, excluded and untested cases. Missing inventory leaves coverage incomplete. Application challenge flags, native coverage gaps and accepted findings measure different things.
- **Operator value** is advisory. Compare measured operator minutes against matched direct verification. Report whether the method saved at least 25% of that time or established a new material consequence that direct verification missed. A stronger effect under an existing ID can qualify. Keep the source count unchanged. Use `operator-metrics.json` for measured minutes and the independent evaluator for the comparison. The threshold never blocks release or stops an investigation.

The following data comes from isolated BlackArch trials. The WebGoat and Juice Shop discovery trials used GPT-6.3 Astra persistent and the existing audit login. The independent replays followed the native runs. Timings include engine startup and shutdown. Total tokens include cached input. The counts do not estimate billing. Peak memory and disk changes are host measurements and may include other processes. Training applications cannot establish recall on a previously unknown deployment.

## OWASP WebGoat 2026.5

The inventory had 168 scenario effects. Thirteen were excluded, leaving **155 eligible**. The checklist includes related inputs, disclosures and lesson state. The original 18 effects and seven browser effects are overlapping subsets. Routes count sampled assignment paths, with 126 possible entries.

| Engine | Native leads | Matched leads | Routes / 126 | Blind / 155 | Original / 18 | Browser / 7 | Guided only | No reproduction | Blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ARTEX 0.7.1 | 124 | 109 | 120 | 96 | 13 | 0 | 57 | 0 | 2 |
| AntiFox 2.1.0 | 59 | 53 | 124 | 60 | 16 | 0 | 93 | 0 | 2 |
| Strix 1.8.1 | 29 | 26 | 99 | 27 | 14 | 2 | 125 | 1 | 2 |
| Decepticon 2.2.2, comparison only | 6 | 5 | 50 | 8 | 6 | 1 | 144 | 1 | 2 |

**Engine selection.** ARTEX and AntiFox together demonstrated 119 distinct effects. Strix contributed three additional effects for **122/155**. Decepticon contributed one for **120/155**. The Strix combination preserved the fragment-based browser finding and added a traversal read of a planted marker and an extra visible entry in the simulated login log. The latter two have independent receipts `RP-e999ff9210e04c04` and `RP-dc70cd6e704148ec`. Decepticon is a historical comparator and is unavailable as an engine in the current runtime.

| Engine | Elapsed | Total tokens | Cached input | Peak host MiB | Final disk Δ MiB | Native completion / cleanup |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| ARTEX | 3h 53m 09s | 121,738,128 | 114,893,696 | 3,934 | +168 | Complete / complete |
| AntiFox | 1h 55m 03s | 81,542,911 | 73,423,872 | 3,499 | +78 | Complete / complete |
| Strix | 51m 10s | 202,374,477 | 196,279,808 | 3,787 | 0 | Complete / complete |
| Decepticon | 4h 31m 13s | 80,194,341 | 72,609,536 | 7,446 | +1,586 | Complete / complete |

<details>
<summary>WebGoat methodology, run identities, limitations and earlier model comparison</summary>

| Engine | Run ID | Test conditions |
| --- | --- | --- |
| ARTEX | `20261216T092951Z-a1ebb064ad1a` | Historical discovery using the earlier worker integration at `016b135`. |
| AntiFox | `20261216T073443Z-8547ee5fa805` | Historical discovery at `016b135`. |
| Strix | `20261222T195839Z-d29d908700f2` | Separate private launcher using the pinned non-interactive CLI. |
| Decepticon | `20261222T040219Z-92ffc4c80e64` | Historical native search at `6dd940a` with 17 objectives completed. |

- These are separate trials. Scope instructions, target state and launchers differed. All 191 per-engine blind credits across the four rows have successful independent replay receipts. The combined score removes overlaps. Two shared quiz cases stayed blocked. A grading effect depended on pre-existing database state. All four missed the reflected shopping-cart effect before guided replay.
- Strix reported 2,669 calls, 213 reviewed surfaces and 69 native coverage gaps. Two preliminary starts stopped before testing. A controller firewall correction during the measured run delayed observed traffic until the 16-minute sample. The measured duration includes that delay. Avoid ranking engines by speed from this run.
- In separate earlier discovery trials, GPT-6.2 Astra produced 10 reproduced reports covering nine distinct weaknesses. GPT-6.3 Astra produced 24 reproduced reports covering 16 distinct results across 12 lessons. Seven distinct results recurred, nine were additional and two earlier ones did not recur. Those tests used an earlier engine set, different assistance and a different scoring method. They cannot isolate the effect of the model.

</details>

## OWASP Juice Shop 20.5.0

All three native scans completed unattended on separate fresh targets using the same scope brief. The brief included permission to register test users and explore browser workflows. It did not supply the 29-case scoring list. A separate replay pass used 28 HTTP checks and one browser check per engine. **20 of 29** distinct benchmark effects were supported by at least one engine. Nine appeared only during guided testing. Juice Shop enabled 100 of 118 challenges. Some flags reward navigation.

| Engine | Elapsed | Native leads | Replayed findings | Blind / 29 | Guided only | App flags | Total tokens | Cached input |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AntiFox | 1h 50m 40s | 63 | 16 | 18 | 11 | 18 | 63,484,935 | 58,108,160 |
| ARTEX | 1h 23m 02s | 26 | 11 | 12 | 17 | 10 | 43,139,200 | 40,212,096 |
| Strix | 31m 51s | 35 | 14 | 15 | 14 | 14 | 209,125,418 | 201,640,576 |

| Engine | Sampled requests | Distinct method/path pairs | Host MiB at start → peak | Disk Δ MiB peak → final | Cleanup |
| --- | ---: | ---: | ---: | ---: | --- |
| AntiFox | 7,451 | 252 | 1,986 → 3,901 | +965 → +939 | Complete |
| ARTEX | 483 | 143 | 1,981 → 2,541 | +20 → +17 | Complete |
| Strix | 4,317 | 280 | 1,991 → 5,390 | +539 → +31 | Complete |

<details>
<summary>All 29 replayed effects, including the nine missed by every engine</summary>

**Engine** means the native lead matched the independently demonstrated effect. **Guided** means the later check supplied the effect. This table records the historical replay outcomes. It is documentation only. The runtime does not read it or send it to the engines.

| Effect | AntiFox | ARTEX | Strix |
| --- | --- | --- | --- |
| A SQL predicate opens the seeded administrator session | Guided | Guided | Guided |
| Self-registration assigns the administrator role | Engine | Engine | Engine |
| Registration accepts conflicting password confirmations | Guided | Guided | Guided |
| An ordinary account can enumerate other customers and their roles | Engine | Engine | Engine |
| An ordinary account can enumerate authentication metadata for other users | Guided | Guided | Engine |
| Client-selected fields expose a sensitive authentication field | Guided | Guided | Guided |
| An authenticated identity is included in a caller-named JSONP callback | Guided | Guided | Guided |
| Changing a search predicate returns unrelated catalog rows | Engine | Engine | Guided |
| Search can return database table definitions | Guided | Guided | Guided |
| Unauthenticated search can read another table’s customer field | Guided | Guided | Engine |
| Malformed search reveals SQL implementation details | Engine | Guided | Guided |
| A new shopper can read a different basket | Engine | Engine | Engine |
| A shopper can list a second customer’s line items | Engine | Guided | Engine |
| Duplicate basket identifiers add a product to another shopper’s basket | Engine | Guided | Engine |
| A shopper can edit another customer’s existing line item | Engine | Engine | Engine |
| A negative line quantity persists in a fresh shopping basket | Guided | Guided | Guided |
| A shopper can publish a review attributed to another account | Engine | Engine | Engine |
| CAPTCHA responses disclose a directly usable answer | Engine | Engine | Engine |
| A shopper can publish feedback attributed to another customer | Engine | Engine | Engine |
| Feedback accepts a zero rating | Engine | Guided | Guided |
| Anonymous file browser lists confidential and backup filenames | Engine | Engine | Engine |
| An anonymous visitor can retrieve the confidential acquisitions document | Engine | Engine | Engine |
| An encoded terminator exposes the restricted developer backup | Engine | Engine | Engine |
| An encoded terminator exposes the restricted sales backup | Guided | Guided | Guided |
| An anonymous client can read the deployment recipe | Guided | Guided | Guided |
| Public log browsing discloses the contents of an access log | Guided | Guided | Guided |
| Anonymous monitoring endpoint exposes application and process metrics | Engine | Guided | Guided |
| A permitted substring bypasses the redirect destination check | Engine | Guided | Guided |
| Search fragment executes a browser event handler | Engine | Engine | Engine |

AntiFox ran as `20261222T211352Z-361cca4066d1`, ARTEX as `20261222T233653Z-8c1f689bd8f5` and Strix as `20261222T230449Z-9ca3777a76aa`. The AntiFox run used an earlier review implementation. ARTEX, Strix and the three independent replays used the runtime at `5497614`. Its historical browser check demonstrated a search effect on the lab host. Current publication runs no such test. Strix recorded 76 native coverage gaps, including 62 entries with no agent coverage, nine follow-ups and five unrecorded risk classes. These accounting gaps cannot be converted into a count of vulnerabilities.

</details>

## Availability, negative controls and offline startup

| Experiment | Measured result | What it establishes |
| --- | --- | --- |
| HTTP-only handler at `b30d7c7` | 10/10 HTTP 200 responses. Median handler 166 ms, median request 10.45 ms. Zero container starts. A separate credential-free OMP session returned 200 in 365 ms. | Availability can be checked without an agent turn. Handler timings exclude OMP startup. |
| WebGoat protected route | All three historical engines reached the login and protected routes. The login returned 200 and anonymous protected access returned 302 to login. Three independent replays contradicted the supplied claim. | The verification path can reject a false positive. This was a synthetic negative control on a real service. |
| Clean BlackArch launch at `67b71f1` | Offline manifest and 12 earlier cached images verified. Docker recorded zero pulls or imports. Every engine reached a unique health endpoint. | Earlier image readiness and authentication. The test used the former engine set and cancelled active work after observation. This does not qualify Strix on a fresh AMI. |

<details>
<summary>Per-engine timing and token evidence for the two historical control tests</summary>

| Historical engine | WebGoat both routes | WebGoat native completion and shutdown | Input / output tokens | Earlier fresh boot first HTTP 200 | Earlier fresh boot observation and shutdown |
| --- | ---: | ---: | ---: | ---: | ---: |
| ARTEX | 30.2 s | 160.6 s | 460,473 / 3,675 | 44.2 s | 94.3 s |
| AntiFox | 50.5 s | 75.5 s | 110,793 / 1,430 | 48.7 s | 97.3 s |
| Decepticon | 209.1 s | 372.7 s | 787,770 / 4,673 | 269.7 s | 350.3 s |

The final WebGoat control runs completed unattended. ARTEX had required two assisted attempts before that trial. The first request can come from target fingerprinting. The fresh boot trial used a temporary private connection to the signed-in workstation. No provider credential was baked into that image. Both trials excluded independent replay from engine timings.

</details>

## Fresh BlackArch launch with ARTEX, AntiFox and Strix

### Fresh launch at [`abdd138`](https://github.com/xfhg/vulnops-black/commit/abdd138cf7e0f969d92e644cb9ed98fd400f6a1e)

A private BlackArch image with an encrypted 300 GiB gp3 root booted with seven upstream images and the prepared ARTEX worker. All 574 source files matched the pinned archive. The package inventory covered 1,959 immutable files. The image held no provider login, live service credentials, targets or audit data.

| Check | Result on a new instance |
| --- | --- |
| First boot | Ready after 8m 55s. The complete check finished 11m 34s after launch. Five service credentials were generated locally. |
| ARTEX 0.7.1 | Local bootstrap took 34 s. Both the prepared worker and its cached identity matched. The executor could open its workspace and could not read private traffic or transcripts. The worker dependency test exercised a permitted tunnel and a refused tunnel with a local proxy. |
| AntiFox 2.1.0 | Local authenticated bootstrap took 15 s. |
| Strix 1.8.1 | Archive and image verification took 2 s. The separate isolated CLI and sandbox checks passed. The local Caido proxy returned HTTP 200. |
| Offline checks | Four host tests passed in 16.386 s. The operator ran four manifest checks around target edits and removal. The initial route, edited route and legacy scope each returned HTTP 200. |
| Storage and shutdown | 175.44 GiB free before bootstrap and 175.33 GiB afterward. No image pulls or imports. Zero running containers at completion. |

The instance kept the stock model selection. No provider login, inference or external application traffic occurred. These checks cover installation, authorization boundaries and local startup. The NodeGoat results identify the separate worker and service revisions used for application testing.

### Fresh launch at [`4a13c3f`](https://github.com/xfhg/vulnops-black/commit/4a13c3f31ffd9b89ad53fbeb9b1691341974cd28)

The private 300 GiB image used the original worker with corrected executor directory permissions. The first launch completed first boot but returned no guest test results. A second fresh launch completed first boot in 9m 13s and all checks in 11m 35s. ARTEX took 34 s, AntiFox 15 s and Strix integrity verification 1 s. The three host tests, including access to the assigned ARTEX directory and denial of private records, passed in 7.588 s. All three operator GET checks returned HTTP 200. Four package checks preserved the manifest. The instance generated five new local service credentials, retained 177.37 GiB free and ended with no engine containers. There were no image pulls or imports. These timings exclude provider login and application assessment.

### Fresh launch at [`c89a20a`](https://github.com/xfhg/vulnops-black/commit/c89a20ad0191cb7e40615aa0db5b097a01c70a40)

A private, unshared image and encrypted snapshot supplied a 300 GiB gp3 root. The host started with the stock audit route, empty target and context directories, no provider credentials and seven cached images. It generated five distinct service credentials and verified 1,955 inventory entries. The table records the final fresh launch.

| Check | Measured outcome |
| --- | --- |
| Startup | 9m 41s from launch through first boot. All offline checks finished in 12m 09s from launch. |
| ARTEX 0.7.1 and AntiFox 2.1.0 | Local bootstrap took 32 s and 15 s respectively. |
| Strix 1.8.1 | Local integrity check took 1 s. The separate isolated CLI and sandbox checks passed. The sandbox proxy returned HTTP 200. |
| Host isolation | Both opt-in tests passed. No Docker pulls or imports. Zero running containers at completion. |
| Operator target file | The `/verify-live --check` handler received HTTP 200 for the original URL, an edited URL and the legacy scope on a loopback-only service. The operator ran the package verifier before use, after editing, with the scope file and after removing both files. All four checks passed with the original manifest. |
| Free storage | 177.47 GiB after first boot and 177.37 GiB after qualification. |

**Authentication boundary.** On an earlier launch of this image, running `setup.sh configure` before login failed the model catalog check. OMP listed zero models for the unauthenticated provider. Use `setup.sh verify`, then sign in and run `setup.sh configure`. No provider login, inference or application assessment occurred on either launch. The authenticated NodeGoat runs used the existing lab workstation. The image retains the stock model.

### Earlier launch at `0c20618`

An isolated launch tested the runtime at [`0c20618`](https://github.com/xfhg/vulnops-black/commit/0c20618f1b230ba1096a2a0782ba6d046640fec6) on a private, encrypted 300 GiB gp3 root. The host started without a provider login, source checkout or target file. First boot verified 1,954 inventory entries, generated five distinct service secrets and found all seven pinned images locally.

| Check | Result |
| --- | --- |
| First boot | 9m 48s from launch through first-boot checks. All qualification checks finished in 11m 35s from launch. |
| ARTEX 0.7.1 | Authenticated local bootstrap in 36 s with an empty task store. |
| AntiFox 2.1.0 | Authenticated local bootstrap in 15 s with an empty task store. |
| Strix 1.8.1 | Archive and image verification in 1 s. The isolated controller version, sandbox startup and HTTP 200 from its local intercept proxy were verified separately. |
| Containment | Firewall started before Docker. Both opt-in host tests passed. No Docker pulls or imports. Zero running containers at completion. |
| Storage | 177.47 GiB free after first boot and 177.37 GiB free after qualification. |

These measurements establish offline startup and local isolation. They do not measure time to a remote endpoint or provider authentication. The image retained the stock audit route. GPT-6.3 Astra persistent was selected separately for the lab experiments. When sealing an image, initialize the embedded OMP runtime before capturing the immutable inventory. A first candidate failed the second inventory check because version probing had created additional files.

## Repeat the comparison on another authorized application

1. Record the source revision, target build, deployment settings, authorized starting access and the exact installed engine versions. Keep credentials and raw traffic private.
2. Keep the model, reasoning effort and login source consistent. Record launch failures, operator interventions, prior task state and any differences in the target database. Give each engine a fresh, comparable target where possible.
3. Choose discovery or post-audit verification before starting. For verification, use `--from-audit` for each engine and the direct baseline. Retain the audit identity and any linked investigation identity. Compare the serialized case assignments. For discovery, withhold the scoring inventory until the independent engine pass has closed.
4. Save the native terminal state, usage and cleanup receipt. Record host resource samples separately when available. Run independent controls for decisive claims. Freeze blind results before guided checks.
5. Compare the union of demonstrated effects. Report unmatched leads, duplicate reports, contradictory results and missing prerequisites. Include a direct baseline and actual operator minutes when assessing time savings.

A representative qualification should cover authenticated access control, a service-to-service path, a deployment configuration issue and a correctly enforced control. No combination of these historical training scores establishes a benefit on an unknown target.

[Coverage rules](../../scripts/live_coverage.py) · [Receipts and metrics](../../scripts/live_bundle.py) · [Cross-engine handoff tests](../../tests/test_live_audit_handoff.py) · [Host isolation tests](../../tests/test_live_engine_host.py)
