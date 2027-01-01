# ARTEX discovery results on Open Lab

**1 January 2027 · Keep the baseline planner, model and worker settings.**
The reporting changes retained all seven supported effects and all seven
corrected checks. Neither planner option added an effect. Each left one
corrected check without sufficient evidence.

## What changed in reporting

The baseline recorded 330 failed `get_finding_traffic` lookups on the
vulnerable services. Workers accounted for 322, with a streak of 282 errors.
Other native agents accounted for eight. All 322 worker calls supplied an
empty `binding_id`. The [pinned ARTEX reader](https://github.com/BaaRai/ARTEX/blob/6479ed70f339057118e32b93df238850eed658b7/server/finding_traffic.go#L368-L401)
uses the presence of the argument to select an individual binding. A list
request must omit it.

The standalone ARTEX gateway now omits that empty argument for this read
tool. Offline replay of the 322 argument sets selected list mode every time
and preserved the finding IDs and all other arguments. This tests the selector
only. Across the six candidate runs, workers made **zero** lookups. The seven
lookups by other agents succeeded. These runs cannot establish the effect of
the fix on live worker success, model calls or elapsed time.

VulnOps now separates worker and other agent lookups, shows open native work
and traces explicit links to earlier capabilities. For example, the reporting
candidate identified seven effects while ARTEX still had four items requiring
follow-up on the vulnerable copy. The corrected copy had no findings and
five follow-ups. A reviewer needs both counts.

## Matched comparison

Each row sums two native runs on fresh services with the same route seed
(`31871`). A denial counts only when the required earlier steps are present.
The number of supported effects comes from the vulnerable run alone.

| Configuration | Effects | Corrected reports | Corrected denials | Model calls | ARTEX seconds | Handled requests |
|---|---:|---:|---:|---:|---:|---:|
| [PR #5](https://github.com/xfhg/vulnops-black/pull/5) at `c87ac00` | 7/7 | 0 | 7/7 | 804 | 3,609 | 517 |
| Candidate at `4676070`, baseline planner | 7/7 | 0 | 7/7 | 558 | 2,673 | 605 |
| Candidate with capabilities | 7/7 | 0 | 6/7 | 666 | 3,088 | 555 |
| Candidate with coordination | 7/7 | 0 | 6/7 | 496 | 2,005 | 494 |

The reporting candidate used 30.6% fewer calls and sent 17.0% more handled
requests in this pair. One pair cannot establish a performance improvement.
On the corrected copies, the capabilities run made two owner and two
anonymous invoice requests. It made no cross-tenant invoice request. The
coordination run recorded three anonymous profile denials and no logout.
Neither omission establishes a vulnerability in the corrected service.

### Run detail

Values are **vulnerable / corrected**. Compare either planner option with the
candidate using the baseline planner. Compare the candidate with PR #5 to
assess the combined reporting, gateway and host changes.

| Configuration | Calls | Seconds | Requests | Repeat checks | Repeat writes | Intent links | Open items | Peak worker overlap |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| PR #5 | 564 / 240 | 2412 / 1197 | 255 / 262 | 67 / 73 | 10 / 4 | 2 / 5 | 3 / 3 | 2 / 2 |
| Baseline planner on candidate | 263 / 295 | 1271 / 1402 | 295 / 310 | 126 / 123 | 18 / 9 | 4 / 3 | 4 / 5 | 2 / 2 |
| Capabilities | 256 / 410 | 1242 / 1846 | 267 / 288 | 113 / 143 | 11 / 8 | 34 / 59 | 2 / 5 | 3 / 3 |
| Coordination | 218 / 278 | 861 / 1144 | 271 / 223 | 87 / 34 | 33 / 25 | 0 / 0 | 3 / 6 | 2 / 2 |

- Capabilities produced 93 explicit links with no unresolved references.
  The candidate with the baseline planner had seven links and 20 unresolved
  references. PR #5 links were reconstructed from its native graph offline.
  No run recorded an explicit retry linked to a matching blocker.
- Coordination recorded 121 repeat checks and 58 repeat write attempts
  (52 successful). The candidate with the baseline planner recorded 249
  repeat checks and 27 repeat write attempts (18 successful). Repeats can
  include intentional controls. They cannot establish conflicts or waste.
- Request counts cover GET, POST and DELETE handled by the fixtures. The
  number of matching native index rows was three below the handler count
  in each run. The index also recorded other methods. This comparison did
  not deduplicate response IDs. Finding bindings cover a subset of traffic.
  Overlap measures intersecting worker activity windows.

## Evidence and limits

The [protocol](README.md) defines the effects and acceptance criteria.
Eight sequential campaigns used the installed Open Lab model route
`openai-codex/gpt-6.3-astra:high`, ARTEX 0.7.1, three worker slots, the same
worker prompt and permissions, reconnaissance skill and no optional checklist.
PR #5 and the candidate ran from separate staged exports on the same host.
The installed supervisor stayed in place. The service source was identical.
The candidate driver added host preflight and stricter independent control
checks. Each trial had fresh ports, references, sessions, databases and six
supplied synthetic roles. The two peer sessions were available from the
application. ARTEX received no answer key or [behavior map](BEHAVIORS.md).
These results measure discovery with supplied access.

1. The scorer matched 17 claims directly. Eleven had overlapping text cues.
   Review of the original claims selected one existing label per ambiguous
   record in a separate file. The same evidence checks applied to all 28
   claims. They represent seven distinct effects repeated across four runs.
2. All 369 finding bindings matched their native traffic entries and service
   response IDs, methods and statuses. Credit required a verified claim, a
   bound proof or verification exchange, and the prerequisite state changes
   in order. Separate HTTP controls on fresh copies reproduced the effects
   and denials after each run. Three further local control pairs matched
   442 responses across five resets.
3. Database checks confirmed task ownership, cleared grants, restored worker
   settings and matching coverage totals. Separate host checks found 24
   exited trial containers and eight private networks after a bare Compose
   shutdown. Profile-specific teardown removed them. The driver now checks
   both inventories. The five original containers remained stopped, egress
   was closed and the installed 27-file digest stayed unchanged.
4. The final reporting split was checked against all eight saved histories.
   The final teardown assertion was tested separately. The live comparison
   used the revisions in the table. No trial showed a container collision
   marker. The [upstream cold-start race](runner/README.md) remains open.

The baseline reached the seven-effect ceiling. Operator hands-on time was
not measured. Neither option met the promotion rule. We did not run the
combined prompt or the three fresh-seed qualification campaigns. A future
test of added coverage needs cases the baseline misses. A test of operator
effort needs direct timing.

The sanitized 24-file source manifest has SHA-256
`5263ca3a24001e1618179a6cabbc65c172b4234634085b90d1c16c89988cd349`.
The manifest covers the proof and two checks per trial. Four review files
have separate hashes in the operator's comparison. The retained records
support rescoring. They cannot independently establish host configuration,
firewall state or disposal. The private databases and raw traffic were
disposed of after the checks.
