# Reported behaviors and Open Lab evidence

Reviewed 1 January 2027 against ARTEX 0.7.1. [The versioned map](behaviors.json)
keeps all 58 behaviors in the order of the [StopARTEX index](https://stopartex.com/ttps).
The index attributes 37 to an engine and 21 to a person acting or directing it.
Some reports have uncertain attribution. These labels describe external
reports. They give no VulnOps test credit or authorization.

## What the evidence supports

Three broad behaviors have historical demonstrations on disposable applications.
The [Juice Shop evidence](../BENCHMARKS.md#owasp-juice-shop-2050) includes
privileged registration and a cross-owner edit. The
[VAmPI evidence](../BENCHMARKS.md#vampi-blind-api-discovery) and
[PR #5 pilot](https://github.com/xfhg/vulnops-black/pull/5) include application
access failures. These effects do not establish every technique associated
with their rows. A single result can inform several rows. Do not sum rows
as a detection score.

| Local evidence | What it establishes |
|---|---|
| Autonomous | An engine lead without supplied accounts or an answer list. The pilot found the order issue this way. |
| Supplied | Two approved synthetic tenants enabled the invoice result. This demonstrates use of supplied access only. |
| Guided | A later check identified an additional basket insertion effect. It earns no blind discovery credit. |
| Independent | Separate replay can confirm an earlier lead. A control implementation alone records a test design. |
| Configuration, fixture or scope | Operator setup, available test cases or a boundary. None establishes engine discovery. |

Phase 2 has **three synthetic comparisons** for client-derived routes, access
failures and simulated changes. Two further comparisons use narrow analogues.
Operators supply disposable tenant access. A simulated badge represents a role
change after registration. No compromised credentials or actual privileged
accounts are involved. The other **53 rows are excluded**. The seven named
checks in the [scorer](score.py) overlap across these five rows.
The map stays outside worker inputs. The [Open Lab results](RESULTS.md)
record Phase 2 evidence by effect. They do not validate entire behavior rows.

## Why Navigator counts differ

The [Navigator feed](https://stopartex.com/feeds/attack-navigator.json) describes
85 techniques. The array contains **83 technique–tactic pairs for 82 unique
IDs**. T1098.003 occurs under two tactics. The index has 90 behavior-to-ID
links. The feed points to 56 of 58 behaviors and omits seven links, while
retaining every ID somewhere in the array. [Mass email](https://stopartex.com/ttps#mass-email)
has no ID on the page. [NemesIIS](https://stopartex.com/ttps#nemesiis) shares
T1190 with another entry. The map lists all seven omissions under
`sources.navigator.missing_links`.

## Verify the snapshot

Run `python3 -m unittest discover -s tests -p test_live_artex_behaviors.py`
from the repository root. The test works offline. On refresh, compare both
sources and review changed rows before updating the version and hashes.
Use compact UTF-8 JSON arrays for each SHA-256 digest.

- Page rows contain the anchor, reported actor and sorted distinct IDs in index order.
- Feed rows contain the linked anchor, ID and tactic, sorted lexicographically.

The map records pilot run IDs, receipt hashes and the digest of the archived
`Open-Lab-ARTEX-benchmark.json`. The offline check validates the mapping.
It cannot reconstruct discarded native records or verify upstream changes.
