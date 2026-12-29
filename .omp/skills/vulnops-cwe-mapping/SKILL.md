---
name: vulnops-cwe-mapping
description: Optional root cause classification during synthesis and independent source review.
---

# Classify a supported weakness

Finish the evidence assessment first. A label never establishes or rules out a
finding. Leave classification absent if the offline catalog, evidence or review
is unavailable. Do not start another phase or modify earlier reports.

Use `python3 scripts/cwe_catalog.py search "root cause"`, then `show ID` and
`check ID` on that script. Use the returned catalog version. Choose the most
specific supported weakness in View 1003 or its descendants. Omit discouraged,
prohibited, deprecated or obsolete entries and categories.

## Synthesis

For code, propose one primary relation. For chains, cover every step in
primitive order with role `step` and the matching primitive ID. Only cite exact
source lines or evidence already in the current finding. Use the authorized
source view. Never inherit a label from another audit. The harness derives
secret and dependency labels from its rule and matching package advisory.

Example of a single code proposal in `cwe_relations`:

```json
[{"cwe_id":89,"role":"primary","primitive_id":null,"source":"model","rationale":"An unbound input changes the query structure.","evidence_refs":["source.py:2"],"review":"proposed","corrected_from":null,"catalog_version":"5.0"}]
```

## Independent review

Review only the effective finding. Reconsider the proposal after any change
to the proof. Supply `cwe_reviews` in the same order, matching each role and
primitive ID. Each entry needs an outcome, CWE ID, reason and evidence references.
Confirm the proposed ID with `confirmed`, replace it with a supported different
ID using `corrected`, or use `no_precise_cwe` and a null ID when the evidence
supports no precise mapping. A label correction alone never changes the
finding status. Do not invent a mapping to complete an assignment.
