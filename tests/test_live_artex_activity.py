"""Task-owned ARTEX 0.7.1 capability and repeated-work evidence, without live services."""
import json
import unittest

from test_live_artex_evidence import Orders, PRIVATE, RUNS
from live_artex_evidence import collect_artex_evidence
from live_contract import checked_publication, digest, locks
from live_risk import reporting, report_lines
from live_supervisor import new_receipt


def node(number, kind, payload, origin="planner", state="confirmed"):
    return {"id": str(number), "type": kind, "origin": origin, "state": state,
            "payload": json.dumps(payload)}


def capability(number, status, verified=False):
    return node(number, "fact", {"subtype": "capability", "status": status, "verified": verified,
                                  "holder": PRIVATE, "object": PRIVATE, "verb": PRIVATE, "evidence": PRIVATE,
                                  "traffic_refs": [PRIVATE] if verified else []})


def intent(number, **attrs):
    return node(number, "intent", dict(summary=PRIVATE, **attrs), state="done")


def edge(src, rel, dst):
    return {"src": str(src), "rel": rel, "dst": str(dst)}


class Graph(Orders):
    def __init__(self):
        super().__init__("1")
        self.nodes = []
        self.edges = []
        self.override = {}
        self.activity = []

    def request(self, method, path):
        prefix = "/api/exploration/activity?task=1&since="
        if method == "GET" and path.startswith(prefix) and path.endswith("&limit=500"):
            since = int(path[len(prefix):].split("&")[0])
            rows = [e for e in self.activity if e["seq"] > since][:500]
            return {"items": rows, "cursor": rows[-1]["seq"] if rows else since}
        prefix = "/api/exploration/nodes?task=1&kind=fact,intent&page="
        if method == "GET" and path.startswith(prefix) and path.endswith("&size=200"):
            page = int(path[len(prefix):].split("&")[0])
            return dict({"items": self.nodes[(page - 1) * 200:page * 200], "page": page, "size": 200,
                         "total": len(self.nodes), "edges": self.edges, "refs": {"9": PRIVATE}}, **self.override)
        return super().request(method, path)

    def event(self, **fields):
        event = dict(seq=len(self.activity) + 1, worker="work#1", intent_id="3", ts="2026-12-28T19:11:10Z",
                     kind="tool_result", tool="get_finding_traffic", is_error=True, summary=PRIVATE,
                     detail=PRIVATE, tool_use_id=PRIVATE, metadata={"binding_id": PRIVATE})
        event.update(fields)
        self.activity.append(event)

    def block(self, task, fact, worker=1, proof=PRIVATE, action="order", start=1, end=3):
        origin = f"work#{worker}"
        payload = dict(summary="[blocked-prerequisite:account] " + action,
                       revisit_condition=PRIVATE, evidence=proof, outcome="blocked")
        blocker = node(fact, "fact", payload, origin=origin)
        self.nodes.extend([intent(task, asset_ids=[7]), blocker])
        self.edges.append(edge(task, "yields", fact))
        self.facts["items"].append(blocker)
        self.facts["total"] += 1
        for second in (start, end):
            self.activity.append(dict(seq=len(self.activity) + 1, worker=origin, intent_id=str(task),
                                      ts=f"2026-12-28T19:11:{second:02d}Z"))

    def collect(self):
        return collect_artex_evidence(self, "1")


class Activity(unittest.TestCase):
    def test_worker_lookup_streak_across_pages_uses_only_tool_results_and_no_text(self):
        graph = Graph()
        for _ in range(169):
            graph.event(kind="tool_use", is_error=False)
            graph.event()
            graph.event(worker="planner")  # Interleaved tasks within this exploration.
        activity = graph.collect()["artex_activity"]
        counts = dict(attempts=169, errors=169, longest_error_run=169, missing_fields=False, sequence_gap=False)
        self.assertEqual(activity["traffic_lookups"], counts)
        self.assertEqual(activity["other_traffic_lookups"], counts)
        self.assertEqual(activity["windows"][0]["traffic_lookups"], counts)
        self.assertNotIn(PRIVATE, json.dumps(activity))
        receipt = new_receipt(dict(run=RUNS["1"], scope={"sha256": digest("orders")}), "artex", locks(), "fixture")
        receipt.update(task_id="1", artex_activity=activity)
        checked_publication(receipt, "live-engine.schema.json", "receipt")
        bundle = dict(receipts=[receipt], observations=[], reviews=[])

        def report():
            return "\n".join(report_lines(reporting(dict(mode="discover"), bundle, []), str))

        self.assertIn("attempts 169 · errors 169", report())
        self.assertIn("169 (`work#1`, intent 3)", report())
        self.assertIn("Other native agents `get_finding_traffic` results · attempts 169 · errors 169", report())
        self.assertNotIn(PRIVATE, report())
        activity["traffic_lookups"]["detail"] = PRIVATE
        with self.assertRaises(ValueError):
            checked_publication(receipt, "live-engine.schema.json", "receipt")
        activity.pop("traffic_lookups")
        activity["windows"][0].pop("traffic_lookups")
        checked_publication(receipt, "live-engine.schema.json", "receipt")
        self.assertIn("`get_finding_traffic` results unknown", report())

    def test_nonworker_lookups_do_not_create_worker_overlap_or_expose_labels(self):
        graph = Graph()
        graph.event(worker=PRIVATE, is_error=False)
        del graph.activity[-1]["intent_id"]
        activity = graph.collect()["artex_activity"]
        self.assertEqual(activity["traffic_lookups"]["attempts"], 0)
        self.assertEqual(activity["other_traffic_lookups"]["attempts"], 1)
        self.assertEqual(activity["other_traffic_lookups"]["errors"], 0)
        self.assertEqual(activity["windows"], [])
        self.assertEqual(activity["peak_overlapping_workers"], 0)
        self.assertNotIn(PRIVATE, json.dumps(activity))

    def test_traffic_lookup_streaks_are_per_worker_and_intent(self):
        graph = Graph()
        graph.event()
        graph.event(worker="work#2")
        graph.event(intent_id="4")
        graph.event(worker="work#2", tool=PRIVATE)
        graph.event()
        graph.event(is_error=False)
        graph.event()
        graph.event(tool="bind_finding_traffic")
        graph.event()
        graph.event(worker="work#2")
        graph.event(intent_id="4")
        graph.event(intent_id="4")
        activity = graph.collect()["artex_activity"]
        self.assertEqual(activity["traffic_lookups"], dict(attempts=10, errors=9, longest_error_run=3,
                                                           missing_fields=False, sequence_gap=False))
        self.assertEqual([(w["worker"], w["intent_id"], w["traffic_lookups"]["longest_error_run"])
                          for w in activity["windows"]], [("work#1", "3", 2), ("work#2", "3", 1), ("work#1", "4", 3)])
        self.assertNotIn(PRIVATE, json.dumps(activity))

    def test_unknown_traffic_results_and_gaps_are_not_successes_or_unbroken_streaks(self):
        for field in ("kind", "tool", "is_error"):
            graph = Graph()
            graph.event()
            del graph.activity[-1][field]
            counts = graph.collect()["artex_activity"]["traffic_lookups"]
            self.assertEqual(counts, dict(attempts=1 if field == "is_error" else None, errors=None,
                                          longest_error_run=None, missing_fields=True, sequence_gap=False))
        graph = Graph()
        graph.event(is_error=False, seq=200)
        self.assertEqual(graph.collect()["artex_activity"]["traffic_lookups"],
                         dict(attempts=1, errors=0, longest_error_run=0, missing_fields=False, sequence_gap=False))
        graph.event(seq=201)
        graph.event(seq=202, is_error=1)
        graph.event(seq=203)
        graph.event(seq=205, kind="text", worker="planner")
        graph.event(seq=206)
        activity = graph.collect()["artex_activity"]
        self.assertEqual(activity["traffic_lookups"], dict(attempts=5, errors=3, longest_error_run=1,
                                                           missing_fields=True, sequence_gap=True))
        receipt = dict(engine="artex", task_id="1", observation_count=0, artex_activity=activity)
        review = reporting(dict(mode="discover"), dict(receipts=[receipt], observations=[], reviews=[]), [])
        self.assertIn("lower bounds due to missing activity fields and gaps in activity IDs",
                      "\n".join(report_lines(review, str)))
        graph.event(seq=206)
        self.assertNotIn("artex_activity", graph.collect())

    def test_only_prior_task_local_planner_facts_establish_capability_links(self):
        graph = Graph()
        graph.nodes = [capability(1, "held", True), capability(2, "required"), capability(3, "closed"),
                       capability(4, "held"), dict(capability(5, "held"), origin="work#1"),
                       intent(6, gains=[2, "2", {"verb": PRIVATE, "object": PRIVATE}],
                              consumes=[1, 3, 5, "7", True]), capability(7, "required"),
                       dict(intent(8, consumes=[3]), origin="human")]
        evidence = graph.collect()
        work = evidence["artex_work"]
        self.assertEqual(work["capabilities"], dict(held=2, verified=1, required=2, closed=1))
        self.assertEqual(work["intents"], dict(planner=1, with_gains=1, with_consumes=1, unresolved_references=4))
        self.assertEqual([(link["intent_id"], link["capability_id"], link["relation"]) for link in work["links"]],
                         [("6", "2", "gains"), ("6", "1", "consumes"), ("6", "3", "consumes")])
        self.assertNotIn(PRIVATE, json.dumps(evidence))
        receipt = new_receipt(dict(run=RUNS["1"], scope={"sha256": digest("orders")}), "artex", locks(), "fixture")
        receipt.update(task_id="1", artex_roles=["tenant_a", "tenant_b"], observation_count=2, **evidence)
        receipt["artex_profile"] = dict(profile="vulnops-unattended-v1", worker_prompt_version=2,
                                        worker_prompt_sha256=digest(PRIVATE), visible_skills=["api-recon"],
                                        api_security=False, planner_guidance="combined")
        checked_publication(receipt, "live-engine.schema.json", "receipt")
        obs = [dict(id=str(n), engine="artex", task_id=tid, traffic_refs=[dict(id=ref) for ref in refs])
               for n, (tid, refs) in enumerate([("1", ["same"]), ("1", ["same", "other"]), ("2", ["foreign"])])]
        review = reporting(dict(mode="discover"), dict(receipts=[receipt], observations=obs, reviews=[]), [])
        task, = review["native_coverage"]["artex"]["tasks"]
        self.assertEqual(task["bound_exchanges"], 2)
        self.assertEqual(task["mode"], "account_assisted_discovery")
        self.assertIsNone(review["outcome_counts"]["reproduced"])
        report = "\n".join(report_lines(review, str))
        for text in ("account-assisted discovery", "Planner guidance · combined", "Dependencies on capabilities marked closed · 1",
                     "Total target requests unknown", "ARTEX verification flags · 1"):
            self.assertIn(text, report)
        self.assertIsNone(task["target_requests"])
        self.assertIsNone(task["state_conflicts"])
        foreign = dict(receipts=[receipt], observations=obs, reviews=[], owners={"0": {"id": "different-run"}})
        self.assertIsNone(reporting(dict(mode="discover"), foreign, [])["native_coverage"]["artex"]["tasks"][0]["bound_exchanges"])
        self.assertNotIn(PRIVATE, report)
        receipt["artex_profile"]["planner_guidance"] = PRIVATE
        with self.assertRaises(ValueError):
            checked_publication(receipt, "live-engine.schema.json", "receipt")

    def test_exact_repeats_are_not_automatically_retries_or_state_conflicts(self):
        graph = Graph()
        graph.block(1, 3, worker=1, start=1, end=5)
        graph.block(2, 4, worker=2, start=2, end=4)
        graph.block(5, 6, worker=2, start=5, end=7)
        graph.block(7, 8, proof="different", start=8, end=10)
        graph.block(9, 10, proof="", start=11, end=13)
        graph.block(11, 12, action="invoice", start=14, end=16)
        graph.edges.extend([edge(3, "derived_from", 5), edge(6, "derived_from", 7), edge(8, "derived_from", 9)])
        counts = graph.collect()["artex_work"]["blocked_work"]
        self.assertEqual(counts, dict(repeated_facts=4, linked_retries=3, same_evidence=1,
                                      changed_evidence=1, unknown_evidence=1, overlapping_pairs=1, unclassified=0))
        graph.activity = []
        self.assertIsNone(graph.collect()["artex_work"]["blocked_work"]["overlapping_pairs"])
        graph.edges.append(edge(2, "yields", 3))  # Ambiguous ownership.
        self.assertEqual(graph.collect()["artex_work"]["blocked_work"]["unclassified"], 1)
        graph.facts = dict(items=[], total=0)  # Partial reads cannot claim no retries.
        self.assertIsNone(graph.collect()["artex_work"]["blocked_work"])

    def test_unavailable_or_inconsistent_node_history_never_becomes_zero(self):
        graph = Graph()
        graph.nodes = [intent(n) for n in range(202, 2, -1)] + [capability(1, "held", True)]
        self.assertEqual(graph.collect()["artex_work"]["capabilities"]["held"], 1)
        for override in (dict(total=2010), dict(total=202), dict(page=1), dict(task_id=9), dict(edges=None)):
            graph.override = override
            self.assertNotIn("artex_work", graph.collect())
        graph.override = {}
        for invalid in (dict(capability(1, "held"), inherited=True), dict(capability(1, "held"), source_task_id="9"),
                        capability(2, "required", True), capability(3, "held"), dict(intent(1), payload="malformed")):
            graph.nodes[-1] = invalid
            evidence = graph.collect()
            self.assertNotIn("artex_work", evidence)
            self.assertIn("artex_ledger", evidence)

    def test_historical_and_mismatched_tasks_stay_unknown(self):
        receipt = dict(engine="artex", observation_count=0, task_id="3", **Graph().collect())
        bundle = dict(receipts=[receipt], observations=[], reviews=[])
        review = reporting(dict(mode="discover"), bundle, [])
        task, = review["native_coverage"]["artex"]["tasks"]
        self.assertIsNone(task["work"])
        self.assertEqual(task["mode"], "discovery")
        receipt.update(artex_roles=[], task_id="1")
        self.assertEqual(reporting(dict(mode="discover"), bundle, [])["native_coverage"]["artex"]["tasks"][0]["mode"],
                         "autonomous_discovery")
        self.assertEqual(reporting(dict(mode="verify"), bundle, [])["native_coverage"]["artex"]["tasks"][0]["mode"],
                         "verification")
