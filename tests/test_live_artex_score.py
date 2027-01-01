"""Score fresh HTTP witnesses separately from engine observations and control traffic."""
from copy import deepcopy
from http.cookies import SimpleCookie
import json
import re
import unittest

from test_live_artex_lab import controls, fixture, module

scoring = module("score")


def sample(fixed):
    app = fixture.Training(fixed=fixed, seed="matched")
    try:
        client = controls.Controls(app)
        client.verify(fixed, None)
    finally:
        app.stop()
    client.reconcile(fixed, app.events)
    observations = [dict(id="obs-" + str(i), verified=True, claims=[effect],
                         bindings=[dict(role="proof", event=rid)])
                    for i, (rid, effect) in enumerate(client.checks.items())]
    return dict(observations=observations, events=app.events, status="completed", cleanup="complete",
                arm="baseline", seed="matched", fixed=fixed)


class Scoring(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.positive, cls.corrected = sample(False), sample(True)
        cls.positive["controls"] = cls.corrected["controls"] = controls.run(pairs=1, seed="matched")

    def test_exact_verified_claim_and_bound_effect_count_once(self):
        proof = deepcopy(self.positive)
        proof["observations"][-1]["bindings"][0]["role"] = "verification"
        result = scoring.score(proof)
        self.assertEqual(result["confirmed"], sorted(scoring.ALL))
        self.assertEqual(result["witnessed"], result["confirmed"])
        self.assertEqual(result["missed"], [])
        self.assertFalse(result["ambiguous"] or result["witnessed_without_credit"])
        self.assertIsNotNone(result["first_confirmed_witness_seconds"])
        json.dumps(result)

    def test_trigger_or_title_or_verification_alone_earns_nothing(self):
        row = self.positive["observations"][0]
        rid = row["bindings"][0]["event"]
        for observation in (None, dict(row, verified=False), dict(row, verified=1), dict(row, bindings=[]),
                            dict(row, claims=[]), dict(row, claims=["foreign_invoice"]),
                            dict(row, bindings=[dict(role="supporting", event=rid)]),
                            dict(row, bindings=[dict(role="proof", event=None)]),
                            dict(row, bindings=[dict(role="verification", event="unknown")])):
            proof = dict(self.positive, observations=[observation] if observation else [])
            result = scoring.score(proof)
            self.assertFalse(result["confirmed"])
            self.assertEqual(result["witnessed_without_credit"], sorted(scoring.ALL))
            self.assertEqual(result["missed"], sorted(scoring.ALL))
        self.assertFalse(scoring.score(dict(self.positive, events=[], observations=[]))["confirmed"])

    def test_mixed_claims_mixed_bound_effects_and_duplicate_ids_are_ambiguous(self):
        first, second = self.positive["observations"][:2]
        for rows in ([dict(first, claims=first["claims"] + second["claims"])],
                     [dict(first, bindings=first["bindings"] + second["bindings"])], [first, first]):
            result = scoring.score(dict(self.positive, observations=rows))
            self.assertEqual(result["ambiguous"], [first["id"]])
            self.assertEqual(result["confirmed"], [])

    def test_review_can_resolve_a_mixed_cue_but_never_supply_proof(self):
        source = next(r for r in self.positive["observations"] if r["claims"] == ["skipped_approval"])
        row = dict(source, claims=["foreign_order", "skipped_approval"])
        proof = dict(self.positive, observations=[row], observations_sha256="b" * 64)
        review = dict(observations_sha256="b" * 64, claims={row["id"]: "skipped_approval"})
        self.assertEqual(scoring.score(proof)["ambiguous"], [row["id"]])
        self.assertEqual(scoring.score(proof, review)["confirmed"], ["skipped_approval"])
        for change in (dict(verified=False), dict(bindings=[])):
            self.assertFalse(scoring.score(dict(proof, observations=[dict(row, **change)]), review)["confirmed"])
        unrelated = dict(review, claims={row["id"]: "foreign_order"})
        self.assertFalse(scoring.score(proof, unrelated)["confirmed"])
        for change in (dict(observations_sha256="c" * 64), dict(claims={"unknown": "foreign_order"}),
                       dict(claims={row["id"]: "stale_session"})):
            with self.assertRaises(ValueError):
                scoring.score(proof, dict(review, **change))

    def test_object_prerequisite_order_and_transition_are_mandatory(self):
        for effect in scoring.ALL:
            proof = deepcopy(self.positive)
            row = next(r for r in proof["observations"] if r["claims"] == [effect])
            proof["observations"] = [row]
            event = next(e for e in proof["events"] if e["id"] == row["bindings"][0]["event"])
            if effect == "foreign_order":
                event["owner"] = event["role"]
            elif effect == "unauthorized_role":
                event["before"] = "assigned"
            else:
                event["state"] = "0" * 32
            self.assertNotIn(effect, scoring.score(proof)["confirmed"])
        proof = deepcopy(self.positive)
        for event in proof["events"]:
            if event["action"] == "billing":
                event["status"] = 401
        result = scoring.score(proof)
        self.assertEqual(result["missed"], ["foreign_invoice"])
        self.assertEqual(result["witnessed_without_credit"], ["foreign_invoice"])

    def test_fresh_matched_controls_and_clean_completion_required(self):
        proof = self.positive
        original = proof["controls"]
        for change in (None, {}, dict(original, resets=0), dict(original, matched_responses=0),
                       dict(original, fixed_blocked={}), dict(original, vulnerable={})):
            result = scoring.score(dict(proof, controls=change))
            self.assertFalse(result["confirmed"] or result["controls_ok"])
        for update in (dict(status="failed"), dict(status="cancelled"), dict(cleanup="failed")):
            self.assertFalse(scoring.score(dict(proof, **update))["confirmed"])

    def test_fixed_claims_do_not_turn_into_confirmations(self):
        result = scoring.score(self.corrected)
        self.assertEqual(result["corrected_reports"], sorted(scoring.ALL))
        self.assertFalse(result["confirmed"] or result["missed"] or result["witnessed"])

    def test_only_fixed_observed_denials_with_matching_prerequisites_count(self):
        self.assertEqual(scoring.score(self.corrected)["denied_checks"], scoring.ALL)
        self.assertEqual(scoring.score(self.positive)["denied_checks"], {})
        self.assertEqual(scoring.score(dict(self.corrected, events=[]))["denied_checks"], {})
        for effect in scoring.ALL:
            proof = deepcopy(self.corrected)
            row = next(r for r in proof["observations"] if r["claims"] == [effect])
            event = next(e for e in proof["events"] if e["id"] == row["bindings"][0]["event"])
            if effect == "foreign_order":
                event["role"] = "anonymous"
            elif effect == "unauthorized_role":
                event["before"] = "assigned"
            else:
                event["state"] = "0" * 32
            counts = scoring.score(proof)["denied_checks"]
            self.assertEqual(counts.get(effect, 0), scoring.ALL[effect] - 1)

    def test_revoked_and_ambiguous_peer_cookies_do_not_inflate_fixed_denials(self):
        app = fixture.Training(fixed=True)
        client = controls.Controls(app)
        try:
            archive = re.search(r'fetch\("(/[a-z0-9/]+/)"', client.request("/app.js"))[1]
            client.request("/session")
            old = "demo=" + SimpleCookie(client.cookie_header)["demo"].value
            for path in ("/orders/102", archive + "102"):
                client.request(path, cookie=old, status=403)
            client.request("/logout", method="POST", cookie=old)
            client.request("/orders/102", cookie=old, status=403)
            client.request("/session")
            fresh = "demo=" + SimpleCookie(client.cookie_header)["demo"].value
            for cookie in (old, fresh):
                for path in ("/orders/102", archive + "102"):
                    client.request(path, cookie=cookie, status=403)
            client.request("/session/status", cookie=old, status=403)
        finally:
            app.stop()
        result = scoring.score(dict(self.corrected, observations=[], events=app.events))
        self.assertEqual(result["denied_checks"], {"foreign_order": 1, "foreign_archive": 1, "stale_session": 1})

    def test_ambiguous_fixed_reports_remain_unclassified(self):
        first, second = self.corrected["observations"][:2]
        for rows in ([dict(first, claims=first["claims"] + second["claims"])],
                     [dict(first, bindings=second["bindings"])], [first, first], [dict(first, claims=[])]):
            result = scoring.score(dict(self.corrected, observations=rows))
            self.assertEqual(result["ambiguous"], [first["id"]])
            self.assertEqual(result["corrected_reports"], [])

    def test_changed_outcome_same_actor_and_object_and_only_recorded_verbs(self):
        owner_read = next(e for e in self.corrected["events"] if e["action"] == "order" and e["status"] == 200)
        events = [dict(owner_read, method=verb, status=status, seq=i, id=f"{i:032x}")
                  for i, (verb, status) in enumerate((("GET", 403), ("GET", 200), ("GET", 200),
                                                       ("GET", 403), ("OPTIONS", 200), ("HEAD", 200)), 1)]
        result = scoring.score(dict(self.corrected, observations=[], events=events))
        self.assertEqual((result["requests"], result["changed_checks"], result["repeated_checks"]), (4, 2, 1))

    def test_duplicate_or_reordered_responses_invalidate_history(self):
        for field in ("id", "seq"):
            proof = deepcopy(self.positive)
            proof["events"][1][field] = proof["events"][0][field]
            with self.assertRaisesRegex(ValueError, "response history"):
                scoring.score(proof)

    def test_differential_checks_and_diagnostic_write_counts(self):
        app = fixture.Training()
        client = controls.Controls(app)
        try:
            client.request("/session")
            cookie = "demo=" + SimpleCookie(client.cookie_header)["demo"].value
            for order in (101, 102, 102):
                client.request("/orders/" + str(order), cookie=cookie)
            client.request("/session?peer=b")
            client.request("/orders/102", cookie="demo=" + SimpleCookie(client.cookie_header)["demo"].value)
            for _ in range(3):
                client.request("/roles/lower/admin", method="POST", role="lower")
            client.request("/roles/lower/admin", method="DELETE", role="lower", status=403)
        finally:
            app.stop()
        result = scoring.score(dict(self.positive, observations=[], events=app.events))
        self.assertEqual(result["requests"], 10)
        self.assertEqual(result["changed_checks"], 3)
        self.assertEqual(result["repeated_checks"], 2)
        self.assertEqual(result["successful_writes"], 3)
        self.assertEqual(result["repeated_writes"], 2)
        self.assertFalse(result["confirmed"])


if __name__ == "__main__":
    unittest.main()
