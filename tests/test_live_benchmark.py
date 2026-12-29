import unittest

from live_benchmark import compare, schedule


class Benchmark(unittest.TestCase):
    def test_schedule(self):
        rows = list(schedule(1))
        self.assertEqual(len(rows), 85)
        self.assertEqual(len({tuple(row.values()) for row in rows}), 85)
        self.assertEqual({row["application"] for row in rows if row["version"] == "stage5"}, {"VAmPI", "NodeGoat"})
        self.assertNotEqual(rows[0]["method"], next(schedule(2))["method"])

    def test_material_effect_under_same_id(self):
        d = dict(controls={"account": "matched"}, commit="same", selected=["one"],
                 operator_minutes=8, material=["read"])
        t = dict(d, material=["read", "write", "write"])
        self.assertEqual(compare(d, t)["added_effects"], ["write"])
        self.assertEqual(compare(d, dict(t, controls={}))["result"], "inconclusive")
        self.assertEqual(compare(d, dict(d, operator_minutes=6))["result"], "met")
        self.assertEqual(compare(d, dict(d, operator_minutes=None))["result"], "inconclusive")

    def test_trial_identity_and_frozen_receipt(self):
        import hashlib
        import json
        from pathlib import Path
        import tempfile
        from live_benchmark import BASE, PARITY, PHASES, evaluate
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            entry = dict(next(schedule(1)), commit=BASE, status="complete", controls=dict.fromkeys(PARITY, "fixed"),
                         seconds=dict.fromkeys(PHASES, 2), interventions=0, operator_minutes=2)
            review = dict(outcome="reproduced", reason="verified", executable=True, chain=False,
                          effects=[dict(effect_id="role", receipt="RP-case", material=True, reason="new authority")])
            trials = []
            for name in ("direct", "artex"):
                trials.append(dict(entry, method=name, instance=name, workspace=name, publication=name,
                                   review={"audit:X": review}))
                publication = folder / name
                (publication / "replays").mkdir(parents=True)
                def save(path, value):
                    (publication / path).write_text(json.dumps(value))
                save("metrics.json", dict(comparison=dict(engine=name, mode="verify")))
                save("results.json", dict(run=name, results=[dict(cases=["audit:X"], outcome="reproduced")]))
                save("scope.json", dict(sha256="scope"))
                save("engine-reviews.json", [])
                save("observations.json", [])
                tasks = [] if name == "direct" else [dict(run=name, engine=name, cleanup="complete", scope_sha256="scope")]
                save("engine-runs.json", dict(receipts=tasks))
                save("case-replays.json", [dict(cases=["audit:X"], replays=["RP-case"])])
                (publication / "replays/RP-case.py").write_text("print(1)")
                save("replays/RP-case.json", dict(id="RP-case", run=name, scope_sha256="scope", exit_code=0,
                     limitation="", result=dict(outcome="reproduced", response_urls=["http://fixture"]),
                     helper_artifact="replays/RP-case.py", script_sha256=hashlib.sha256(b"print(1)").hexdigest()))
            path = folder / "trials.json"
            path.write_text(json.dumps(trials))
            output = evaluate(path)
            self.assertEqual(output["trials"][-1]["operator_value"]["result"], "not_met")
            trials[1]["instance"] = "direct"
            path.write_text(json.dumps(trials))
            with self.assertRaisesRegex(ValueError, "shared"):
                evaluate(path)
            trials[1]["instance"] = "artex"
            path.write_text(json.dumps(trials))
            # A distinct effect may be proven even when the original claim stays open.
            case = "audit:X"
            measured = dict(case=case, effect="delegation", authority="peer", consequence="new role")
            extra = dict(outcome="reproduced", relationship="additional_consequence",
                         origins=[dict(case=case)], replays=["RP-extra"], effect="delegation",
                         proof={"authority": "peer", "consequence": "new role"})
            save("results.json", dict(run=name, results=[dict(cases=[case], outcome="unresolved")],
                                      related_discoveries=[extra]))
            save("case-replays.json", [dict(cases=[case], replays=[])])
            (publication / "replays/RP-extra.py").write_bytes(b"print(1)")
            replay = json.loads((publication / "replays/RP-case.json").read_text())
            replay.update(id="RP-extra", helper_artifact="replays/RP-extra.py")
            replay["result"]["observation"] = json.dumps(dict(related=[measured]))
            save("replays/RP-extra.json", replay)
            effect = dict(effect_id="new role", receipt="RP-extra", material=True, reason="delegated role")
            trials[1]["review"] = {case: dict(review, outcome="unresolved", effects=[effect, effect])}
            path.write_text(json.dumps(trials))
            changed = evaluate(path)["trials"][1]
            self.assertEqual(changed["counts"]["unresolved"], 1)
            self.assertEqual(changed["operator_value"]["added_effects"], ["new role"])
            measured.update(case="wrong")
            replay["result"]["observation"] = json.dumps(dict(related=[measured]))
            save("replays/RP-extra.json", replay)
            with self.assertRaisesRegex(ValueError, "unmeasured"):
                evaluate(path)
            (publication / "replays/RP-extra.py").write_text("changed")
            with self.assertRaisesRegex(ValueError, "invalid replay"):
                evaluate(path)
