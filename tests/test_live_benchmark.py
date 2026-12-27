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
