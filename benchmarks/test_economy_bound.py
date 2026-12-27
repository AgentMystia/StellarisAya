import json
from copy import deepcopy
import unittest

from . import economy_bound as b


class TestEconomyBound(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = b.ROOT/"evidence/economy-bound"
        cls.plan = json.loads((cls.folder/"plan.json").read_bytes())
        cls.raw = (cls.folder/"raw.jsonl").read_bytes()

    def test_unmodified_outputs_and_plan(self):
        report = b.summarize(self.plan, self.raw)
        self.assertEqual(report, json.loads((self.folder/"report.json").read_bytes()))
        self.assertFalse(report["decision"]["timing_only"])
        self.assertTrue(report["decision"]["regression"])
        self.assertIn("resource/miss/4", report["batches"]["ordinary"]["comparisons"]["OW"]["loss"])
        self.assertFalse(report["decision"]["additional_long"])

    def test_bind_proof(self):
        raw = (self.folder/"proof.json").read_bytes()
        self.assertEqual(b.build.digest(raw), self.plan["proof"])
        data = json.loads(raw)
        self.assertEqual(data["original"], b.ORIGINAL)
        self.assertEqual(data["template"], b.build.digest(b.proof.template().encode()))
        for k, program in data["entries"].items():
            for name, site in program["checks"].items():
                steps = site["proof"]["status"]
                self.assertEqual(len(steps), 15 if name == "econ_category" else 23)
                self.assertEqual({x["status"] for x in steps.values()}, {"unsat"})
                if k == "W":
                    self.assertEqual({n:r["result"] for n,r in site["negative"].items()},
                                     {"hit":"sat", "bound":"sat"})
        for group in data["signals"].values():
            self.assertEqual(set(group), set("OTW"))
            self.assertEqual(len({x["signals"] for x in group.values()}), 1)

    def test_reject_partial_reused_or_changed_observations(self):
        rows = list(map(json.loads, self.raw.splitlines()))
        for k, v in (("pid", rows[5]["pid"]), ("mode","amounts"), ("key","T"),
                     ("code",1), ("answers","changed"), ("cycle",3), ("slot",1)):
            with self.subTest(k=k):
                bad = [rows[0] | {k:v}] + rows[1:]
                with self.assertRaises(ValueError):
                    b.records(self.plan, b"".join(map(b.encode, bad)))
        with self.assertRaises(ValueError):
            b.records(self.plan, b"".join(map(b.encode, rows[:-1])))
        rows[5]["ns"][4] += 1
        with self.assertRaisesRegex(ValueError, "raw process"):
            b.records(self.plan, b"".join(map(b.encode, rows)))

    def test_changed_schedule(self):
        plan = deepcopy(self.plan)
        plan["order"][0] = plan["order"][1]
        with self.assertRaisesRegex(ValueError, "different trial"):
            b.records(plan, self.raw)
