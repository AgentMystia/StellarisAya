"""Lock in the register and fault witnesses for two kinds of direct entry."""
import json
from pathlib import Path
import unittest

from patcher.index_step import GETTERS,IDENTITY
from . import index_step as trial


class Getters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=json.loads((Path(__file__).resolve().parents[1]/"evidence/index-step.json").read_bytes())

    def test_slots_and_queries(self):
        summary=self.data["structure"]
        self.assertEqual(set(summary),set(IDENTITY))
        for key,identity in IDENTITY.items():
            p=summary[key]
            self.assertEqual(p["identity"],identity)
            self.assertEqual(p["incoming"],summary["O"]["incoming"])
            self.assertEqual(p["frames"],summary["O"]["frames"])
            for t,start,pc,_ in GETTERS:
                q=p["checks"][str(t)]
                self.assertEqual((q["entry"],q["at"]),(hex(start),hex(pc)))
                self.assertTrue(all(item["status"]=="unsat" for item in q["incoming"].values()))
                checks=q["instruction"]
                self.assertEqual(checks["after_mask"]["status"],"unsat")
                self.assertEqual(checks["direct"]["status"],"sat" if key=="N" else "unsat")
                if key=="N":
                    self.assertEqual(checks["direct_set"]["status"],"unsat")
        self.assertEqual(self.data["refs"]["actual_rip_operands"],0)

    def test_replay(self):
        self.assertEqual(len(list(trial.fixtures())),196)
        for t,start,pc,_ in GETTERS:
            data=self.data["replay"][str(t)]
            self.assertEqual(data["cases"],dict(initial=91,publish=90))
            self.assertEqual(data["visits"],dict(step=3357,memory=1420,visited=112))
            self.assertEqual(sum(data["failures"].values()),15)
            self.assertEqual(data["failures"][hex(pc+6)],8)
            for x,diff in data["direct"].items():
                self.assertEqual(diff,["N"] if int(x,16)>trial.ID else [])
            controls=self.data["controls"][str(t)]
            self.assertEqual(len(controls),3)
            for v in controls.values():
                self.assertEqual(v["test"]["status"],"sat")
                self.assertNotEqual(v["fault"],v["fallback"])

    def test_generation_controls(self):
        self.assertEqual(trial.oracle({"number":1,"limit":1}),trial.OTHER)
        self.assertEqual(trial.oracle({"number":0xff000001,"limit":2}),trial.ITEM)
        self.assertEqual(trial.oracle({"number":trial.ID,"limit":trial.TOP}),trial.OTHER)
        self.assertEqual(trial.oracle({"number":1,"other":True}),trial.ITEM)
        self.assertEqual(trial.oracle({"number":1,"other":True,"cached":trial.ITEM}),trial.OTHER)
