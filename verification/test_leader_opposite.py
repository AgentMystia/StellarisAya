"""Pin the real archive projections and both directions of refusal."""
from pathlib import Path
from unittest import TestCase
import json

from .test_guarded_history_groups import digest
from hashlib import sha256
from . import leader_opposite as selection
from patcher import ORIGINAL,V25G,RELEASE,angle_product


ROOT=Path(__file__).resolve().parents[1]


def load(version):
    return json.loads((ROOT/"evidence"/(version+"-relic.json")).read_bytes())


class Projected(TestCase):
    def test_direct_observations(self):
        report=json.loads((ROOT/"evidence/leader-projection.json").read_bytes())
        self.assertEqual(report["calls"],56)
        self.assertEqual(digest(report["checks"]),report["joint"])
        self.assertEqual([r["position"] for r in report["checks"]],[1,1,3,3,0,2,1])
        opposite,=[r for r in report["checks"] if not r["accepted"]]
        self.assertEqual(opposite["tag"],"eq26mA5")
        self.assertEqual((opposite["actual_length"],opposite["declared_column"],
                          opposite["before"]["column"]),(6,2,1))
        self.assertEqual(opposite["before"],opposite["after"])
        for file,identity in report["sources"].items():
            data=(ROOT/"evidence"/file).read_bytes()
            self.assertEqual(sha256(data).hexdigest(),identity)
            raw=json.loads(data)
            rows=raw["runs"]
            if raw["mode"]=="fixed":
                self.assertEqual(len(rows),2)
                self.assertTrue(all(q["matches_fixed"] for q in rows))
                self.assertTrue(raw["pairs"][0]["same_history"])
                self.assertEqual(rows[0]["effects"],rows[1]["effects"])
            else:
                self.assertEqual(len(rows),12)
                self.assertEqual(len(raw["pairs"]),66)
                self.assertEqual(sum(not s["effects"] for s in rows),7)
                self.assertEqual(raw["status"],dict(conflicts=[],covered=["A","M"],
                                 outcomes=["granted","opposite"],stop=True))
                self.assertEqual([r["label"] for r in rows if r["snapshot_prediction"]["issues"]],
                                 ["A2","M3","M6"])
            for row in rows:
                self.assertEqual(row["steps"],3594)
                self.assertEqual(row["issues"],[])
                for e in row["effects"]:
                    self.assertTrue(e["effect"]["valid"] and e["same_counter"])
                    self.assertEqual(e["effect"]["owned"],[0,1,2,3])
                    self.assertEqual(e["returned"]["accepted"],e["effect"]["position"]!=0)
                    self.assertIn(row["snapshot_prediction"]["elapsed"],row["elapsed_bounds"][0])

    def test_paths(self):
        data=load("v25g")
        self.assertEqual(data["programs"],dict(A=ORIGINAL,G=V25G,R=RELEASE,M=angle_product.PRODUCT))
        self.assertEqual(data["source"],digest(json.loads((ROOT/"benchmarks/v25g-m2274.json").read_bytes())))
        proof=data["verified"]
        self.assertEqual(2*len(list(selection.patterns())),322)
        self.assertEqual(proof["controls"]["counts"],dict(existing=96,next=32,opposite=194))
        self.assertEqual([[v["path"] for v in row] for row in proof["states"]],
                         [["opposite","next","next","next"],["opposite","existing","next","next"],
                          ["opposite","next","next","next"]])
        self.assertEqual([(row[0]["row"],row[0]["column"]) for row in proof["states"]],
                         [(5,2),(5,2),(6,2)])
        controls=proof["counterexamples"]
        self.assertEqual([x["path"] for x in controls["same_objects"]],["next","opposite"])
        self.assertEqual([x["path"] for x in controls["swapped"]],["opposite","existing"])
        self.assertEqual(controls["within_row"]["path"],"opposite")

    def test_relic_states(self):
        data=load("v25g")
        runs=data["runs"]
        self.assertEqual(len(runs),9)
        self.assertEqual([k for k in data["order"] if runs[k]["conflict"]],["G1","prior"])
        self.assertNotEqual(runs["G1"]["settings"],runs["prior"]["settings"])
        self.assertEqual(runs["G1"]["log"],runs["prior"]["log"])
        self.assertEqual(runs["fixed_a"]["points"],runs["fixed_m"]["points"])
        self.assertEqual(len({p["roster"] for row in runs.values() for p in row["points"]}),1)
        for k,item in runs.items():
            self.assertTrue(all(x["scientists"]==4 and x["opposite"]==[0] for x in item["points"]))
            self.assertFalse(item["result"]["issues"])
            last=item["points"][-1]
            if k in ("A1","R2","fixed_a","fixed_m"):
                self.assertEqual(item["result"]["status"],"granted")
                self.assertEqual((last["days"],last["target"]),(3552,[1]))
            elif k in ("G1","prior"):
                self.assertEqual(item["result"]["status"],"refusal")
                self.assertEqual((last["days"],last["target"]),(3447 if k=="G1" else 3552,[]))
            else:
                self.assertEqual(item["result"]["status"],"inactive")
                self.assertFalse(last["activated"])
        self.assertEqual(runs["G1"]["points"][2]["days"]-runs["G1"]["points"][3]["days"],66)
