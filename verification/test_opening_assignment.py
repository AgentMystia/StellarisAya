"""Every measured projection remains attached to a complete annual observation."""
from copy import deepcopy
import json
from unittest import TestCase

from . import opening_assignment as experiment,recipient_law as law,recipient_renaming as rename


class Opening(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old=experiment.archive("opening-stores")
        cls.data=experiment.archive("v28m-opening")
        cls.table=experiment.archive("v28m-opening-calls")

    def test_assignments(self):
        saved=experiment.archive("v28m-opening-assignments")
        self.assertEqual(saved,experiment.analyze(self.data,self.old,self.table))
        self.assertEqual(self.table["distinct"],[57,57,57])
        self.assertEqual(self.table["calls"],798)
        self.assertEqual(self.table["local"],342)
        self.assertEqual(len(saved["current"]),36)
        for row in saved["current"]:
            if row["work"][4]==row["target"][4]=="w":
                count=492475748244480 if row["target"].endswith("M1") else 5151086740800
                self.assertEqual(row["schedules"],count)
                self.assertEqual("near" in row,not row["target"].endswith("M1"))
        self.assertEqual(len(saved["regression"]),36)

    def test_actual_inputs(self):
        a,m,*tasks=self.data["runs"]
        self.assertEqual(a["counter"],m["counter"])
        self.assertEqual(a["ticks"],m["ticks"])
        self.assertEqual(a["history"],m["history"])
        self.assertEqual(a["history"],self.old["runs"][0]["history"])
        self.assertEqual(len({row["first_234"] for row in self.data["runs"]}),1)
        self.assertEqual(len({row["history"] for row in tasks}),4)
        self.assertEqual([r["counter"]["workers"] for r in tasks],[10]*4)
        self.assertEqual([r["counter"]["step"] for r in tasks],[57,55,57,57])
        self.assertEqual([r["counter"]["different_shared"] for r in tasks],[28,23,26,23])
        rows=tasks[1]["counter"]["rows"]
        self.assertEqual([x for x in rows if x[2] in (14,19)],[
            [7,"0x189c57c",14,17,7069843],[9,"0x189c57c",14,17,7069843],
            [7,"0x189c57c",19,24,779792337],[5,"0x189c57c",19,24,779792337]])
        pairs={tuple(k["tags"]):k for k in self.data["pairs"]}
        self.assertEqual(pairs["eq29cA","eq29cM"]["synchronous"],
                         dict(ticks=3600,global_changes=0,ai_changes=0,first=None))
        self.assertEqual(pairs["eq29wA1","eq29wA2"]["first"]["controllers"]["index"],544)
        self.assertEqual(pairs["eq29wM1","eq29wM2"]["first"]["controllers"]["index"],234)

    def test_all_workload_projections(self):
        logs=[self.old,self.data]
        for name,group,compute in (("law","results",law.annual),("bijections","groups",rename.audit)):
            proof=experiment.archive("v28m-opening-"+name)
            self.assertEqual(proof["calls"],experiment.digest(self.table))
            self.assertEqual(proof["inputs"],[experiment.digest(d) for d in logs])
            for runset,rows in zip(logs,proof[group],strict=True):
                self.assertEqual(len(rows),15)
                self.assertEqual(rows,json.loads(json.dumps(compute(runset["runs"],self.table))))
            workers=[pair for pair in proof[group][1] if pair["tags"][0].startswith("eq29w")]
            self.assertEqual(len(workers),6)
            for pair in workers:
                if name=="law":
                    self.assertEqual(pair["total_variation"],[0,1])
                    self.assertEqual(pair["intersection"],3195439541019505216611761146560000)
                else:
                    self.assertEqual(pair["bijections"],4)
                    self.assertEqual(len(pair["replays"]),2)
                    self.assertEqual([r["steps"] for r in pair["replays"]],[171]*2)

    def test_projection_failures(self):
        left,right=self.data["runs"][2:4]
        perm=dict(rename.match(rename.chains(left),rename.chains(right))["mapping"])
        broken=dict(perm)
        a,b=sorted(broken)[:2]
        broken[a]=broken[b]
        with self.assertRaisesRegex(ValueError,"invalid worker"):
            rename.replay(left,right,broken,self.table)
        altered=deepcopy(right)
        altered["counter"]["rows"][0][4]^=1
        with self.assertRaisesRegex(ValueError,"return"):
            experiment.verify_history(altered,self.table)
        altered=deepcopy(right)
        altered["counter"]["rows"][0][3]^=1
        with self.assertRaisesRegex(ValueError,"observation"):
            rename.replay(altered,left,{j:i for i,j in perm.items()},self.table)
