from copy import deepcopy
import json
import os
from pathlib import Path
from unittest import TestCase,skipUnless
from benchmarks import paired_tail as bench
from . import paired_tail as pt

EVIDENCE=bench.ROOT/"evidence"
FOLDER=EVIDENCE/"paired-tail"
A=Path(os.environ.get("GAME","/bootstrap/stellaris"))


class ProofTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out=json.loads((EVIDENCE/"paired-tail.json").read_bytes())

    def test_ordinary_and_exceptions(self):
        v=self.out
        for file,expected in v["inputs"].items():
            self.assertEqual(pt.build.digest((bench.ROOT/file).read_bytes()),expected)
        self.assertEqual(v["image"],pt.ORIGINAL)
        meta=v["complete"]["counts"]
        self.assertEqual((meta["inputs"],meta["calls"],meta["public"]),(228,9936,164304))
        self.assertEqual(meta["accesses_A"],meta["accesses_C"])
        self.assertGreater(meta["accesses_C"],meta["accesses_Q"])
        steps=v["insertions"]
        self.assertEqual(steps["counts"]["callbacks"],608)
        self.assertEqual(steps["counts"]["faults"],76)
        self.assertEqual(steps["counts"]["inputs"],532)
        self.assertEqual({k for k,v in steps["interventions"].items() if v["differences"]},
                         {"copy/"+reg+"/Q" for reg in pt.SAVED})
        for label in ("C","Q"):
            for k,proof in v["formulas"][label].items():
                self.assertEqual({r["out"]for r in proof["paths"] if r["possible"]},
                                 {"return","grow","shift"})
                self.assertEqual(len(proof["queries"]),14)
                for name,q in proof["queries"].items():
                    if name.endswith(("_decision","_post")):
                        self.assertEqual(q["status"],"unsat")
            fault=v["native"]["results"][label]
            self.assertEqual([fault[k]["different"]for k in bench.NAMES],[0,0,4,16])
            self.assertEqual(set(fault["record"]["first"]),{"rip","r12","r15"})
            self.assertEqual(set(fault["key"]["first"]),{"rip","rbx","rbp","rcx","r13","r14"})
            for item in ("branch","stride","length","base"):
                event=v["changes"][label+"/"+item]
                self.assertTrue(set(event["visible"])&{"state","memory"})
            self.assertEqual(v["changes"][label+"/length"]["lengths"],[3,2])
        self.assertEqual(v["native"]["inputs"][bench.FAULT.name],pt.build.digest(bench.FAULT.read_bytes()))

    @skipUnless(A.is_file(),"private game not available")
    def test_private_witnesses(self):
        stock=A.read_bytes()
        views=[pt.View(stock,k)for k in "ACQ"]
        self.assertEqual(pt.theorem(views),self.out["formulas"])
        self.assertEqual(pt.counterexamples(views),self.out["changes"])
        for key,q in pt.quick(views).items():
            self.assertEqual(q["ordinary"],5)
            self.assertTrue(all(q["first_error"]))
            self.assertTrue(all("rip" in diff for diff in q["first_error"]))


class TimeTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data,cls.table=bench.replay(FOLDER)
        cls.meta=json.loads((FOLDER/"preflight.json").read_bytes())

    def test_timed_pairs(self):
        self.assertEqual(bench.encode(self.data),(FOLDER/"summary.json").read_bytes())
        self.assertEqual(self.data["bootstrap"],8**8)
        self.assertEqual(len(self.table),224)
        for k,result in self.data["results"].items():
            self.assertEqual(sum(result["count"].values()),224)
            self.assertEqual(len(result["selected"]),3)
            self.assertFalse(result["cost_only"])
        self.assertEqual(self.data["results"]["AQ"]["count"]["faster"],4)
        self.assertEqual(self.data["results"]["AC"]["count"],{"unclear":224})
        self.assertGreater(self.table["203/0/100000"]["AQ"]["range"][1],100)

    def test_incomplete_data(self):
        lines=(FOLDER/"raw.jsonl").read_bytes().splitlines(keepends=True)
        for rows in (lines[:-1],lines[:1]+lines[:79],lines[::-1]):
            with self.assertRaises(ValueError):
                bench.evaluate(self.meta,b"".join(rows))
        meta=deepcopy(self.meta)
        meta["programs"]["C"]["harness"][".text"][0]+=1
        with self.assertRaises(ValueError):
            bench.evaluate(meta,b"".join(lines))
        data=json.loads(lines[0])
        data["rows"][0][8]+=1
        with self.assertRaises(ValueError):
            bench.evaluate(self.meta,bench.encode(data)+b"".join(lines[1:]))

    def test_bootstrap_and_balanced_order(self):
        w=bench.weights()
        self.assertEqual(sum(w.values()),8**8)
        self.assertEqual(bench.interval([0]*8,w),[0,0])
        self.assertEqual(bench.interval([1]*4+[3]*4,w),[1,3])
        for k in bench.SCHEDULE:
            sides=[q[1] for j in range(8) for q in bench.program(j) if q[0]==k]
            self.assertEqual(sides,[0,1,1,0]*4)
        self.assertEqual(bench.stats([10]*8,[8]*8,1,w)["direction"],"faster")
        self.assertEqual(bench.stats([10]*8,[8]*8,21,w)["direction"],"unclear")
        self.assertEqual(bench.stats([10]*8,[8]*7+[11],0,w)["direction"],"unclear")
