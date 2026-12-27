from collections import Counter
import json
from pathlib import Path
import unittest
from copy import deepcopy

from benchmarks import seed_init as bench
from . import seed_init as model


class Seed(unittest.TestCase):
    def test_two_original_windows(self):
        root=Path(__file__).resolve().parents[1]/"evidence"
        survey=json.loads((root/"seed-survey.json").read_bytes())
        control=json.loads((root/"v25g-control.json").read_bytes())["dlc"]
        self.assertEqual(survey["image"],model.ORIGINAL)
        self.assertEqual(survey["content"],control["host"])
        self.assertEqual(survey["settings"],control["settings"])
        self.assertEqual(survey["sampler"],"0eabc9ac4b66843030d74b4a2e02c109a0d51979e1460ae8c21109b73a6d0433")
        fields=("ctor","reset","word","first","late")
        rows=(("2307.03.17",276202,259456,15900803,[(174,186),(0,98),(826,1150),(108,188),(162,198)]),
              ("2311.01.01",391530,370914,9086883,[(263,281),(0,89),(1062,1454),(118,212),(236,296)]))
        for (date,total,game,missing,expected),actual in zip(rows,survey["runs"],strict=True):
            self.assertEqual((actual["date"],actual["tag"]),(date,"eq14s"+date[:4]))
            self.assertEqual((actual["lost"],actual["period_ns"],actual["missing_prefix_ns"]),(0,503000,missing))
            self.assertEqual((actual["samples"]["main_thread"],actual["samples"]["game"]),(total,game))
            self.assertEqual(actual["tags"],sum(n for _,n in expected[:3]))
            self.assertEqual(actual["inputs"],{k:dict(one=c,other=n-c,total=n)
                                              for k,(c,n) in zip(fields,expected,strict=True)})
            self.assertLess(actual["tags"],game)
            self.assertLess(total,actual["capture"])
            self.assertLess(missing,actual["duration_ns"])

    def test_fast_constants(self):
        f=model.constants()
        self.assertEqual(f["result"],3857779450)
        self.assertEqual(f["residue"],3843301092)
        for x in (0,1,2,17,0x7fffffff,0x80000000,0xffffffff):
            y=(f["first"]-x*model.MULT)&model.MASK
            self.assertEqual(model.formula.word(x,y),f["result"])
        self.assertEqual(f["late"],((f["first"]^(f["first"]>>8))+0x68e31da4)&model.MASK)

    def test_reversed_pairs(self):
        for i in range(0,len(bench.ORDER),2):
            self.assertEqual(bench.ORDER[i],bench.ORDER[i+1][::-1])
            self.assertEqual(bench.ordered(i),bench.ordered(i+1)[::-1])
            self.assertEqual(set(bench.ORDER[i]),set(bench.KEYS))
        self.assertEqual(len(set(bench.CASES)),45)
        self.assertEqual(bench.CALLS,1048576)

    def test_receipt(self):
        base=Path(__file__).resolve().parents[1]
        data=json.loads((base/"benchmarks/seed-init.json").read_bytes())
        summary=bench.summary(data)
        self.assertEqual(set(summary),set(bench.CASES))
        proof=data["proof"]
        self.assertEqual(sum(proof["tests"].values()),970)
        self.assertEqual(sum(proof["failure_pcs"].values()),55)
        self.assertEqual(proof["constants"],model.constants())
        self.assertEqual((proof["excluded"]["first"],proof["excluded"]["actual"]),
                         ("0x3497a18","0x3829ac8"))
        for key in "FD":
            paths=proof["paths"][key]
            self.assertEqual(paths["ordinary"],paths["original"]+3)
            self.assertEqual(paths["fast"],5)
            self.assertEqual(set(proof["mutants"][key]),{"condition","residue","answer","increment"})
            self.assertEqual(Counter(len(v[key]["changes"]) for v in summary.values()),{8:45})
            self.assertEqual(Counter(v[key]["direction"] for v in summary.values()),
                             {"mixed":4,"slower":41})
            self.assertEqual({k for k,v in summary.items() if v[key]["direction"]=="mixed"},
                             {"ctor/one","reset/one","direct/one","both/one"})
            self.assertGreater(summary["successive"][key]["pct"],19)
            self.assertGreater(summary["direct/sparse_random"][key]["pct"],35)
        for kind in ("proof","row","sample"):
            damaged=deepcopy(data)
            if kind=="proof":
                damaged["proof"]["constants"]["first"]+=1
            if kind=="row":
                damaged["trials"][0]=damaged["trials"][1]
            if kind=="sample":
                damaged["trials"][0]["ns"][bench.CASES[0]]=0
            with self.assertRaises(ValueError):
                bench.summary(damaged)
