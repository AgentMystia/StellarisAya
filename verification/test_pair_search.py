"""Check the signed count corner case, path proofs and retained timings."""
from collections import Counter
import copy
import json
from pathlib import Path
from unittest import TestCase

from benchmarks import pair_search as timing
from . import pair_search as proof

BASE=Path(__file__).resolve().parents[1]


class Pairs(TestCase):
    def test_both_halves(self):
        raw=json.loads((BASE/"evidence/pair-search.json").read_bytes())
        self.assertEqual(raw["steps"],proof.iteration())
        self.assertEqual(raw["parent"]["cases"],dict(ordinary=1029,early=42,between=120,
                                                     negative=20,negative_fault=8,fault=16))
        self.assertEqual(raw["parent"]["faults"],
                         {"0x14bd06e":8,"0x14bd077":8,"0x14bd097":4,"0x14bd09f":4})
        for key,v in raw["variants"].items():
            self.assertEqual(v["changed"],dict(O=0,G=21,C=34,M=34)[key])
            self.assertEqual(v["getters"],raw["variants"]["O"]["getters"])
            self.assertEqual(v["first"]["instructions"],9 if key=="O" else 6)
            self.assertEqual(v["step"]["branches"],4 if key in "OG" else 2)
            self.assertEqual({c["status"] for c in v["checks"].values()},{"unsat"})
        self.assertEqual(set(raw["mutants"]),set("GCM"))
        for changes in raw["mutants"].values():
            self.assertEqual(set(changes),{"source","direction","limit","width"})
            for case in changes.values():
                self.assertEqual({c["status"] for c in case["checks"].values()},{"sat"})

    def test_annual_hotspot_rejections(self):
        raw=json.loads((BASE/"benchmarks/pair-search.json").read_bytes())
        receipt=BASE/"evidence/pair-search.json"
        self.assertEqual(raw["files"]["proof.json"],timing.digest(receipt))
        for key,v in json.loads(receipt.read_bytes())["variants"].items():
            for part in ("parent","getters"):
                self.assertEqual(v[part],raw["files"][key+"."+part])
        scores=timing.scores(raw)
        self.assertEqual(len(scores),90)
        for column in zip(*timing.ORDERS,strict=True):
            self.assertEqual(Counter(column),dict.fromkeys(timing.FLAGS,2))
        for case,n in dict(GO=0,CO=62,MO=59,CG=63,MG=62).items():
            count=Counter(row[case]["direction"] for row in scores.values())
            self.assertEqual(count,Counter(dict(slower=n,mixed=90-n)))
        for problem in ("index","time"):
            bad=copy.deepcopy(raw)
            if problem=="index":
                bad["records"][1]=bad["records"][5]
            else:
                bad["records"][0]["ns"][0]=0
            with self.assertRaises(ValueError):
                timing.scores(bad)
