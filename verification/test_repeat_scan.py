"""Retain the negative direction case, exact call history and empirical loss."""
from collections import Counter
import json
from pathlib import Path
import unittest

from benchmarks import repeat_scan as bench
from patcher import ORIGINAL, RELEASE, V21B
from . import repeat_scan


ROOT=Path(__file__).resolve().parents[1]


class Repeated(unittest.TestCase):
    def test_input_relation(self):
        proof=json.loads((ROOT/"evidence/repeat-scan.json").read_bytes())
        self.assertEqual(proof["original"],ORIGINAL)
        self.assertEqual(proof["claims"],repeat_scan.induction())
        self.assertEqual((proof["assembly"]["bytes"],len(proof["assembly"]["calls"])),(64,28))
        self.assertEqual(proof["direct_entry"],dict(normal=751,faults=442,writes=12,count_paths=18))
        trace=proof["positive"]
        self.assertEqual((trace["normal"],trace["faults"],trace["accesses"]),(391,34,8669))
        a,b=trace["first_fault"]["states"]
        self.assertEqual((a["rcx"],b["rcx"]),(68,17))
        self.assertNotEqual(a["rip"],b["rip"])
        self.assertEqual(proof["changes"],dict(updates=18,
                         direction_one=dict(exits=["0xde1b3c","0xde1b03"],second_read_offset=[4,-4])))

    def test_full_parent(self):
        raw=json.loads((ROOT/"benchmarks/repeat-scan.json").read_bytes())
        proof=ROOT/"evidence/repeat-scan.json"
        self.assertEqual(raw["proof"],bench.digest(proof))
        self.assertEqual(raw["source"],bench.digest(bench.call.HERE/"ordered_scan.c"))
        self.assertEqual([r["image"] for r in raw["images"].values()],
                         [ORIGINAL,RELEASE,V21B,json.loads(proof.read_bytes())["candidate"]])
        results=bench.report(raw)
        self.assertEqual(len(results),192)
        self.assertEqual(len(raw["order"]),8)
        for column in zip(*raw["order"],strict=True):
            self.assertEqual(Counter(column),{k:2 for k in bench.LABELS})
        for i in range(0,8,2):
            self.assertEqual(raw["order"][i],raw["order"][i+1][::-1])
        for key,row in results.items():
            family,_,n=key.split("/")
            if family=="resource":
                for control in ("stock","v21b"):
                    self.assertEqual(row[control]["direction"],"slower" if int(n) else "mixed")
