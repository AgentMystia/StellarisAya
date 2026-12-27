"""Recompute all independent copy timings and the descriptor-change coverage."""
from copy import deepcopy
from collections import Counter
from pathlib import Path
from unittest import TestCase
import json

from benchmarks import copy_parent as trial


ROOT=Path(__file__).resolve().parents[1]


class Parent(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=json.loads((ROOT/"benchmarks/copy-parent.json").read_bytes())
        cls.results=trial.summary(cls.data)
        cls.proof=json.loads((ROOT/"evidence/copy-parent.json").read_bytes())

    def test_inputs(self):
        self.assertEqual(len(self.results),204)
        self.assertEqual(len(self.data["runs"]),24)
        self.assertEqual(self.data["inputs"]["wide_checks"],30)
        self.assertEqual(Counter(r["key"] for r in self.data["runs"]),dict(O=8,M=8,R=8))
        self.assertEqual(len({r["ordered"] for r in self.data["inputs"]["programs"].values()}),1)
        for j,(n,k,s) in enumerate(trial.JOBS):
            vals=trial.inputs(j)
            self.assertGreaterEqual(trial.times(j),256)
            if n:
                self.assertGreaterEqual(trial.times(j)*n,65536)
            if k==0:
                self.assertEqual(len(vals),n)
                if n>=128:
                    self.assertEqual(vals[0][1],vals[127][1])
                    self.assertNotEqual(vals[0][2],vals[127][2])
            elif k==4:
                for amount,key,mark in vals:
                    bits=(key*261+key//11)%8
                    self.assertTrue(bits&1 and not bits&2)
                    i=mark-0x91300000
                    self.assertEqual(amount,(-1 if i%2==0 else 1)*((123498769+i*313)*s//100000))
            else:
                self.assertEqual(len(vals),0)
        for mode in ("order","size","label"):
            data=deepcopy(self.data)
            if mode=="order":
                data["runs"][1],data["runs"][2]=data["runs"][2],data["runs"][1]
            else:
                data["runs"][0]["rows"][0][5 if mode=="label" else 6]^=1
            with self.assertRaises(ValueError):
                trial.summary(data)

    def test_cuts(self):
        self.assertEqual(self.proof["original"],trial.LABELS["O"])
        self.assertEqual(self.proof["candidate"],trial.LABELS["M"])
        totals=self.proof["totals"]
        self.assertEqual(totals["stable"],204)
        for name in ("source","key_buffer","record_buffer","row_count","change_flag","moved_row"):
            self.assertEqual(totals[name],4)
        self.assertGreater(totals["instructions_O"],totals["instructions_M"])
        self.assertGreater(totals["memory"],totals["public"])
        self.assertGreater(totals["public"],totals["insertions"])
