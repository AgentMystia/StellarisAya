"""Verify per-row induction, cold entries, native read faults, and predeclared names."""
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import name_chain as names
from . import name_chain_step


class NameChain(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=json.loads((names.HERE/"name-chain.json").read_bytes())
        cls.rows,cls.candidates=names.review(cls.raw)

    def test_progress(self):
        p=name_chain_step.proof()
        self.assertEqual(p["masks"],dict(lengths=33,positions=528,masks=2**33-1))
        self.assertEqual(len(p["steps"]),14)
        self.assertEqual(sum(v=="unsat" for v in p["steps"].values()),10)
        self.assertEqual(p["clamp"]["clamp"],"unsat")
        self.assertEqual(p["clamp"]["negative_low_word"],"sat")

    def test_interpositions(self):
        info=self.raw["inputs"]
        for k,x in info["signals"].items():
            self.assertEqual(x,dict(normal=18080,failed=2112,changed=2112,published=1056,next_fault=96,
                                    stack_diff=96 if k=="S" else 0,flags=0))
            self.assertEqual(len(set(info["positions"][k])),7)
        for k in "PLS":
            self.assertEqual(info["negative"][k],sorted(names.SYMBOLS))
            self.assertEqual(info["positions"][k],[info["locations"][k][label] for label in names.SLOTS])
        self.assertEqual(set(info["files"]),set(names.ORDER)|{"observe","shapes.inc"})

    def test_all_parents(self):
        self.assertEqual(len(self.raw["runs"]),50)
        self.assertEqual(len(self.rows),12)
        for k,change in zip(("OP","OL","OS"),(-14.531,-20.179,-22.454),strict=True):
            self.assertAlmostEqual(self.rows["none"][k]["median"],change,3)
            for t in ("none","scattered"):
                self.assertEqual(self.rows[t][k]["direction"],"faster")
                self.assertEqual(self.rows[t][k]["slower"],0)
        for k,r in self.candidates.items():
            self.assertEqual(r,dict(main=True,warning=False,changed_stack=96 if k=="S" else 0,flags=0))
        for mode in ("missing","different","result","order"):
            changed=deepcopy(self.raw)
            if mode=="missing":
                changed["runs"].pop()
            elif mode=="different":
                changed["inputs"]["sources"].clear()
            elif mode=="order":
                changed["runs"].reverse()
            else:
                changed["runs"][2]["tasks"][3][3]+=1
            with self.assertRaises(ValueError):
                names.review(changed)
