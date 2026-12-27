"""Keep unmatched calls and cross-replay of each ordered input distinct."""
from pathlib import Path
from unittest import TestCase
import json

from patcher import ORIGINAL,V25RA


EVIDENCE=Path(__file__).resolve().parents[1]/"evidence"


class History(TestCase):
    def setUp(self):
        self.annual=json.loads((EVIDENCE/"flag-windows.json").read_bytes())
        self.replay=json.loads((EVIDENCE/"flag-scan.json").read_bytes())

    def test_annual_agreement(self):
        rows=self.annual["runs"]
        self.assertEqual([v["product"] for v in rows],[ORIGINAL,V25RA])
        self.assertEqual(len({v["history"] for v in rows}),1)
        comparison=self.annual["comparison"]
        self.assertTrue(comparison["same_history"])
        self.assertFalse(comparison["same_observations"])
        self.assertEqual(comparison["steps"],dict(ticks=3598,global_changes=0,ai_changes=0,first=None))
        for r,literal in zip(rows,[[445,424,424],[512,424,424]],strict=True):
            self.assertEqual(r["controllers"],250762)
            for step,n,q in zip((31,1801,3451),literal,r["windows"],strict=True):
                self.assertEqual((q["count"],q["first_step"],q["last_step"]),(512,step,step))
                self.assertEqual(q["indices"],{"-1":511,"140":1})
                self.assertEqual(q["scope"]["other/literal"],n)
                self.assertEqual(q["scope"].get("other/expression",0),512-n)
                self.assertEqual(q["replay"]["count"],0)

    def test_matched_invocations(self):
        a=self.replay
        for i,(row,live,cross,n) in enumerate(zip(a["runs"],self.annual["runs"],a["cross"],
                                         (433655,441261),strict=True)):
            self.assertEqual(row["file"],live["log"])
            self.assertEqual(row["tag"],live["tag"])
            self.assertEqual(cross["source"],row["tag"])
            self.assertEqual(cross["program"],a["runs"][1-i]["tag"])
            self.assertTrue(cross["same"])
            self.assertEqual(row["groups"],cross["groups"])
            self.assertEqual(sum(t["summary"]["reads"] for t in row["groups"]),n)
            for w,stored in zip(row["groups"],live["windows"],strict=True):
                self.assertEqual(w["input"],stored["digest"])
                self.assertEqual(w["records"],512)
                self.assertEqual(w["summary"]["hit"],1)
                self.assertEqual(w["summary"]["global"],0)
                self.assertEqual(w["summary"]["reads"],stored["reads"])

    def test_unmatched_prefix(self):
        x,y,z=self.replay["differences"]
        self.assertEqual(x["changed"],dict(count=445,items=67,key=512,literal=67,
                                          observed=2,offset=67,size=67))
        self.assertEqual(x["exact"],0)
        self.assertEqual(x["literal_lengths"],[445,512])
        self.assertEqual(x["literal_prefix"],445)
        self.assertEqual([[e["count"] for e in seq] for seq in x["runs"]],[[21801764,21809371],[21801764]])
        for r in (y,z):
            self.assertEqual(r["exact"],424)
            self.assertEqual(r["changed"],{"offset":88})
            self.assertEqual(r["same_without_offset"],512)
