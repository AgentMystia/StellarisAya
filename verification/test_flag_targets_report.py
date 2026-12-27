"""Keep multiple launches with equal yearly state but different query windows."""
from unittest import TestCase
from pathlib import Path
import json

from patcher import ORIGINAL,V25RA


BASE=Path(__file__).resolve().parents[1]/"evidence"


def report():
    return json.loads((BASE/"flag-targets.json").read_bytes())


class ActualGetter(TestCase):
    def test_programs(self):
        data=report()
        annual=json.loads((BASE/"flag-windows.json").read_bytes())
        self.assertEqual(data["settings"],annual["settings"])
        self.assertEqual(len(data["table"]),33)
        self.assertEqual(data["table"]["0x4736450"],dict(getter=0x2d7f280,name="CHasCountryFlag"))
        self.assertEqual(data["table"]["0x4735d20"],dict(getter=0x2d95140,name="CHasGlobalFlagTrigger"))
        self.assertEqual([r["identity"] for r in data["runs"]],[ORIGINAL,V25RA])
        self.assertEqual([r["tag"] for r in data["runs"]],["eq23sO","eq23sRA"])
        for old,new in zip(annual["runs"],data["runs"],strict=True):
            self.assertEqual(new["history"],old["history"])
            self.assertTrue(new["same_earlier_history"])
            self.assertEqual((new["steps"],new["controllers"]),(3598,250762))
        comp=data["compare"]
        self.assertEqual(comp["ticks"],dict(first=None,ai_changes=0,global_changes=0,ticks=3598))
        self.assertTrue(comp["same_history"])
        self.assertEqual([w["fields"] for w in comp["calls"]],[dict(offset=k) for k in (67,88,88)])
        a,b=data["runs"]
        self.assertEqual(a["windows"][0]["previous"]["fields"],dict(offset=67))
        self.assertEqual(b["windows"][0]["previous"]["fields"],annual_diff())

    def test_decoded_calls(self):
        for run in report()["runs"]:
            for w,counts in zip(run["windows"],([37,30,1,222,222],[55,33,1,212,211],[62,26,1,212,211]),
                                strict=True):
                self.assertEqual([g["queries"] for g in w["groups"]],counts)
                expanded=[i for i,n in w["chronology"] for _ in range(n)]
                self.assertEqual([expanded.count(i) for i in range(5)],counts)
                self.assertEqual(len(expanded),512)
                self.assertEqual(w["predicted"]["indices"],{"-1":511,"140":1})
                for i,g in enumerate(w["groups"]):
                    self.assertEqual((g["mask"],g["getter"],g["vtable"],g["name"]),
                                     (4,"0x2d7f280","0x4736450","CHasCountryFlag"))
                    self.assertEqual(g["literal"],i>=2)
                    self.assertFalse(g["cached"] or g["changed"])
                    self.assertIsNone(g["displacement"])
                    self.assertEqual(g["callers"][0],"0x1248fa1")
                    self.assertEqual(len(g["callers"]),8)
                self.assertEqual(expanded[counts[0]+counts[1]:],[2]+([3,4]*counts[3])[:sum(counts[3:])])


def annual_diff():
    earlier=json.loads((BASE/"flag-scan.json").read_bytes())["differences"][0]
    return earlier["changed"]
