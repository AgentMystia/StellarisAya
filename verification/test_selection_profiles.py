"""Use all main-thread samples as the denominator and account for the executable separately."""
import json
from pathlib import Path
from unittest import TestCase
from patcher import ORIGINAL,RELEASE,V25RA,V21B


class UIProfile(TestCase):
    def test_accounting(self):
        report=json.loads((Path(__file__).resolve().parents[1]/"evidence/ui-leaves.json").read_bytes())
        self.assertEqual(report["selected"],65)
        runs=report["runs"]
        self.assertEqual([v["tag"] for v in runs],["eq20uA","eq20uV","eq20uR","eq20uC"])
        self.assertEqual([v["product"] for v in runs],[ORIGINAL,RELEASE,V25RA,V21B])
        self.assertEqual(len({v["entries"] for v in runs}),1)
        self.assertEqual(len({v["observations"]["trace"] for v in runs}),4)
        for r,t,d,e,h,m in zip(runs,[19854,19812,19859,19850],[22195,24026,22168,22872],
                [15230,20573,15210,19365],[0,35,1,41],[47,190,47,103],strict=True):
            v=r["observations"]
            self.assertEqual((v["main"],v["all"],v["main_image"]),(t,d,e))
            self.assertEqual(v["main_thread_image"],t-v["sources"]["external"])
            self.assertLessEqual(v["main_thread_image"],e)
            self.assertEqual(sum(v["sources"].values()),t)
            self.assertEqual(v["period"],503000)
            self.assertEqual(v["edges"],{})
            self.assertEqual(v["lost"],0)
            self.assertEqual(r["helper_regions"],h)
            self.assertEqual(r["frames"]["intervals"],m)
            self.assertLessEqual(sum(v["top"][k]["samples"] for k in v["top"]),t)
            for top in v["top"].values():
                self.assertLessEqual(sum(top["pc"].values()),top["samples"])

    def test_caller_labels(self):
        report=json.loads((Path(__file__).resolve().parents[1]/"evidence/ui-leaves.json").read_bytes())
        for r,counts in zip(report["runs"],[(6066,2733,2702,1922),(1562,1176,1338,1712),
                                           (6041,2673,2687,1978),(2328,2211,1833,3404)],strict=True):
            saved=r["observations"]["top"]
            moved=r["product"] in (RELEASE,V21B)
            names=("external/libc.so.6",
                   "extra/lookup_econ_resource" if moved else "original/0xde1a70",
                   "extra/lookup_econ_category" if moved else "original/0xde0a20",
                   "extra/first_named" if r["product"]==RELEASE else "original/0x1076110")
            self.assertEqual(tuple(saved[k]["samples"] for k in names),counts)
