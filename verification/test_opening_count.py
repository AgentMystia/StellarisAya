"""The 792023 observation, its reference history, and two retained save phases."""
from collections import Counter
import json
from pathlib import Path
import unittest

from patcher import ORIGINAL,V24T
from .increment_histories import analyze,validate


def data(name):
    return json.loads((Path(__file__).resolve().parents[1]/"evidence"/(name+".json")).read_bytes())


class OpeningCount(unittest.TestCase):
    def test_changes(self):
        main=data("opening-count")
        plain=data("v24t-workers")
        self.assertEqual(main["save"],plain["input"])
        self.assertEqual(main["settings"],plain["settings"])
        self.assertEqual([main["country"],main["day"],*main["ticks"]],[16777224,792023,3,4])
        runs=main["runs"]
        self.assertEqual([r["tag"] for r in runs],
                         ["eq08cA","eq08cT","eq08wA1","eq08wT1","eq08wT2","eq08wA2"])
        self.assertEqual([r["product"] for r in runs],[ORIGINAL,V24T,ORIGINAL,V24T,V24T,ORIGINAL])
        self.assertEqual(runs[0]["controller"],runs[1]["controller"])
        for i,r in enumerate(runs):
            c=r["controller"]
            n=[57,57,39,34,41,39][i]
            workers=[0,0,11,11,10,11][i]
            change=[57,57,57,55,57,56][i]
            self.assertEqual((c["start"],c["events"],c["change"],c["workers"]),(16777626,n,change,workers))
            self.assertEqual(len(c["sites"]),14)
            self.assertEqual({tuple(x) for x in c["sites"]},{tuple(x) for x in runs[0]["controller"]["sites"]})
            self.assertEqual({row[0] for row in c["sites"]},{"0x3497acc"})
            self.assertEqual(len(c["steps"]),n)
            self.assertEqual(c["foreground"],0 if workers else n)
            self.assertEqual({x[1] for x in c["steps"]},set(range(1,workers+1)) if workers else {0})
            seq=[c["start"]]+[c["start"]+step[0] for step in c["steps"]]
            self.assertEqual(c["delta"],dict(Counter(str(b-a) for a,b in zip(seq,seq[1:]))))
            self.assertEqual(seq[-1],c["end"])
            for how,stats in c["bounds"].items():
                result=analyze(seq[0],seq[1:],mode=how)
                validate(seq[0],seq[1:],result)
                self.assertEqual(stats,{k:result[k] for k in stats})
                self.assertEqual((stats["minimum_writes"],stats["required_peak"]),(change,1))
            if i>=2:
                reference=r["without_count_observer"]
                row=plain["runs"][i-2]
                self.assertEqual((reference["tag"],reference["ticks"],reference["change"]),
                                 (row["tag"],row["ticks"],row["change"]))
        self.assertEqual(len(main["pairs"]),7)
        for i,p in enumerate(main["pairs"]):
            self.assertTrue(p["same_through_233"])
            self.assertEqual(p["same_history"],not i)
            self.assertEqual(p["synchronous"]["ticks"],3600)
            if i:
                self.assertEqual(p["synchronous"]["first"]["index"],544 if i==5 else 234)

    def test_autosave_time(self):
        logs=data("opening-count")
        a,t,b,u=logs["serial_autosave_comparison"]
        self.assertEqual(a["history"],data("v24t-control")["T"]["2200.01.01"]["runs"][0]["history"])
        self.assertEqual(b["history"],logs["runs"][0]["history"])
        self.assertEqual(a,t|dict(tag=a["tag"]))
        self.assertEqual(b,u|dict(tag=b["tag"]))
        self.assertNotEqual(a["history"],b["history"])
        for field in ("january","annual","ticks","phases"):
            self.assertEqual(a[field],b[field])
        self.assertEqual(a["july"]["meta"],b["july"]["meta"])
        self.assertNotEqual(a["july"]["gamestate"],b["july"]["gamestate"])
        self.assertEqual(a["phases"],[
            dict(index=1802,tick=2,synchronous=5267471,sampled_counts=[5267471]),
            dict(index=1804,tick=4,synchronous=5270828,sampled_counts=[5270827])])
        for k,row in enumerate((a,b)):
            self.assertEqual(row["serialized"],dict(tick=2+2*k,count=[5267471,5270827][k],
                                                   seed=1898371333,date="2200.07.01"))
