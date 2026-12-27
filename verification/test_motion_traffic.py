"""The two independently observed streams have different acquisition limits."""
import json
from pathlib import Path
import unittest

from patcher import ORIGINAL,V25RA,RELEASE

ROOT=Path(__file__).resolve().parents[1]/"evidence"


def data(name):
    return json.loads((ROOT/("motion-"+name+".json")).read_bytes())


class RealInputs(unittest.TestCase):
    def test_sampler(self):
        d=data("fixture")
        self.assertEqual((d["count"],d["root_visits"]),(512,895))
        self.assertEqual(d["routes"],dict(a=35,bc=430,other=47))
        self.assertEqual(d["internal_hits"],[dict(root_a=35,root_b=430,root_c=430),
                                            dict(root_b=430,root_c=430)])

    def test_joint_histories(self):
        d=data("traffic")
        self.assertTrue(d["detailed"] and d["scope"]["samples_match"])
        self.assertFalse(d["scope"]["complete_windows"])
        self.assertEqual(d["scope"]["capped"],12)
        h=d["history"]
        self.assertEqual(h["date"],"2274.03.07")
        self.assertEqual(h["control"]["tag"],"eq03s2274A")
        self.assertEqual(h["content"]["controllers"],68)
        self.assertEqual(h["content"]["host"],h["content"]["local"])
        self.assertEqual([len(h["content"]["host"][k]) for k in ("enabled","disabled","unknown")],
                         [29,0,4])
        order=(("eq15cA",ORIGINAL,"call"),("eq15rA",ORIGINAL,"root"),
               ("eq15rRA",V25RA,"root"),("eq15cRA",V25RA,"call"))
        for row,(tag,image,mode) in zip(h["runs"],order,strict=True):
            self.assertEqual((row["tag"],row["product"],row["mode"]),(tag,image,mode))
            self.assertTrue(row["match"])
            self.assertEqual(row["history"],h["control"]["history"])
            comp=row["comparison"]
            self.assertEqual(comp["control_differences"]+comp["visible_differences"],[])
            self.assertEqual(comp["synchronous"],dict(ticks=3594,first=None,ai_changes=0,global_changes=0))
            n={"call":256,"root":768}[mode]
            for i,window in zip((31,1801,3451),row["windows"],strict=True):
                self.assertEqual((window["first"],window["stop"],window["ticks"]),(i,i+20,{str(i):n}))
                self.assertEqual((window["count"],window["capped"],window["other_threads"]),(n,True,0))
            self.assertEqual(h["comparisons"][mode],[dict(equal=True,left=n,right=n,first=None)]*3)
        for a,b in ((0,3),(1,2)):
            self.assertEqual(h["runs"][a]["file"],h["runs"][b]["file"])
            self.assertEqual(h["runs"][a]["windows"],h["runs"][b]["windows"])

    def test_prefix_and_cost(self):
        d=data("traffic")
        self.assertEqual(d["parents"]["A"],d["parents"]["RA"])
        result=d["parents"]["A"]
        for row,bc in zip(result["windows"],(6,10,11),strict=True):
            self.assertTrue(row["verified"])
            self.assertEqual((row["matched"],row["captured"],row["unsupported"]),(256,256,{}))
            s=row["separate"]
            self.assertFalse(s["complete"])
            self.assertTrue(s["verified"])
            self.assertEqual(s["sites"],dict(a=256-bc,b=bc,c=bc))
            self.assertEqual((s["sampled"],s["compared"],s["extra_observed"]),(768,256+bc,512-bc))
            self.assertEqual(s["unverified_calls"]+s["extra_replayed"],0)
        m=result["divisions"]
        self.assertEqual(m["performance_reference"],RELEASE)
        for site in m["actual"].values():
            self.assertEqual(site["bit_lengths"],{"34":site["visits"]})
            self.assertEqual(site["visits"],site["in_band"])
        self.assertEqual(m["all_at_each_site"],
                         {"root_"+k:dict(inputs=679,exceptions=0,fewer_than_v9=679,
                                         maximum_positive_seen=2) for k in "abc"})
        for field,n in (("visits",2304),("original",46080),("v9",6999),("compact_32",2753),
                        ("compact_64",0),("fewer_than_v9",2304)):
            self.assertEqual(sum(r[field] for r in m["actual"].values()),n)
