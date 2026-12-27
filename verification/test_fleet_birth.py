"""Bind the natural-layout predictions to intact ordered observations."""
from collections import Counter
from itertools import combinations
import json
from pathlib import Path
from unittest import TestCase

from patcher import ORIGINAL, V25RA


EVIDENCE=Path(__file__).resolve().parents[1]/"evidence"
X,Y="268436558","117441763"
TAGS=tuple("eq19n"+v for v in ("O1","RA1","RA2","O2","RA3","O3","O4","RA4"))


def read():
    return json.loads((EVIDENCE/"fleet-birth.json").read_bytes())


class Natural(TestCase):
    def test_fixed_return_positions(self):
        data=json.loads((EVIDENCE/"fleet-callers.json").read_bytes())
        known=read()["predictions"]["reference"]["L"]
        self.assertTrue(data["same_call_records"])
        self.assertIsNone(data["first_caller_difference"])
        self.assertEqual([v["identity"] for v in data["runs"]],[ORIGINAL,V25RA])
        self.assertEqual({v["joint"] for v in data["runs"]},{known})
        self.assertTrue(data["pairs"][0]["same_history"])
        self.assertEqual(len({v["normalized"] for v in data["observed"]}),1)
        common,direct="0x2f08547","0x1a8860a"
        self.assertEqual(data["sites"][common]["kind"],"indirect")
        self.assertEqual(data["sites"][common]["slot"],0x50)
        self.assertEqual(data["sites"][direct]["entry"],"0x1a88605")
        self.assertEqual(data["sites"][direct]["kind"],"direct")
        for r in data["observed"]:
            self.assertTrue(r["predicted_positive"] and not r["forecast"]["bad"])
            self.assertEqual([v["site"] for v in r["calls"]],[common]*6+[direct,common])
            self.assertEqual([v["step"] for v in r["calls"]],[1232,1302,1372,1442,1512,2512,3148,3192])
            self.assertEqual([v["returned"] for v in r["calls"]],[0,1,2,3,4,0,1,2])
            for c in r["calls"]:
                self.assertEqual(c["assignment"],c["returned"])
                self.assertEqual(c["next"]["current"]["number"],c["assignment"])

    def test_joint_history(self):
        d=read()
        ref=d["predictions"]["reference"]
        self.assertEqual(len(set(ref.values())),3)
        old={r["tag"]:r["history"] for r in json.loads((EVIDENCE/"route2311.json").read_bytes())["rows"]}
        self.assertEqual(ref,dict(N=old["eq17RA2"],L=old["eq17O1"],H=old["eq17O2"]))
        self.assertFalse(d["generations"]["within_variation"])
        self.assertEqual(tuple(v["tag"] for v in d["runs"]),TAGS)
        self.assertEqual(Counter(v["joint"] for v in d["runs"]),{ref["N"]:6,ref["L"]:2})
        self.assertEqual(sum(v["ticks"] for v in d["runs"]),28784)
        self.assertEqual(sum(v["controller_rows"] for v in d["runs"]),2006816)
        for i,(run,p) in enumerate(zip(d["runs"],d["predictions"]["rows"],strict=True)):
            positive=i>=6
            self.assertEqual(p["prospective"],i>=4)
            self.assertEqual(p["kind"],"L" if positive else "N")
            self.assertEqual(p["tag"],TAGS[i])
            self.assertEqual(run["identity"],V25RA if "RA" in TAGS[i] else ORIGINAL)
            self.assertEqual(run["sign"],positive)
            self.assertTrue(run["as_expected"] and all(p["checks"].values()))
            self.assertEqual(p["bad"],[])
            self.assertEqual(run["ticks"],3598)
            self.assertEqual(run["controller_rows"],250762 if positive else 250882)
            self.assertEqual(run["end"]["count"],50475419 if positive else 50390925)
            july=p["july"]
            self.assertEqual(july["index"],1800)
            self.assertEqual(july["random_count"],35856466 if positive else 35865320)
            self.assertEqual(july["tick_count"],july["random_count"])
            self.assertEqual([v["index"] for v in july["around"]],[1799,1800,1801])

    def test_both_targets(self):
        for r in read()["runs"]:
            positive=r["sign"]
            x,y=r["kept"][X],r["kept"][Y]
            for u in (x,y):
                self.assertEqual(u["projection"]["mismatches"],[])
                self.assertEqual(u["projection"]["bracketed"],u["last"]-u["first"])
                self.assertFalse(u["sentinel_returns"] or u["other_results"])
            if not positive:
                self.assertEqual([x["first"],x["last"],y["first"],y["last"]],[1108,1117,2708,3597])
                self.assertFalse(r["calls"])
                self.assertEqual(x["changes"][-1]["slot"],603980878)
                continue
            self.assertEqual([x["first"],x["last"],y["first"],y["last"]],[1148,3597,2468,3597])
            for key,steps,types in ((X,[1232,1302,1372,1442,1512],[13579]*5),
                                    (Y,[2512,3148,3192],[13579,11534,13579])):
                calls=[c for c in r["calls"] if c["fleet"]==int(key)]
                self.assertEqual([c["step"] for c in calls],steps)
                self.assertEqual([c["order"]["type"] for c in calls],types)
                for i,c in enumerate(calls):
                    self.assertEqual((c["previous"],c["value"],c["order"]["number"],c["returned"]),(i,i+1,i,i))
                    self.assertEqual(c["initial"],0xffffffff)

    def test_no_mixed_trajectory(self):
        d=read()
        g=d["generations"]["pairs"]
        pre=d["predictions"]["pairs"]
        self.assertEqual(len(g),28)
        self.assertEqual(sum(v["same_sign"] for v in g),16)
        for tags,c,v,p in zip(combinations(TAGS,2),d["pairs"],g,pre,strict=True):
            self.assertEqual(tuple(v["tags"]),tags)
            self.assertEqual(tuple(p["tags"]),tags)
            same=v["same_sign"]
            self.assertEqual(v["same_history"],same)
            self.assertEqual(c["same_calls"],same)
            self.assertEqual(c["same_track"],same)
            self.assertEqual(p["first_record"] is None,same)
            if same:
                self.assertIsNone(c["calendar"]["first"])
                self.assertFalse(c["differences"])
            else:
                self.assertEqual(c["calendar"]["first"]["index"],603)
                self.assertEqual(c["calendar"]["first_controller"]["index"],898)
            for k,index,changes in ((X,1108,2460),(Y,2468,1130)):
                trial=v["objects"][k]
                self.assertEqual(trial["differing_steps"],0 if same else changes)
                if not same:
                    self.assertEqual(trial["slot_state"]["index"],index)
                    self.assertEqual(trial["assignment"]["index"],0)
