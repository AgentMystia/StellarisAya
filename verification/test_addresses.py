"""Recompute summary relationships without private saves or diagnostic images."""
from collections import Counter
from itertools import combinations
import json
from pathlib import Path
import unittest

from patcher import ORIGINAL, RELEASE


def evidence(name):
    folder = Path(__file__).resolve().parents[1]/"evidence"
    return json.loads((folder/(name+".json")).read_text())


class AddressEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addresses = evidence("addresses")
        cls.pool = evidence("pool")

    def test_inputs_and_pairs(self):
        release = evidence("linux")
        inputs = {"2200.01.01":release["opening"]["input_sha256"],
                  "2274.03.07":evidence("quality")["input_sha256"],
                  "2310.03.25":release["manual_save_sha256"]}
        runs = set()
        for report in self.addresses,self.pool:
            images = report["images"]
            self.assertEqual((images["O"],images["V"]),(ORIGINAL,RELEASE))
            self.assertEqual(len(set(images.values())),4)
            batches = report["batches"]
            self.assertEqual([(b["workers"],b["date"]) for b in batches],
                             [(mode,date) for mode in (False,True) for date in inputs])
            for batch in batches:
                date = batch["date"]
                self.assertEqual(batch["input_sha256"],inputs[date])
                roles = "OVST"
                if report is self.addresses and batch["workers"]:
                    roles += "B"
                if report is self.pool and not batch["workers"]:
                    roles += "R"
                by_role = dict(zip(roles,batch["runs"],strict=True))
                self.assertEqual(batch["phase"],0 if date=="2200.01.01" else 6)
                for k,r in by_role.items():
                    self.assertEqual(r["image"],images[k])
                    self.assertEqual(r["trace"]["ticks"],3600-batch["phase"])
                    self.assertEqual(len(r["fields"]),2)
                    for snap in r["fields"]:
                        self.assertEqual(snap["rows"],47443)
                        self.assertEqual(snap["aligned_pool_headers"],0)
                    if k not in "OVB":
                        self.assertIsNotNone(r["counters"])
                    runs.add(r["name"])
                pairs = list(combinations(roles,2))
                for (i,j),row in zip(pairs,batch["pairs"],strict=True):
                    a,b = by_role[i],by_role[j]
                    self.assertEqual(row["pair"],i+j)
                    self.assertEqual(row["same_annual"],a["annual"]==b["annual"])
                    self.assertEqual(row["difference"] is None,row["first_tick_difference"] is None)
                    self.assertEqual(row["difference"] is None,a["trace"]==b["trace"])
                    self.assertEqual(row["same_fields"],all(x["fields_sha256"]==y["fields_sha256"]
                        for x,y in zip(a["fields"],b["fields"],strict=True)))
                    if not batch["workers"]:
                        self.assertTrue(row["same_annual"] and row["same_fields"])
                        self.assertIsNone(row["difference"])
                        self.assertEqual(a["end_sha256"],b["end_sha256"])
        self.assertEqual(len(runs),42)

    def test_actual_store_counts(self):
        controls = {"sea2f94_other","sa25bef_other","sd4d42c_other",
                    "sd4d457_other","sd4f4f6_other","sd50580_other"}
        totals = Counter()
        for batch in self.addresses["batches"]:
            for r in batch["runs"][2:4]:
                counts = r["counters"]
                end = counts["at_end"]
                for k,(v,unallocated,unexpected) in end.items():
                    self.assertEqual((unallocated,unexpected),(0,0))
                    self.assertGreaterEqual(v,counts["at_load"].get(k,[0])[0])
                    totals[k] += v
                self.assertEqual(sum(end[k][0] for k in controls & end.keys()),counts["controls"])
                self.assertEqual(sum(end[k][0] for k in end.keys()-controls),counts["candidate_writes"])
        unresolved = {(s["pc"],e["call"]) for s in evidence("writer-origin")["sites"]
                      for e in s["direct_calls"] if e["interval"] is None}
        for group in self.addresses["contracts"]["direct"].values():
            for row in group:
                unresolved.remove((row["pc"],row["call"]))
                key = "s"+row["pc"][2:]+"_"+format(int(row["call"],16)+5,"x")
                self.assertEqual(totals[key],row["observations"])
        self.assertFalse(unresolved)
        self.assertEqual(sum(totals[k] for k in totals.keys()-controls),104741774)

    def test_pool_conservation_and_save_phases(self):
        self.assertEqual(self.pool["images"]["R"],self.pool["images"]["S"])
        self.assertEqual(self.addresses["images"]["B"],ORIGINAL)
        for a,b in zip(self.addresses["batches"],self.pool["batches"],strict=True):
            self.assertEqual(a["runs"][:2],b["runs"][:2])
            for point in ("at_load","at_end"):
                for r in b["runs"][2:]:
                    groups = r["counters"][point]
                    values = {k:g["pooled"] for k,g in groups.items()}
                    self.assertEqual(values["new"]+values["recycle"],values["handoff"])
                    self.assertEqual(values["handoff"],values["copied"])
                    self.assertEqual(values["enqueue"],values["clear"])
                    for g in groups.values():
                        self.assertFalse({"aligned","array","ref"} & g["false"].keys())
                    if not b["workers"]:
                        self.assertEqual(values["handoff"],
                            a["runs"][2]["counters"][point]["sa2ace1_a27c04"][0])
            if not b["workers"]:
                groups = b["autosave_groups"]
                self.assertEqual({g["date"] for g in groups},
                                 {key.removeprefix("autosave_") for key in a["autosaves"]})
                for date in {g["date"] for g in groups}:
                    names = [n for g in groups if g["date"]==date
                             for v in g["variants"] for n in v["names"]]
                    self.assertCountEqual(names,[r["name"] for r in b["runs"]])
                self.assertEqual(b["same_autosaves"],sum(len(g["variants"]) for g in groups)==2)
                self.assertEqual(b["same_autosaves"],b["date"]!="2274.03.07")
                self.assertEqual(b["same_actions"],b["date"]!="2310.03.25")
                for role in ("V","S","T"):
                    self.assertEqual(b["actions"][role],b["actions"]["O"])

    def test_prior_stock_recordings(self):
        old = [b["runs"][0] for b in evidence("writers")["comparisons"]]
        old.extend(b["runs"][0] for b in evidence("definitions")["batches"])
        remaining = {r["name"]:r for r in old}
        batches = [b for b in self.addresses["batches"] if b["workers"]]
        for batch,row in zip(batches,evidence("prefixes"),strict=True):
            pair, = [p for p in batch["pairs"] if p["pair"]=="OV"]
            self.assertEqual(batch["date"],row["date"])
            self.assertEqual(pair["first_tick_difference"],row["first_difference"])
            self.assertEqual(len(row["comparisons"]),10)
            witnesses = 0
            for comparison in row["comparisons"]:
                r = remaining.pop(comparison["name"])
                self.assertEqual(r["image"],ORIGINAL)
                self.assertEqual(r["tick_sha256"],comparison["tick_sha256"])
                length = comparison["common_ticks"]
                self.assertEqual(comparison["includes_first_difference"],length>row["first_difference"])
                self.assertLess(length,r["ticks"])
                witnesses += int(comparison["includes_first_difference"])
            self.assertGreater(witnesses,0)
        self.assertFalse(remaining)
