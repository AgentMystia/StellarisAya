"""Check the published fixed-schedule observations without private inputs."""
import json
from itertools import combinations
from pathlib import Path
import unittest

from patcher import ORIGINAL, RELEASE


ROOT = Path(__file__).resolve().parents[1]/"evidence"


class Observer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((ROOT/"observer.json").read_text())
        cls.previous = json.loads((ROOT/"quality.json").read_text())
        cls.release = json.loads((ROOT/"linux.json").read_text())

    def schedule(self, report, count, years):
        schedule = report["observer"]
        self.assertEqual((schedule["requested_ms"],schedule["day_mod_30"],schedule["tick"]),
                         (125,0,1))
        self.assertEqual(len(schedule["runs"]),count)
        for run in schedule["runs"].values():
            self.assertEqual(run["count"],12*years)
            self.assertGreaterEqual(run["min_ns"],125_000_000)
            self.assertGreaterEqual(run["max_ns"],run["min_ns"])
            self.assertRegex(run["log_sha256"],"^[0-9a-f]{64}$")

    def test_strict_pairs(self):
        for key,years,autos in (("opening",10,5),("serial",2,4),("quiet",10,5)):
            row = self.data["trials"][key]
            self.schedule(row,2,years)
            self.assertTrue(row["equal"])
            self.assertEqual(row["images"],[ORIGINAL,RELEASE])
            self.assertEqual(row["roles"],["stock","release"])
            self.assertEqual((row["ai"],row["workers"]),(key!="quiet",False))
            self.assertEqual(len(row["annual"]),years)
            self.assertEqual(len(row["autosaves"]),autos)
            if key=="opening":
                self.assertEqual(row["input_sha256"],self.release["opening"]["input_sha256"])
                self.assertEqual(row["synchronous"]["ticks"],36000)
                self.assertEqual(row["synchronous"]["controllers"],2220994)
                self.assertEqual(row["synchronous"]["country_ids_without_controller"],216)
            else:
                self.assertEqual(row["input_sha256"],self.previous["input_sha256"])
                prior = self.previous["quiet" if key=="quiet" else "replication"]
                self.assertEqual(row["synchronous"],prior["common_trace"])

    def test_archives(self):
        def flatten(report):
            records = {}
            for r in report["observations" if "observations" in report else "autosaves"]:
                for variant in r["variants"]:
                    for name in variant["names"]:
                        key = (name,r["mode"],r["date"])
                        self.assertNotIn(key,records)
                        records[key] = (r["tick"],variant["archive"])
            return records
        combined = flatten(self.data)
        for key,record in flatten(self.previous).items():
            self.assertEqual(combined[key],record)
        witness = self.data["witness"]
        self.assertEqual(witness["names"],["phaseTrialO","phaseTrialV","qualityPlayV","qualityLatestD"])
        self.assertEqual((witness["date"],witness["tick"]),("2275.07.01",2))
        for name in witness["names"]:
            self.assertEqual(combined[name,"serial",witness["date"]],(2,witness["archive"]))
        for mode in ("serial","quiet"):
            batch = self.data["trials"][mode]
            for name in batch["observer"]["runs"]:
                for date,archive in batch["autosaves"].items():
                    self.assertEqual(combined[name,mode,date.removeprefix("autosave_")],(2,archive))

    def test_separate_divergence(self):
        batch = self.data["mid"]
        self.schedule(batch,4,2)
        self.assertEqual(batch["input_sha256"],self.release["manual_save_sha256"])
        self.assertEqual([r["image"] for r in batch["runs"]],[ORIGINAL,RELEASE,ORIGINAL,ORIGINAL])
        names = [r["name"] for r in batch["runs"]]
        self.assertEqual([p["runs"] for p in batch["pairs"]],list(map(list,combinations(names,2))))
        first = batch["pairs"][0]
        self.assertFalse(first["equal"])
        private = batch["initial_difference"]["controllers"]
        self.assertEqual((private["index"],private["tick"],private["membership"]),(2118,4,0))
        self.assertEqual(private["changes"],[{"count":[67147,67146]}])
        self.assertEqual(private["counts"],[658907561]*2)
        self.assertEqual(batch["initial_difference"]["global"]["index"],2138)
        for p in batch["pairs"][:3]:
            self.assertFalse(p["equal"])
            self.assertEqual(p["first"]["index"],private["index"])
            self.assertFalse(p["first"]["same_controllers"])
        exact, = batch["exact"]
        self.assertEqual(exact["names"],["phaseMidV","phaseMidA"])
        self.assertEqual(exact["synchronous"]["controllers"],485482)
        self.assertEqual(len(exact["autosaves"]),4)
        self.assertEqual(batch["unmatched_nonstock"],[])
        self.assertEqual([p["equal"] for p in batch["pairs"]],[False]*3+[True,False,False])
        for p in batch["pairs"][-2:]:
            self.assertEqual(p["first"]["index"],6830)
            self.assertTrue(p["first"]["same_controllers"])
            self.assertEqual(p["first"]["counts"],[695583930,695583929])
            self.assertEqual(p["matching_archives"],["2311.03.25"])
            self.assertEqual(len(p["matching_autosaves"]),4)
        self.assertEqual(len(batch["earlier_prefixes"]),12)
        match, = [p for p in batch["earlier_prefixes"] if p["runs"]==["phaseMidV","dec22MidA"]]
        self.assertTrue(match["same_trace"])
        self.assertEqual(match["annual"],["2311.03.25","2312.03.25"])
