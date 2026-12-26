"""Recompute report relationships without the private save or game binary."""
import json
from itertools import combinations
from pathlib import Path
from statistics import median
import unittest

from patcher import AUDIT, ORIGINAL, RELEASE
from patcher.build import SITES


HERE = Path(__file__).resolve().parents[1] / "evidence"
IMAGES = {"stock": ORIGINAL, "release": RELEASE, "audit": AUDIT}


class Campaign(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((HERE / "quality.json").read_text())

    def test_input_and_roles(self):
        report = self.report
        self.assertRegex(report["input_sha256"], "^[0-9a-f]{64}$")
        names = set()
        for key, duration, size in (("serial", 3, 8), ("quiet", 10, 2),
                                    ("default", 10, 3), ("replication", 2, 9)):
            batch = report[key]
            self.assertEqual(batch["input_sha256"], report["input_sha256"])
            self.assertEqual((batch["start"], batch["start_tick"]), ("2274.03.07", 6))
            self.assertEqual((batch["ai"], batch["workers"]), (key!="quiet", key=="default"))
            self.assertEqual(len(batch["runs"]), size)
            for run in batch["runs"]:
                self.assertNotIn(run["name"], names)
                names.add(run["name"])
                self.assertEqual(run["image"], IMAGES[run["role"]])
                self.assertEqual(len(run["annual"]), duration)
                for i, row in enumerate(run["annual"],1):
                    self.assertEqual(row["date"], f"{2274+i}.03.07")
                    for entry in ("gamestate", "meta"):
                        self.assertRegex(row["archive"][entry]["sha256"], "^[0-9a-f]{64}$")
        for row in report["interrupted"]:
            self.assertNotIn(row["name"], names)
            names.add(row["name"])
            self.assertIn(row["image"], IMAGES.values())
        self.assertEqual(len(self.report["interrupted"]), 9)

    def test_synchronized_and_archives(self):
        for key, total, records in (("serial",10794,655074), ("quiet",35994,2219514)):
            batch = self.report[key]
            trace = batch["common_trace"]
            self.assertEqual((trace["ticks"],trace["controllers"]), (total,records))
            for category in ("actions","events","decisions","errors"):
                self.assertTrue(batch[category+"_equal"])
            runs = {r["name"]:r for r in batch["runs"]}
            for run in runs.values():
                self.assertEqual(run["tick_sha256"], trace["sha256"])
                self.assertEqual(run["controllers"], records)
            self.assertEqual([p["runs"] for p in batch["pairs"]], list(map(list,combinations(runs,2))))
            for pair in batch["pairs"]:
                a, b = (runs[n] for n in pair["runs"])
                self.assertEqual(pair["changes"], 0)
                self.assertIsNone(pair["first"])
                same = [x["date"] for x,y in zip(a["annual"],b["annual"],strict=True)
                        if x["archive"]==y["archive"]]
                self.assertEqual(same,pair["matching_archives"])
                self.assertEqual(pair["equal"], a["annual"]==b["annual"] and
                                 a["autosaves"]==b["autosaves"])
            for i, classes in enumerate(batch["annual_classes"]):
                self.assertCountEqual([n for group in classes for n in group], list(runs))
                values = []
                for group in classes:
                    self.assertIn("stock",{runs[n]["role"] for n in group})
                    archives = [runs[n]["annual"][i]["archive"] for n in group]
                    self.assertTrue(all(x==archives[0] for x in archives))
                    self.assertNotIn(archives[0], values)
                    values.append(archives[0])
        self.assertEqual(len(self.report["serial"]["annual_diagnostics"]),2)
        for row in self.report["serial"]["annual_diagnostics"]:
            delta = row["movement"]
            self.assertEqual((delta["fleets"], delta["ships"],delta["lines"]),(1,28,116))
            self.assertEqual(sum(delta["fields"].values()),116)
        self.assertFalse(self.report["quiet"]["pairs"][0]["equal"])

    def test_autosaves_include_every_phase(self):
        seen = {}
        for row in self.report["autosaves"]:
            self.assertIn(row["tick"], range(10))
            for variant in row["variants"]:
                for name in variant["names"]:
                    key = name, "autosave_"+row["date"]
                    self.assertNotIn(key, seen)
                    seen[key] = variant["archive"]
        for key in ("quiet", "serial", "replication"):
            for r in self.report[key]["runs"]:
                self.assertEqual(r["autosaves"], {date:archive for (name,date),archive
                                                 in seen.items() if name == r["name"]})
        # Synchronous tick equality alone must not erase the two different
        # movement states or count a partial launch as a complete witness.
        group, = [row for row in self.report["autosaves"]
                  if row["mode"]=="serial" and row["date"]=="2276.01.01" and row["tick"]==2]
        self.assertGreaterEqual(len(group["variants"]),3)
        stock = {r["name"] for key in ("serial","replication")
                 for r in self.report[key]["runs"] if r["role"]=="stock"}
        for variant in group["variants"]:
            self.assertTrue(stock.intersection(variant["names"]))
        self.assertTrue(any({"qualityLatestD","qualityTwoB"}.issubset(v["names"])
                            for v in group["variants"]))

    def test_replication_has_independent_original_witnesses(self):
        batch = self.report["replication"]
        self.assertEqual(batch["common_trace"]["ticks"],7194)
        self.assertEqual(len(batch["pairs"]),36)
        self.assertIn(["qualityTwoV","qualityTwoI"],batch["strict_classes"])
        self.assertTrue(all(row["changes"]==0 for row in batch["pairs"]))
        prior = [row for row in self.report["serial"]["runs"] if row["role"]=="stock"]
        candidate, = [row for row in batch["runs"] if row["role"]=="release"]
        self.assertTrue(any(row["annual"][:2]==candidate["annual"] for row in prior))

    def test_audit_deltas(self):
        for key in ("serial","default"):
            audit, = [run for run in self.report[key]["runs"] if run["role"]=="audit"]
            counts = audit["site_counts"]
            self.assertEqual(counts.keys(),SITES.keys())
            self.assertTrue(all(f==0 and min(a,b)>=0 for a,b,f in counts.values()))
            self.assertTrue(all(a+b>0 for a,b,_ in counts.values()))
            self.assertEqual(sum(a+b for a,b,_ in counts.values()),audit["checks"])
            self.assertEqual(audit["checks"], {"serial":6_603_839_765,
                                               "default":26_119_176_493}[key])

    def test_direct_pairs(self):
        release = json.loads((HERE / "linux.json").read_text())
        for name, digest, end in (("latest", self.report["input_sha256"], "2275.03.07"),
                                  ("opening", release["opening"]["input_sha256"], "2201.01.01")):
            data = json.loads((HERE / f"quality-{name}.json").read_text())
            self.assertEqual(data["save"], digest)
            self.assertEqual([r["image"] for r in data["runs"]],
                             [ORIGINAL, RELEASE, RELEASE, ORIGINAL])
            self.assertEqual(len({r["name"] for r in data["runs"]}), 4)
            for r in data["runs"]:
                self.assertEqual(r["description"]["mode"], "sim")
                final = r["description"]["final"]
                self.assertEqual((final["date"], final["tick"], final["run_active"]),
                                 (end, 0, False))
            a,b,c,d = [r["metrics"]["year_s"] for r in data["runs"]]
            self.assertGreater(min(a,b,c,d),0)
            result = data["metrics"]["year_s"]
            self.assertEqual((result["original"],result["patched"]),(median([a,d]),median([b,c])))
            self.assertAlmostEqual(result["speed_percent"],100*((a+d)/(b+c)-1))
            self.assertEqual(result["paired_speed_percent"],[(a/b-1)*100,(d/c-1)*100])
