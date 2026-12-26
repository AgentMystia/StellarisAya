"""Cross-check the public registry report without distributing game data."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import unittest

from patcher import ORIGINAL, RELEASE


DATA = Path(__file__).resolve().parents[1]/"evidence"


class DefinitionObservations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((DATA/"definitions.json").read_text())

    def test_writer_inventory(self):
        sites = self.report["sites"]
        self.assertEqual(sites["routines"],1014)
        self.assertEqual(sites["direct"],{"mov":2728,"add":11})
        self.assertEqual(len(set(sites["ordinary"])),49)
        self.assertLessEqual({"0xa37d66","0xa380f9"},set(sites["ordinary"]))
        intervals = self.report["intervals"]
        self.assertEqual([len(g) for g in intervals],[3,3,3])
        addresses = [x for g in intervals for x in g]
        self.assertEqual(len(set(addresses)),9)
        self.assertEqual(set(addresses),set(sites["monitored"])|{"0xb996f4"})
        self.assertFalse(set(addresses) & set(sites["ordinary"]))

    def test_paired_observations(self):
        release = json.loads((DATA/"linux.json").read_text())
        latest = json.loads((DATA/"quality.json").read_text())
        inputs = {"2200.01.01":release["opening"]["input_sha256"],
                  "2274.03.07":latest["input_sha256"],"2310.03.25":release["manual_save_sha256"]}
        schedules = defaultdict(set)
        totals = Counter()
        names = set()
        for pair in self.report["batches"]:
            day = pair["date"]
            rotation = pair["rotation"]
            self.assertEqual(pair["save"],inputs[day])
            self.assertNotIn(rotation,schedules[day])
            schedules[day].add(rotation)
            self.assertEqual(pair["phase"],0 if day=="2200.01.01" else 6)
            n = 3600-pair["phase"]
            totals["pairs"] += n
            a,b = pair["runs"]
            self.assertEqual((a["image"],b["image"]),(ORIGINAL,RELEASE))
            self.assertEqual(pair["different_fields"],0)
            self.assertTrue(0<pair["different_simulation"]<=n)
            self.assertLess(pair["first"]["simulation"],n)
            self.assertNotEqual(a["tick_sha256"],b["tick_sha256"])
            for key in ("fields_sha256","changes","start","end"):
                self.assertEqual(a[key],b[key])
            for run in pair["runs"]:
                self.assertNotIn(run["name"],names)
                names.add(run["name"])
                self.assertEqual(run["ticks"],n)
                self.assertEqual(run["start"]["count"],47443)
                self.assertEqual(run["end"]["count"],47443)
                self.assertEqual(run["end"]["marked"],run["start"]["marked"]+1)
                change, = run["changes"]
                self.assertEqual(change["changes"],{"set":1})
                monitor = run["breakpoints"]
                self.assertEqual(monitor["stores"],{})
                starts = monitor["start_positions"]
                self.assertEqual(starts,[pair["phase"],1200,2400])
                control = (2-rotation)%3
                self.assertEqual(monitor["positive_control"],1200*(control+1)-starts[control])
                totals["controls"] += monitor["positive_control"]
        self.assertEqual(set(schedules),set(inputs))
        self.assertTrue(all(s=={0,1,2} for s in schedules.values()))
        self.assertEqual((len(names),totals["pairs"],totals["controls"]),(18,32364,21576))
