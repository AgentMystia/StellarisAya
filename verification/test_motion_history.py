"""Make raw archive comparisons and the allowance for diagnostic time lines explicit."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from benchmarks import guarded_years as years
from . import motion_history as history


ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT/"evidence/v30d"
LIVE = ROOT.parent/"build/static-recompile/live"


class History(TestCase):
    def test_raw_timing_only(self):
        with TemporaryDirectory() as work:
            a, b = [Path(work)/s for s in ("a", "b")]
            a.write_bytes(b"[03:20:45]one\r\n[04:55:10]two\r\nPerformance run took 19.50s\r\n")
            b.write_bytes(b"[10:01:02]one\r\n[10:01:03]two\r\nPerformance run took 15s\r\n")
            self.assertEqual(history.compare_logs(a,b,"game.log")["elapsed"], ["19.50","15"])
            b.write_bytes(b"[10:01:02]two\r\n[10:01:03]one\r\nPerformance run took 15s\r\n")
            with self.assertRaises(ValueError):
                history.compare_logs(a,b,"game.log")
            b.write_bytes(a.read_bytes()+b"Performance run took 15s\r\n")
            with self.assertRaises(ValueError):
                history.compare_logs(a,b,"game.log")

    def test_coverage(self):
        data = json.loads((BASE/"raw.json").read_bytes())
        records = list(data["years"].values())
        self.assertEqual(len(records),4)
        outputs = [s for row in records for s in row["identical_saves"].values()]
        self.assertEqual(len(outputs),12)
        opening = data["years"]["2200"]["identical_saves"]
        # The first anniversary and January autosave are distinct files
        # carrying the same bytes in both the stock and candidate profiles.
        self.assertEqual(opening["2201.01.01.sav"], opening["autosave_2201.01.01.sav"])
        self.assertEqual(len({s["sha256"] for s in outputs}),11)
        self.assertEqual(sum(s["bytes"] for s in outputs),52_417_693)
        self.assertTrue(all(sum(s.startswith("autosave_") for s in row["identical_saves"]) == 2
                            for row in records))

    def test_selection(self):
        selection = json.loads((ROOT/"benchmarks/v30d-u.json").read_bytes())
        control = json.loads((ROOT/"evidence/v30d-control.json").read_bytes())
        self.assertEqual(selection["products"],years.L.products)
        self.assertEqual(selection["summary"], years.summarize(selection,cohort=years.L))
        self.assertEqual(selection["content"],control["dlc"]["host"])
        self.assertEqual(selection["paused"],control["dlc"]["paused"])
        self.assertEqual(selection["selection"],
                         "67025a4e8f3bd031afb05124b0c6614f1a1511cbcb9c9978b414b9d29e54d51e")
        self.assertEqual(selection["summary"]["A"]["frame_ms"]["direction"],"mixed")
        self.assertEqual(selection["summary"]["R"]["frame_ms"]["direction"],"slower")
        sample = json.loads((BASE/"annual-samples.json").read_bytes())["remaining_families"]["paused"]
        self.assertEqual((sample["main"],sample["total"]),(19854,22195))
        self.assertTrue(all(v["edited"]==0 for v in sample["sampled"].values()))

    def test_serial_timing(self):
        screen = json.loads((ROOT/"benchmarks/v30d-y2307.json").read_bytes())
        self.assertEqual(screen["summary"], years.summarize(screen,cohort=years.L))
        measurements = screen["summary"]["A"]["seconds"]
        self.assertEqual(measurements["matched"],2)
        self.assertTrue(measurements["all_faster"])
        self.assertEqual(measurements["direction"], "mixed")
        self.assertLess(abs(measurements["median_change_pct"]), measurements["spread_pct"]["L"])
        archive = json.loads((BASE/"timed-archives.json").read_bytes())
        self.assertEqual(set(archive["archives"]), set(years.L.order))
        self.assertTrue(all(len(row)==3 for row in archive["archives"].values()))
        self.assertTrue(all(v == archive["archives"]["A1"] for v in archive["archives"].values()))
        self.assertFalse(any(archive["changed"].values()))

    @skipUnless(all((LIVE/("eq33y2307"+label)/"complete.json").is_file()
                    for label in years.L.order), "requires the local independent timing set")
    def test_local_timing_archives(self):
        screen = json.loads((ROOT/"benchmarks/v30d-y2307.json").read_bytes())
        self.assertEqual(history.timed_archives(LIVE, screen), json.loads((BASE/"timed-archives.json").read_bytes()))

    @skipUnless(all((LIVE/f"eq33s{year}L/complete.json").is_file()
                    for year in (2200,2274,2310,2320)), "requires the local full-DLC runs")
    def test_local_bytes(self):
        self.assertEqual(history.audit(LIVE), json.loads((BASE/"raw.json").read_bytes()))
