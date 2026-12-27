"""Keep original matching, processor speed and game result comparisons distinct."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from benchmarks import guarded_years as screen


def sample():
    rows=[]
    for label,t in zip(screen.ORDER,[102,89,79,80,90,101],strict=True):
        observable={field:"fixed" for field in screen.VISIBLE}
        rows.append(dict(label=label,seconds=t,tag="eq11m2200"+label,
                         image=screen.PRODUCTS[label[0]],**observable))
    return dict(mode="sim",date="2200.01.01",runs=rows)


class Timing(unittest.TestCase):
    def test_observed_ui(self):
        root=Path(__file__).resolve().parents[1]
        data=json.loads((root/"benchmarks/v25g-u.json").read_bytes())
        content=json.loads((root/"evidence/v25g-control.json").read_bytes())
        self.assertEqual(data["products"],screen.PRODUCTS)
        self.assertEqual(data["content"],content["dlc"]["host"])
        self.assertEqual(data["paused"],content["dlc"]["paused"])
        self.assertEqual(data["save"],content["G"]["2310.03.25"]["save"])
        self.assertEqual(data["selection"],"67025a4e8f3bd031afb05124b0c6614f1a1511cbcb9c9978b414b9d29e54d51e")
        self.assertEqual([r["frames"] for r in data["runs"]],[84,346,82,83,343,83])
        summary=screen.summarize(data)
        self.assertEqual(data["summary"],summary)
        for base in "AR":
            for metric in ("frame_ms","frame_p95"):
                self.assertEqual(summary[base][metric]["direction"],"slower")
                self.assertEqual(summary[base][metric]["matched"],2)
            self.assertEqual(summary[base]["idle_ms"]["direction"],"mixed")
        self.assertEqual(summary["A"]["drag_ms"]["direction"],"mixed")
        self.assertEqual(summary["A"]["drag_worst_ms"]["direction"],"mixed")
        self.assertAlmostEqual(summary["A"]["frame_ms"]["median_change_pct"],0.4624969462)
        self.assertAlmostEqual(summary["R"]["frame_ms"]["median_change_pct"],302.7056305412)

    def test_all_matched(self):
        data=screen.summarize(sample())
        self.assertTrue(all(data["gates"].values()))
        for k in ("A","R"):
            trial=data[k]["seconds"]
            self.assertEqual(trial["matched"],2)
            self.assertEqual(trial["direction"],"faster")
            self.assertEqual(trial["matched_direction"],"faster")
            self.assertLess(trial["worst_pair_change_pct"],0)
            self.assertLess(trial["worst_run_change_pct"],0)
            self.assertEqual(trial["matched_gain_pct"],trial["median_gain_pct"])
            self.assertLess(trial["matched_change_pct"],0)
            self.assertNotEqual(-trial["matched_change_pct"],trial["matched_gain_pct"])

    def test_matching_two_non_originals_is_not_an_original_match(self):
        table=sample()
        for i in (1,2):
            table["runs"][i]["end"]="both-changed"
        data=screen.summarize(table)
        self.assertFalse(data["gates"]["v25g_matches_original"])
        pair=data["R"]["seconds"]["pairs"][0]
        self.assertEqual(pair["differences"],[])
        self.assertFalse(pair["both_match_original"])
        self.assertEqual(data["R"]["seconds"]["matched"],1)
        self.assertIsNone(data["R"]["seconds"]["matched_direction"])
        self.assertEqual(data["R"]["seconds"]["direction"],"faster")
        table["runs"][4]["autosaves"]="other"
        data=screen.summarize(table)
        self.assertIsNone(data["gates"]["matched_not_worse_than_v9"])
        self.assertEqual(data["R"]["seconds"]["matched"],0)
        self.assertIsNone(data["R"]["seconds"]["matched_direction"])
        self.assertEqual(data["A"]["seconds"]["matched"],1)

    def test_mixed(self):
        table=sample()
        table["runs"][2]["seconds"]=120
        summary=screen.summarize(table)["R"]["seconds"]
        self.assertEqual(summary["direction"],"mixed")
        self.assertEqual(summary["matched_direction"],"mixed")
        self.assertAlmostEqual(summary["worst_pair_change_pct"],100*(120/89-1))
        self.assertAlmostEqual(summary["worst_run_change_pct"],100*(120/90-1))
        table=sample()
        for i in (2,3):
            table["runs"][i]["seconds"]=95
        data=screen.summarize(table)
        self.assertFalse(data["gates"]["not_worse_than_v9"])
        self.assertEqual(data["A"]["seconds"]["direction"],"faster")
        self.assertEqual(data["R"]["seconds"]["direction"],"slower")

    def test_guard_inputs(self):
        original=sample()
        for change in ("order","tag","identity","duration","missing"):
            data=deepcopy(original)
            rows=data["runs"]
            if change=="order":
                rows.reverse()
            if change=="tag":
                rows[0]["tag"]=rows[-1]["tag"]
            if change=="identity":
                rows[3]["image"]=rows[4]["image"]
            if change=="duration":
                rows[2]["seconds"]=float("nan")
            if change=="missing":
                rows.pop()
            with self.assertRaises(ValueError):
                screen.summarize(data)
