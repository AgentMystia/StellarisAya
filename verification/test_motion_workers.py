"""Archived observations and crossed replays for the default worker pool."""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from unittest import TestCase, skipUnless

from . import motion_workers as workers, queue_choice as choice
from .tradition_pick_history import CANDIDATE, ORIGINALS, OTHERS


ROOT = Path(__file__).resolve().parents[2]
STOCK = ROOT.parent / "bootstrap/stellaris"
TRIAL = ROOT / "build/static-recompile/candidates/v30d/stellaris"
FOLDER = workers.FILE.parent


def receipt(name):
    return json.loads((FOLDER / (name + ".json")).read_bytes())


class WorkerTrials(TestCase):
    def test_order_changes_inside_equal_prefix(self):
        report = receipt("workers")
        mapping = report["mapping"]
        self.assertEqual((mapping["calls"], mapping["local"]), (798,342))
        sites = []
        for row in report["runs"]:
            _, calls, count = workers.calls.verify_history(row, mapping)
            self.assertEqual(count, 57)
            self.assertEqual([i for i,_ in calls], list(range(1,58)))
            sites.append(dict(calls))
        for p,(a,b),different,first in zip(report["pairs"], [(0,1),(0,2),(1,2)], [16,19,18],
                                            [(544,1784),(534,1774),(534,1774)], strict=True):
            self.assertTrue(p["same_prefix"] and p["same_sites"])
            self.assertFalse(p["same_history"])
            self.assertEqual(sum(sites[a][k]!=sites[b][k] for k in sites[a]), different)
            self.assertEqual(tuple(p["first"][k]["index"] for k in ("controllers","global")), first)

    def test_cannot_substitute_a_draw_or_observation(self):
        report = receipt("workers")
        for field in (3,4):
            row = deepcopy(report["runs"][2])
            row["counter"]["rows"][2][field] += 1
            with self.assertRaises(ValueError):
                workers.calls.verify_history(row, report["mapping"])

    @skipUnless(STOCK.is_file() and TRIAL.is_file(), "requires stock and v30d")
    def test_replay(self):
        result = workers.audit(STOCK.read_bytes(), TRIAL.read_bytes(), receipt("workers"))
        self.assertEqual(result, receipt("worker-replay"))
        self.assertEqual(len(result["assignments"]), 9)
        self.assertEqual({r["steps"] for r in result["replay"].values()}, {171})


class QueueObservations(TestCase):
    def test_private_draws_from_same_history(self):
        self.assertEqual(choice.select(16_781_362), 42)
        self.assertEqual(choice.select(16_781_367), 9)
        self.assertEqual(choice.select(16_781_432), 9)
        self.assertEqual([(choice.first_day(n),choice.predict(n)) for n in
                          (16_781_334,16_781_348,16_781_339)], [(178,2),(200,0),(177,3)])
        self.assertEqual(choice.select(16_781_367, choice.COLONIES[1:]), 40)

    def test_fixed_cohort(self):
        r = receipt("worker-saves")
        self.assertEqual(r["trial"]["tag"], CANDIDATE)
        self.assertEqual([k["tag"] for k in r["stock"]], ORIGINALS)
        self.assertEqual([k["tag"] for k in r["held_out"]], OTHERS)
        data = (FOLDER / "queue-forecast.json").read_bytes()
        self.assertEqual(sha256(data).hexdigest(), r["forecast"])
        forecast = json.loads(data)
        self.assertEqual(len(forecast), 25)
        for k in r["held_out"]:
            self.assertEqual(forecast[k["tag"]], dict(progress=k["progress"] or 0,values=k["increments"]))
        rows = r["stock"] + r["held_out"] + [r["trial"]]
        counts = Counter()
        for k in rows:
            start = k["private_1744"]
            p = k["progress"] or 0
            self.assertEqual(choice.first_day(start), k["first_day"])
            self.assertEqual(choice.predict(start), p)
            base = [1674,1674,1675,1674,1674]
            self.assertEqual(k["increments"], [v+int(p==5-i) for i,v in enumerate(base)])
            self.assertEqual(k["tick"] in (2,4), True)
            pending = start+126-max(0,p-1)
            self.assertEqual(k["payer"], pending+((16 if p else 14) if k["tick"]==4 else 0))
            counts[p] += 1
        self.assertEqual(counts, {0:20,1:14,2:7,3:4,4:1,5:4})

    @skipUnless(STOCK.is_file() and TRIAL.is_file() and (choice.TOOLS/"machine.py").is_file(),
                "requires both images and the parent oracle")
    def test_minister(self):
        self.assertEqual(json.loads(json.dumps(choice.compare(STOCK, TRIAL))), receipt("queue-choice"))
