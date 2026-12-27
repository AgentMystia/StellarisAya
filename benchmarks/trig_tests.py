"""Read-only checks for Wave arithmetic, linked code, observations and planned order."""
from collections import Counter
from copy import deepcopy
import json
from unittest import TestCase

from . import band_trig as m, trig_bench as trial, trig_proof as proof, trig_wave as wave


class Wave(TestCase):
    def test_intervals(self):
        info = proof.arithmetic()
        self.assertEqual(sum(info["paths"].values()), 1 << 64)
        self.assertEqual(info["paths"]["direct"], m.QUARTER+1)
        self.assertEqual(info["paths"]["general"]+info["paths"]["direct"], 2*proof.INNER+1)
        for bound in (proof.LIMIT, proof.INNER, m.QUARTER, 0):
            for signed in (bound, -bound):
                for x in range(signed-3, signed+4):
                    self.assertEqual(abs(x)<=proof.LIMIT, (x+proof.LIMIT)%m.MOD < 2*proof.LIMIT+1)
                    square = x*x
                    old = ((square >> 5)*m.SQUARE) >> 71
                    self.assertEqual(old, square//m.SCALE)
                    self.assertEqual(old, square*m.PRODUCT >> 78)
                    self.assertEqual(old>proof.LIMIT, square>proof.SQUARE_LAST)

    def test_normalized_products(self):
        for x in range(m.QUARTER+1):
            b = x*x*m.PRODUCT >> 78
            c = b*x*m.PRODUCT >> 78
            d = c*x*m.PRODUCT >> 78
            e = d*x*m.PRODUCT >> 78
            self.assertLess(d+proof.LIMIT, m.WORD)
            self.assertEqual(m.quarter(x), x-c//6+e//120)

    def test_evidence(self):
        report = json.loads(trial.check.PROOF.read_bytes())
        self.assertEqual(report["source"], wave.sha_file(wave.SOURCE))
        self.assertEqual(report["block"], proof.BLOCK)
        self.assertEqual(report["paired"]["inner"], 2*proof.INNER+1)
        self.assertEqual(report["arithmetic"], proof.arithmetic())
        self.assertEqual(report["native"]["base"]["pairs"], 4*m.PERIOD)
        self.assertEqual(len(report["symbolic"]["queries"]), 6)
        self.assertTrue(all(x["status"] == "unsat" for x in report["symbolic"]["queries"].values()))
        self.assertEqual(len(report["controls"]), 7)
        self.assertTrue(all(x["solver"]["status"] == "sat" for x in report["controls"].values()))
        self.assertEqual(report["controls"]["live_before_pop"]["changed"],
                         {"pre_pop": ["rbx"], "return": []})
        self.assertEqual(sum(row["calls"] for row in report["parent"].values()), 1440)
        self.assertEqual(report["synthetic"]["interleaved"]["calls"], 399)
        for item in report["parent"].values():
            self.assertEqual(item["helpers"]*21, item["instructions_saved"])

    def test_balance(self):
        labels = set(trial.LABELS)
        self.assertEqual(len(trial.ORDERS), 8)
        for row in trial.ORDERS:
            self.assertEqual(set(row), labels)
        for column in zip(*trial.ORDERS, strict=True):
            self.assertEqual(Counter(column), dict.fromkeys(labels, 2))
        pairs = Counter((a,b) for row in trial.ORDERS for a,b in zip(row, row[1:]))
        self.assertEqual(pairs, {(a,b): 2 for a in labels for b in labels if a != b})
        for new, old in trial.PAIRS:
            self.assertEqual(trial.LABELS[new][0], trial.LABELS[old][0])

    def test_archived_processes(self):
        path = trial.PLAN.with_name("trig_measurements.json")
        self.assertEqual(wave.sha_file(path), "05935838acb43ab8f1290afeacc4fd08fbcc091387060da3fe1011b9cd39a4ca")
        data = json.loads(path.read_bytes())
        result = trial.summarize(data)
        self.assertEqual(len(data["records"]), 96)
        self.assertEqual(len(result), 16)
        for ref, fast in (("W/O", 15), ("T/R", 11)):
            values = [row["pairs"][ref] for row in result.values()]
            self.assertEqual(sum(p["direction"] == "faster" for p in values), fast)
            self.assertFalse(any(p["slower"] >= 7 for p in values))
            for tick in (31, 1801, 3451):
                self.assertEqual(result[f"tick{tick}_all"]["pairs"][ref]["faster"], 8)
        for field in ("role", "cohort", "position"):
            bad = deepcopy(data)
            bad["records"][0][field] = None
            with self.assertRaisesRegex(ValueError, "order"):
                trial.summarize(bad)
        data["records"].pop()
        with self.assertRaisesRegex(ValueError, "incomplete processes"):
            trial.summarize(data)
