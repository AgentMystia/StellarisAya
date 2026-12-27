"""Independently recompute all paired WORD timings, including slow short inputs."""
from collections import Counter
from copy import deepcopy
import json
from statistics import median
from unittest import TestCase

from benchmarks import flag_threshold as run
from . import flag_threshold as proof
from .root_flow import require


def audit(data):
    records = run.validate(data)
    require(len(data["runs"]) == 72 and len(records) == 78, "incomplete series")
    for slots in zip(*run.ORDERS, strict=True):
        require(all(slots.count(k) == 2 for k in run.KEYS), "unbalanced positions")
    table = {k: [] for k in run.KEYS}
    for i, order in enumerate(run.ORDERS):
        for j, k in enumerate(order):
            row = data["runs"][6*i+j]
            require((row["group"], row["key"]) == (i, k), "wrong process order")
            times = row["times"]
            require(len(times) == len(records) and all(type(t) is int and t > 0 for t in times), "wrong times")
            table[k].append(times)
    result = {}
    for key in proof.WIDTH:
        result[key] = {}
        for ref in run.prior.BASE:
            rows = result[key][ref] = {}
            for j, item in enumerate(records):
                a, b = ([t[j] for t in table[k]] for k in (key, ref))
                ratios = [x/y-1 for x, y in zip(a, b, strict=True)]
                center = median(ratios)
                ranges = [(max(s)-min(s))/median(s) for s in (a, b)]
                status = ("faster" if max(ratios) < 0 and -center > max(ranges) else
                          "slower" if min(ratios) > 0 and center > max(ranges) else "mixed")
                slow = sum(x > 0 for x in ratios)
                stats = run.prior.stats.compare(a, b, item["total"])
                require((status, slow, center*100) == (stats["direction"], stats["slow"], stats["median_pct"]),
                        "different classification")
                rows[item["name"]] = (status, slow, round(center*100, 3))
    return result


class Threshold(TestCase):
    def test_proof(self):
        data = json.loads(proof.CERT.read_bytes())
        self.assertEqual((data["stock"], data["parent"]), (proof.ORIGINAL, proof.rem.PARENT))
        self.assertEqual((len(data["inherited"]), data["faults"]["count"]), (13, 10720))
        for key, item in data["variants"].items():
            self.assertEqual(item["signals"]["output"], data["faults"]["output"])
            self.assertEqual((item["exits"]["cases"], item["exits"]["flags"]), (20510, 68))
            self.assertEqual(item["proof"]["queries"]["visible"]["status"], "unsat")
            self.assertEqual(item["control"]["query"]["status"], "sat")
            self.assertEqual(item["control"]["flags"], ["0x602", "0x606" if key == "HC" else "0x682"])
            self.assertEqual(len(item["link"]["exits"]), 3 if key == "HC" else 4)
            self.assertEqual(item["events"], dict(normal=1299, fault=272, last=68, insert=194, erase=194, after=194))

    def test_timings(self):
        data = json.loads(run.PLAN.with_name("flag-threshold.json").read_bytes())
        audit(data)
        bad = deepcopy(data)
        bad["runs"][5]["key"] = bad["runs"][4]["key"]
        with self.assertRaisesRegex(ValueError, "wrong process order"):
            audit(bad)
        bad = deepcopy(data)
        bad["programs"]["LC"]["pieces"]["scan"] = "0"*64
        with self.assertRaisesRegex(ValueError, "unverified"):
            audit(bad)


if __name__ == "__main__":
    for key, refs in audit(json.loads(run.PLAN.with_name("flag-threshold.json").read_bytes())).items():
        for ref, rows in refs.items():
            controls = {k: v for k, v in rows.items() if k.startswith("control/")}
            print(key, ref, Counter(v[0] for v in controls.values()), "warnings", sum(v[1] >= 11 for v in controls.values()))
            print("live", [v for k, v in rows.items() if k.startswith("live/")])
            if ref == "O":
                for name, row in controls.items():
                    if row[1] >= 11 or "/337/" in name:
                        print(name, row)
