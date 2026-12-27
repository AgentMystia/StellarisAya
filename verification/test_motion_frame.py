"""Check the published path, access and cost certificates without the private ELF files."""
from collections import Counter
from copy import deepcopy
from itertools import product
import json
from random import Random
from unittest import TestCase

from benchmarks import band_trig as angles
from patcher import ORIGINAL, angle_product
from . import motion_frame as frame, motion_combined as combined, motion_exact as exact
from . import motion_normal as normal, motion_prices as prices, motion_streams as streams


class Parent(TestCase):
    def test_paths(self):
        data = exact.read(frame.FILE)
        self.assertEqual(data["proof"], exact.build_hash(exact.HERE/"proof-v28m.json"))
        self.assertEqual((data["stock"], data["candidate"]), (ORIGINAL, angle_product.PRODUCT))
        self.assertEqual(data["paths"], sorted(data["witnesses"]))
        self.assertEqual(data["paths"], list(frame.PATHS))
        self.assertEqual((data["instructions"], data["states"], len(data["calls"])), (1798, 2889, 16))
        for path, case in data["witnesses"].items():
            gates = [s.lower() for s in path if s.isupper()]
            roots = [[s, angles.pair(*pair)] for s, pair in zip(gates, case["inputs"], strict=True)
                     if angles.pair(*pair)]
            self.assertEqual([r for r in case["roots"] if r[0] != "e"], roots)
            self.assertEqual("".join(k for k, _ in case["roots"]), "".join(c for c in path if c in "abcde"))
        self.assertEqual(data["controls"]["same_paths"]["rejection"], ["different frame", "edges"])
        for control in ("skip_sine", "repeat_pair", "wrong_helper"):
            self.assertEqual(data["controls"][control]["rejection"][0], "invalid prefix")

    def test_pair_observations(self):
        data = exact.read(combined.STREAMS)
        vectors = data["vectors"]
        self.assertEqual(vectors, {k: list(v) for k, v in streams.VECTORS.items()})
        seen = Counter()
        for b, c in product(vectors, repeat=2):
            item = data["results"][b+"/"+c]
            x, y = (angles.pair(*vectors[k]) for k in (b, c))
            self.assertEqual(item["arguments"], [x, y])
            seen[("b"*bool(x)+"c"*bool(y)) or "-"] += 1
            change = streams.counts.add(streams.row("b", x), streams.row("c", y))
            self.assertEqual(item["delta"], list(change))
        self.assertEqual(seen, data["groups"])
        self.assertEqual(sum(r["events"] for r in data["results"].values()), 78670)
        self.assertEqual({k: v["same_output"] for k, v in data["controls"].items()},
                         dict(repeat1=True, repeat2=False, swap=False))


class Corrections(TestCase):
    def test_all_short_accesses(self):
        h, p = normal.H, normal.P
        for sign, q, r in product((-1, 1), range(11), (0, 1, h-1, h, h+1, p-1)):
            x = sign*(q*p+r)
            model = normal.Reduction(x)
            events = [("read", normal.SOURCE, 8, x), ("write", normal.DEST, 8, x),
                      ("read", normal.HALF, 8, h)]
            values = [x]
            while x < -h or x > h:
                x += p if x < 0 else -p
                values.append(x)
                events.extend([("read", normal.PERIOD, 8, p), ("write", normal.DEST, 8, x),
                               ("read", normal.HALF, 8, h)])
            self.assertEqual([model.value(i) for i in range(1+model.steps)], values)
            self.assertEqual([model.event(i)[1:] for i in range(len(events))], events)
            for i in (-1, len(events)):
                with self.assertRaisesRegex(ValueError, "event index"):
                    model.event(i)

    def test_large_indices(self):
        raw = exact.read(normal.FILE)
        self.assertEqual(raw["queries"], normal.proof())
        rng = Random(27144646)
        for x, rows in raw["cases"].items():
            r = normal.Reduction(int(x))
            self.assertEqual(rows["steps"], r.steps)
            self.assertEqual(rows["result"], r.value(r.steps))
            self.assertEqual(rows["events"], 3*(1+r.steps))
            self.assertEqual([(w["start"], w["count"]) for w in rows["windows"]], normal.windows(r.steps))
            if r.steps > 8:
                for i in (0, 1, r.steps//2, r.steps-2, r.steps-1, rng.randrange(r.steps)):
                    before, after = r.value(i), r.value(i+1)
                    self.assertGreater(abs(before), normal.H)
                    self.assertEqual(before-after, normal.P if before > 0 else -normal.P)
                    self.assertEqual(r.event(3*i+4)[1:], ("write", normal.DEST, 8, after))
        for out in (-(1 << 63)-1, 1 << 63):
            with self.assertRaisesRegex(ValueError, "out of range"):
                normal.Reduction(out)


class Combined(TestCase):
    def test_necessity_and_coverage(self):
        data = exact.read(combined.FILE)
        self.assertEqual(data, json.loads(json.dumps(combined.build())))
        for section, count in (("complete", 8), ("interruptible", 7)):
            proof = data[section]
            self.assertEqual(len(proof["tests"]), count)
            rows = {k: v for k, v in data["rows"].items() if section != "complete" or k in data["completed"]}
            prices.verify(rows, proof)
            changed = deepcopy(proof)
            changed["implications"]["Motion/tiny"]["slack"][0] += 1
            with self.assertRaisesRegex(ValueError, "failed domination"):
                prices.verify(rows, changed)
            changed = deepcopy(proof)
            changed["tests"]["A/0"]["prices"] = [0]*9
            with self.assertRaisesRegex(ValueError, "false counterexample"):
                prices.verify(rows, changed)
        self.assertEqual(data["controls"]["B/2"]["prefix"], 2)
        self.assertEqual(data["controls"]["C/2"]["prefix"], 0)
