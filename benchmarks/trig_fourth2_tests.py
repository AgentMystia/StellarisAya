"""Cost and recurrence checks for independent D2 Motion validation."""
from copy import deepcopy
import json
from math import isqrt
from unittest import TestCase

from . import trig_fourth as d, trig_fourth2 as check, trig_fourth2_trace as second
from . import trig_fourth2_bench as timing


class FourthCost(TestCase):
    def test_reachable_divisions(self):
        edges = d.attainable()
        for u, v in d.pairs(edges):
            n = d.math.pair(u, v)
            if not n:
                continue
            divisors = second.iterations(n)
            before, after = second.cost(n, len(divisors))
            if n == 1:
                self.assertEqual((before, after), (3, 3))
                continue
            self.assertEqual(divisors[-1], isqrt(n))
            self.assertEqual(divisors[0], n//2)
            self.assertLess(after, before)
            self.assertTrue(all(a > b for a, b in zip(divisors, divisors[1:])))

    def test_word_boundaries(self):
        for n in (1, 2, 3, (1 << 32)-1, 1 << 32, d.LO-1, d.LO, d.STOP-1, d.STOP, 2*100453**2):
            k = len(second.iterations(n))
            old, new = second.cost(n, k)
            self.assertEqual(new, 3 if n == 1 else 6+10*k if n < 1 << 32 else
                             30 if d.LO <= n < d.STOP else 13+9*k)
            self.assertEqual(new == old, n == 1)
        with self.assertRaisesRegex(ValueError, "outside D"):
            second.iterations(0)

    def test_archived_complete_returns(self):
        prior = json.loads(d.PROOF.read_bytes())
        current = json.loads(check.PROOF.read_bytes())
        self.assertEqual(current["previous"], check.native.sha_file(d.PROOF))
        self.assertEqual(current["images"], check.IDS)
        self.assertEqual(current["wave"], prior["block"])
        self.assertEqual(current["native"]["ordinary"], 1806)
        self.assertEqual(current["native"]["staged"], 557)
        self.assertEqual(current["native"]["identical"], 242)
        self.assertEqual(current["unwind"]["signal_positions"], 604)
        self.assertEqual(current["negative"]["flag_only"]["n"], 9991002024)
        self.assertEqual(set(current["negative"]), {"unsigned_upper", "wrong_sign", "flag_only", "wrong_width"})
        self.assertEqual(set(current["groups"]), set(prior["groups"]))
        for name, group in current["groups"].items():
            self.assertEqual(group["observed"], prior["groups"][name]["state"])
            self.assertEqual(group["calls"], prior["groups"][name]["calls"])
        for key in ("legacy", "synthetic_d", "special_d"):
            bounded = current["groups"][key]["costs"]["bounded"]
            self.assertEqual(bounded["calls"]*30, bounded["second"])
            self.assertEqual(bounded["calls"]*305, bounded["original"])
        sample = current["groups"]["independent_d"]
        counts = sample["costs"]
        self.assertEqual(sum(row["calls"] for row in counts.values()), 157)
        self.assertEqual(sum(row["original"] for row in counts.values()), 41669)
        self.assertEqual(sum(row["second"] for row in counts.values()), 12685)
        self.assertEqual(sample["flags"], {"32 0x44/0x44": 73, "64 0x0/0x44": 739, "64 0x1/0x44": 118,
                                           "64 0x4/0x44": 58, "64 0x5/0x44": 48})

    def test_archived_cpu(self):
        path = timing.PLAN.with_name("trig_fourth2_measurements.json")
        self.assertEqual(check.native.sha_file(path),
                         "23e8d6e393e04ca8c0fecf3d20b31f07dbd8a199824c42e1425ef30b950b19d1")
        setup = json.loads(path.read_bytes())["setup"]
        rows = timing.execute("verify", path)
        self.assertEqual(len(rows), 21)
        old = json.loads(timing.OLD.read_bytes())
        timing.protocol.summarize(old)
        self.assertEqual(setup["trials"], old["setup"]["trials"])
        for role in ("D", "W"):
            altered = deepcopy(setup)
            altered["programs"][role] = old["setup"]["programs"][role]
            with self.assertRaisesRegex(ValueError, "changed D2"):
                timing.validate(altered)
        for key, count, wins in (("D/R", 5, 98), ("W/D", 16, 163), ("W/O", 21, 168), ("W/R", 14, 160)):
            observations = [v["pairs"][key] for v in rows.values()]
            self.assertEqual(sum(p["direction"] == "faster" for p in observations), count)
            self.assertEqual(sum(p["faster"] for p in observations), wins)
            self.assertTrue(all(p["slower"] < 7 for p in observations))
        for role in ("D", "R", "O"):
            affected = {k for k, row in rows.items() if row["stats"][role]["tail"] < row["stats"]["W"]["tail"]}
            self.assertEqual(affected, set() if role == "O" else {"b10_all", "b10_wrap", "b10_ordinary"})
        for key in ("tick31_bc", "tick1801_bc", "tick3451_bc"):
            changes = rows[key]["pairs"]["W/R"]["changes"]
            self.assertEqual([i for i, pct in enumerate(changes) if pct > 0], [5])
