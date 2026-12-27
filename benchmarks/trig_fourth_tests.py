"""Tests of the complete Motion evidence without requiring the local game or trace files."""
from copy import deepcopy
import json
from math import isqrt
from unittest import TestCase

from . import trig_fourth as d, trig_fourth_native as native, trig_fourth_bench as clock


class FourthChecks(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads(d.PROOF.read_bytes())

    def test_attainable_edges(self):
        edges = d.attainable()
        self.assertEqual(edges, self.record["edges"])
        self.assertEqual(sum(edges["domain"].values()), 1 << 128)
        for key, threshold, gap in (("low", d.LO, 15), ("high", d.STOP, 2)):
            self.assertEqual(edges[key]["above"]["n"], threshold)
            self.assertEqual(edges[key]["below"]["n"], threshold-gap)
        self.assertEqual(len(d.pairs(edges)), 158)
        for index, pair in enumerate(d.ROUNDING):
            number = d.math.pair(*pair)
            r = isqrt(number)
            k = (0, 1, r-1, r, r+1, 2*r-1, 2*r)[index]
            self.assertEqual(number, r*r+k)
            self.assertEqual(r+number//r, 2*r+int(k >= r)+int(k == 2*r))

    def test_ordinary_angles(self):
        series = d.special_angles()
        self.assertEqual(len(series), 242)
        self.assertEqual(series, sorted(set(series)))
        self.assertEqual(sum(-d.routes.D_HALF <= x <= d.routes.D_HALF for x in series), 178)
        for angle in series:
            self.assertTrue(d.LO <= d.routes.d_argument(angle) < d.STOP)
        self.assertEqual(clock.EXTRA["d_normalized"], 64)

    def test_complete_calls(self):
        data = self.record
        self.assertEqual(data["images"], d.compat.EXPECTED)
        self.assertEqual(data["compatibility"], native.native.sha_file(d.compat.PROOF))
        self.assertEqual(data["native"]["assembly"], native.native.sha_file(native.ASM))
        self.assertEqual(data["native"]["source"], native.native.sha_file(native.DRIVER))
        self.assertEqual(data["native"]["stride"], 80+400+4096)
        counts = data["groups"]
        self.assertEqual(sum(x["calls"] for x in counts.values()), 2363)
        self.assertEqual(sum(x["events"] for x in counts.values()), 1242257)
        self.assertEqual(sum(x["helpers"] for x in counts.values()), 6646)
        captured = data["native"]["ordinary"] | data["native"]["staged"]
        self.assertEqual({k: r["calls"] for k, r in captured.items()}, {k: r["calls"] for k, r in counts.items()})
        for field in ("output", "registers", "stack"):
            self.assertEqual(captured["special_d"][field], data["native"]["identical_pair_control"][field])
        for k in ("legacy", "synthetic_d", "special_d"):
            visits = counts[k]["visits"]["d"]
            self.assertEqual(counts[k]["d_ops"], dict(O=305*visits, R=305*visits, D=27*visits, W=27*visits))
        primary = counts["independent_d"]
        self.assertEqual(primary["visits"], {"d": 157, "bypass": 1})
        self.assertEqual(primary["divisions"]["D"]["d"],
                         dict(calls=157, hit=84, miss=71, small=2, wide=963, narrow=73))
        self.assertEqual(data["negative"]["wrong_flags_only"]["changed"], ["eflags"])
        self.assertEqual(data["negative"]["lost_round"]["changed"], ["rax"])
        self.assertEqual(data["negative"]["strict_stop"]["n"], d.STOP)
        self.assertEqual(data["negative"]["wrong_output_register"]["changed"], ["rcx", "rdx", "eflags"])

    def test_preregistered(self):
        registration = clock.registration()
        self.assertEqual(len(registration["cohorts"])*len(registration["order"])*4, 128)
        self.assertEqual(registration["pairs"], ["DR", "WD", "WO", "WR"])
        self.assertEqual(set(self.record["programs"]), set(d.ROLES))
        prior = json.loads(clock.PRIOR.read_bytes())
        for role in ("O", "R"):
            self.assertEqual(prior["setup"]["binaries"][role], self.record["programs"][role]["program"])
        self.assertEqual(len({v["runner"] for v in self.record["programs"].values()}), 1)
        self.assertEqual(len({v["runner"] for v in self.record["native"]["programs"].values()}), 1)

    def test_preserve_all_four_versions(self):
        path = clock.PLAN.with_name("trig_fourth_measurements.json")
        self.assertEqual(native.native.sha_file(path),
                         "4d73eb7939788ff91f99e08d978d97a6c3296581835ff5f89b45825e288c4069")
        trial = json.loads(path.read_bytes())
        result = clock.summarize(trial)
        self.assertEqual(len(result), 21)
        warnings = [(k, ref) for k, row in result.items() for ref, pair in row["pairs"].items()
                    if pair["slower"] >= 7]
        self.assertEqual(warnings, [("tick1801_bc", "D/R")])
        for ref, wins in (("D/R", 6), ("W/D", 18), ("W/O", 21), ("W/R", 21)):
            rows = [i["pairs"][ref] for i in result.values()]
            self.assertEqual(sum(row["direction"] == "faster" for row in rows), wins)
            self.assertFalse(any(row["direction"] == "slower" for row in rows))
        for k, row in result.items():
            self.assertEqual([i for i, change in enumerate(row["pairs"]["W/D"]["changes"]) if change > 0],
                             [1] if k.startswith("tick") and k.endswith("_bc") else [])
            self.assertTrue(all(row["stats"][key]["tail"] > row["stats"]["W"]["tail"] for key in "ORD"))
        for field in ("cohort", "role", "position", "round"):
            invalid = deepcopy(trial)
            invalid["records"][0][field] = None
            with self.assertRaisesRegex(ValueError, "process order"):
                clock.summarize(invalid)
        invalid = deepcopy(trial)
        invalid["records"][16]["groups"]["tick1801_bc"]["calls"] -= 1
        with self.assertRaisesRegex(ValueError, "changed group work"):
            clock.summarize(invalid)
        trial["records"].pop()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            clock.summarize(trial)
