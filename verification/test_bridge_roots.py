"""Recheck the arithmetic and the H receipt without launching an executable."""
from collections import Counter
import json
from math import isqrt
from random import Random
import unittest

from benchmarks import bridge_roots as trial, compact_roots as bench, piecewise_roots as earlier
from patcher import ORIGINAL, V24K, V24E, bridge_roots as bridge, composed
from . import bridge_roots as check, linear_roots, mutation_refinement_roots as roots
from . import piecewise_roots as previous
from .root_flow import LOOPS


class BridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(trial.PROOF.read_bytes())

    def test_branch_and_seed_contracts(self):
        data = self.data
        self.assertEqual(data["proof"], json.loads(json.dumps(check.proof())))
        self.assertEqual([data[k] for k in ("original", "base", "linear", "candidate")],
                         [ORIGINAL, V24K, V24E, bridge.EXPECTED])
        for site in LOOPS:
            expected = {"first_safe", "initial", "div", "idiv"}
            for side in ("stock", "final"):
                if side == "final":
                    expected |= {"bsr_nonzero", "estimate"}
                entries = data["registers"][side][site]["checks"]
                self.assertEqual(set(entries), expected)
                self.assertEqual({v["status"] for v in entries.values()}, {"unsat"})
            self.assertEqual(data["registers"]["negative"][site]["status"], "sat")
            self.assertEqual(data["vectors"][site], dict(inputs=2960, exceptions=57, fewer_than_v9=264,
                                                          maximum_positive_seen=6))
            self.assertEqual(data["controls"][site+"/fault flags"]["changed"], ["eflags"])
            self.assertEqual(data["controls"][site+"/sum"]["n"], 1 << 62)
        self.assertEqual(len(data["controls"]), 21)

    def test_layout_and_coverage(self):
        data = self.data
        layout = data["layout"]
        self.assertEqual((layout["code"], layout["size"], layout["metadata"]), (0x3829680, 364, 1180388))
        self.assertEqual((layout["old_frames"], layout["new_frames"]), (147531, 147534))
        self.assertEqual(data["frames"], dict(signal_positions=321, root_ranges=3,
                                              index_entries=147534, gaps=141629))
        for group in layout["incoming"].values():
            self.assertEqual(set(group["other_sites"]), set(composed.sites("v24e")))
        self.assertEqual(data["faults"]["contexts"]["bridge"], data["faults"]["contexts"]["stock"])
        self.assertEqual(data["faults"]["contexts"]["bridge"]["count"], 342)
        self.assertEqual(data["kernel"]["candidate"], bridge.EXPECTED)
        self.assertEqual(data["kernel"]["insert"]["candidate"], bridge.EXPECTED)
        self.assertEqual(data["kernel"]["paths"]["candidate"], V24K)
        self.assertEqual(len(data["kernel"]["paths"]["proofs"]["final"]), 5)

    def test_counts_and_instruction_bound(self):
        gen = Random(27144646)
        cases = previous.samples() + [gen.getrandbits(64) for _ in range(1024)]
        for n in cases:
            short, wide = check.divisions(n)
            self.assertLessEqual(short+wide, bench.calculate(n, "v9")[1])
            self.assertEqual(wide == 0, n < 2 or 8 <= n < roots.SIGN)
            if 2 <= n < roots.SIGN:
                p = 1 << ((n.bit_length()+1)//2)
                self.assertTrue(isqrt(n) <= check.seed(n) <= min((p+n//p)//2, linear_roots.seed(n)))
                self.assertLess(check.seed(n), 1 << 32)
                for ref in ("stock", "v9"):
                    limit = previous.instruction_count(n, ref)
                    for site in LOOPS:
                        self.assertLessEqual(check.instructions(site, n), limit+int(site == "root_c"))
        for n, row in self.data["traces"].items():
            if int(n) < roots.SIGN:
                self.assertEqual(row, [check.instructions(site, int(n)) for site in LOOPS])
        for key, expected in {"threshold":[340, 0], "mixed_bands":[224, 280], "norm":[1247, 0]}.items():
            self.assertEqual(self.data["cases"][key]["divisions"]["bridge"], expected)

    def test_signed_path_length_bound(self):
        for site in LOOPS:
            left = self.data["registers"]["stock"][site]["paths"]
            right = self.data["registers"]["final"][site]["paths"]
            # Before signed IDIV the sign path and the external gate have
            # the same length. Other initial paths are trivial and 2..7.
            old = left["first"]["path_lengths"][-1]
            new = right["initial"]["path_lengths"][1]
            self.assertLess(new, old)
            # After IDIV both arms of JNS lead to the exit or recurrence.
            old_exit, old_step, again = left["idiv"]["path_lengths"]
            self.assertEqual(again, old_step)
            a, b, c, d = right["idiv"]["path_lengths"]
            self.assertLessEqual(max(c, d), old_step)
            self.assertLess(new+max(a, b), old+old_exit)

    def test_plan(self):
        for row in trial.ORDERS:
            self.assertCountEqual(row, trial.LABELS)
        for col in zip(*trial.ORDERS, strict=True):
            self.assertCountEqual(col, trial.LABELS*2)
        for i in range(0, 8, 2):
            self.assertEqual(trial.ORDERS[i], trial.ORDERS[i+1][::-1])
        transitions = Counter((x, y) for row in trial.ORDERS for x, y in zip(row, row[1:]))
        self.assertEqual(transitions, {(x, y): 2 for x in trial.LABELS for y in trial.LABELS if x != y})

    def test_archive(self):
        data = json.loads((trial.HERE/"bridge_roots.json").read_bytes())
        rows = trial.summary(data)
        self.assertEqual(sum(len(s["ns"]) for s in data["records"]), 2592)
        for ref, expected in (("stock", (55, 0, 26)), ("v9", (19, 20, 42)), ("linear", (47, 0, 34))):
            count = Counter(pair["bridge", ref]["direction"] for _, pair in rows.values())
            self.assertEqual(tuple(count[k] for k in ("faster", "slower", "mixed")), expected)
        old = earlier.OLD_KEYS
        self.assertEqual(Counter(rows[k][1]["bridge", "v9"]["direction"] for k in old),
                         dict(slower=13, mixed=4))
        self.assertTrue(all(rows[k][1]["bridge", "linear"]["direction"] == "faster" for k in old))
        adverse = {k for k, (_, pairs) in rows.items()
                   if min(pairs["bridge", "stock"]["changes"]) > 0}
        self.assertEqual(adverse, {f"root_a/fixed_{n}" for n in range(2, 6)})
        data["records"][0]["index"] = 1
        with self.assertRaisesRegex(ValueError, "process or task order"):
            trial.summary(data)
