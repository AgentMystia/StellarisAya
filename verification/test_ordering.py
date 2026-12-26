"""Cross-check the recorded observations and small independent controls."""
import unittest

from . import flag_consumers as consumers
from .ordering import evidence
from patcher import ORIGINAL, RELEASE


class Ordering(unittest.TestCase):
    def test_bit_two_must_survive_accumulator_test(self):
        consumers.insensitive(bytes.fromhex("a900040000 a808 31c0"),0,{"rax.0"})
        with self.assertRaisesRegex(ValueError,"sensitive read"):
            consumers.insensitive(bytes.fromhex("a900040000 a804 31c0"),0,{"rax.0"})

    def test_callers_and_sources(self):
        report = evidence("flag-consumers")
        source = report["copy_sources"]
        self.assertEqual(len(source["immediates"]),14)
        self.assertLess(max(source["immediates"].values()),597)
        self.assertEqual((source["ship"]["entries"],source["ship"]["highest"]),(99,578))
        for which,digest in (("stock",ORIGINAL),("v9",RELEASE)):
            record = report["images"][which]
            self.assertEqual(record["sha256"],digest)
            self.assertEqual(record["bit2_branch"],["0xa25dc7"])
            self.assertIn("0xe9da22",record["independent"]["0xe9da05"]["calls"])
            self.assertFalse(any(int(mask,16)&4 for mask in record["test_masks"]))

    def test_categories(self):
        scope = evidence("format-scope")
        facts = evidence("ideology-values")
        categories = {r["index"]:int(r["category"],16) for r in facts["definitions"]}
        self.assertEqual(set(categories),{597,598,599})
        excluded = set()
        for site,row in scope["sites"].items():
            mask = int(row["options"]["mask"],16)
            allowed = [i for i,c in categories.items() if not mask or c&mask]
            self.assertEqual(row["category_eligible"],allowed)
            if not allowed:
                excluded.add(site)
        self.assertEqual(excluded,{"0x1055efb","0x1055f82","0x1434a30"})
        self.assertNotIn(scope["empty_payload"]["format"],excluded)

    def test_two_clears_can_still_be_too_early(self):
        records = evidence("ideology-values")["controlled"]
        expected = {(row,scale) for row in (597,598,599) for scale in (100000,200000)}
        for a,b in zip(records["stock"],records["v9"],strict=True):
            expected.remove((a["index"],a["scale"]))
            self.assertEqual((a["index"],a["scale"]),(b["index"],b["scale"]))
            self.assertEqual((a["writes"],b["writes"]),(1,0))
            self.assertEqual((a["repeat_before_visible"],b["repeat_before_visible"]),(False,True))
            self.assertEqual(a["repeat_after_sha256"],b["repeat_after_sha256"])
            self.assertEqual(a["repeat_after_sha256"],a["visible_sha256"])
        self.assertFalse(expected)

    def test_retention_matters(self):
        completion = evidence("task-completion")
        self.assertEqual(completion["controls"]["last_drop_without_claim"],[0,3])
        self.assertTrue(completion["controls"]["accepts"]["released"])
        self.assertEqual(completion["proof"]["retained_node_step"],"unsat")
        self.assertEqual(completion["proof"]["negative_early_2_passes_mask"],"sat")
        front = evidence("load-order")["frontend"]
        self.assertTrue(set(front["dispatch"])<=completion["claims"].keys())

    def test_commands(self):
        report = evidence("command-order")
        self.assertEqual(len(report["daily"]["joins"]),34)
        self.assertEqual(len(report["daily"]["active_pumps"]),8)
        self.assertEqual(report["heads"]["calls"]+report["heads"]["tail"],23)
        scripts = report["scripts"]
        self.assertTrue(all(r["verified_predecessors"] for r in scripts["adoption_gates"].values()))
        for body in scripts["computed_jump_bodies"].values():
            self.assertEqual([d["entries"] for d in body["dispatch"]],[72,89])
