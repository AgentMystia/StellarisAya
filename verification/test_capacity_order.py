"""Offline checks of the exact linked encodings and matched process ledger."""
import json
from unittest import TestCase

from benchmarks import capacity_order as bench
from . import capacity_order_audit as audit


class CapacityOrder(TestCase):
    def test_certified_reads(self):
        data = json.loads(audit.CERT.read_bytes())
        self.assertEqual(data["sources"],audit.sources())
        self.assertEqual(data["native"]["count"],5184)
        for width in audit.cap.WIDTHS:
            item = data["variants"][f"C{width}"]
            self.assertEqual(item["signals"],data["native"]["output"])
            for key in audit.cap.SITES:
                self.assertLessEqual(item["bytes"][key],512)
                self.assertEqual(sum(item["checks"][key].values()),444)
                self.assertEqual(item["checks"][key]["publish"],30)
                self.assertEqual(item["mutants"][key]["unsigned"]["changed"],["eflags"])
                self.assertIn("rip",item["mutants"][key]["edge"]["changed"])
                self.assertTrue(item["mutants"][key]["skip"]["trace"])
                proof = item["symbolic"][key]
                self.assertEqual(len(proof["reads"]),width+2)
                self.assertEqual(len(proof["queries"]),width+9)
                for label,result in proof["queries"].items():
                    self.assertEqual(result["status"],"sat" if label=="need_full_width" else "unsat")

    def test_trials(self):
        data = json.loads(bench.RESULT.read_bytes())
        self.assertEqual(len(data["runs"]),64)
        self.assertEqual(len(bench.results(data)),327)
        data["runs"][-1]["group"] -= 1
        with self.assertRaisesRegex(ValueError,"wrong process"):
            bench.results(data)
