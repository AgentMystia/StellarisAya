from hashlib import sha256
from pathlib import Path
from unittest import TestCase
import json
from . import change_scope as scope


class TestIterationReceipt(TestCase):
    def test_binding_and_negative(self):
        directory=scope.ROOT/"evidence"
        raw=(directory/"stock-closure.json").read_bytes()
        ref=(directory/"stock-closure.sha256").read_text().strip()
        timer=json.loads((directory/"iteration.json").read_bytes())
        self.assertEqual(timer["proof"],ref)
        self.assertEqual(timer["plan"],scope.sha((scope.ROOT/"benchmarks/iteration-plan.zh-CN.md").read_bytes()))
        report=json.loads(raw)
        self.assertEqual(scope.read_bound(raw,ref,report["images"],report["environment"]),report)
        self.assertEqual(len(report["controls"]),12)
        for rel,expected in report["environment"]["project_sources"].items():
            self.assertEqual(scope.sha((scope.ROOT/rel).read_bytes()),expected,rel)
        regions=report["layout"]["regions"]
        self.assertEqual(sum(row["changed"] for row in regions.values()),report["layout"]["changed"])
        self.assertEqual(sum(row["bytes"] for row in regions.values())+report["layout"]["unchanged_outside"],
                         report["layout"]["bytes"])
        self.assertEqual(len(timer["repetitions"]),2)
        for row in timer["repetitions"]:
            for label in ("batch","cold","imports","replay"):
                v=row[label]
                self.assertEqual(v["stop_ns"]-v["start_ns"],v["elapsed_ns"])
                self.assertGreater(v["elapsed_ns"],0)
        trial=timer["exercise"]
        self.assertEqual(trial["fault"]["reads"],[2,2,1])
        self.assertEqual(trial["fault"]["negative"]["query"],report["local"]["country"]["mutant"])
        for key,result in trial["controls"].items():
            self.assertFalse(result["can_inherit_complete_receipt"])
            self.assertEqual(result["same_image"],key=="same")
            self.assertEqual(result["unknown_or_layout"],
                             key in {"data","edge","gap","root_alignment","size","recovery"})
