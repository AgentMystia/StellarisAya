"""Keep both performance and stronger observation results of the wrapper study."""
from collections import Counter
import json
from pathlib import Path
import unittest

from benchmarks import wrapper as bench
from . import wrapper
from patcher import ORIGINAL

ROOT=Path(__file__).resolve().parents[1]


class WrapperTests(unittest.TestCase):
    def test_mixed(self):
        raw=json.loads((ROOT/"benchmarks/wrapper.json").read_bytes())
        proof=(ROOT/"evidence/wrapper.json").read_bytes()
        self.assertEqual(raw["files"]["proof.json"],bench.digest(proof))
        self.assertEqual(raw["files"]["source"],bench.digest((ROOT/"benchmarks/wrapper.cpp").read_bytes()))
        table=bench.summarize(raw)
        self.assertEqual(len(table),11)
        for case in table.values():
            self.assertEqual({r["direction"] for r in case.values()},{"mixed"})
        for col in zip(*raw["order"],strict=True):
            self.assertEqual(Counter(col),dict(O=2,J=2,P=2,B=2))

    def test_visibility(self):
        report=json.loads((ROOT/"evidence/wrapper.json").read_bytes())
        self.assertEqual(report["images"]["O"]["sha256"],ORIGINAL)
        self.assertEqual(set(report["images"]),set(wrapper.ORDER))
        for v in report["images"].values():
            self.assertEqual(v["calls"],report["images"]["O"]["calls"])
        diff=report["differential"]
        self.assertEqual(diff["cases"],diff["profile"]+diff["normal"]+diff["fault"])
        self.assertEqual((diff["fault"],diff["publications"],diff["postcall"]),(26,72,448))
        self.assertEqual(diff["stack_store_trace_changes"],dict(O=0,J=0,P=163,B=163))
        expected={"same_destination":"unsat","direct_done":"unsat","negative_swap_only":"sat",
                  "negative_skip_zero_extend":"sat","negative_second_jump":"sat"}
        self.assertEqual(wrapper.lemma(),expected)

    def test_branch_mutants(self):
        # Four actual linked branch bytes, indexed relative to the function
        # in a small buffer. A corrupt displacement must also be detected.
        raw=bytearray(wrapper.EXIT-wrapper.ENTRY)
        begin=wrapper.TAIL[1]-wrapper.ENTRY
        raw[begin:begin+4]=bytes.fromhex("7419eb07")
        self.assertEqual(len(wrapper.negative(raw,base=wrapper.ENTRY)),4)
