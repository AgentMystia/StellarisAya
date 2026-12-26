"""Proof controls for fixed offsets, aligned intervals and base definitions."""
import json
from pathlib import Path
import sys
import unittest

if __package__:
    from . import fixed_access as fa
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import fixed_access as fa


def record(name):
    parent = Path(__file__).resolve().parents[1]
    path = parent / ("evidence" if __package__ else "results")
    return json.loads((path / (name+".json")).read_text())


class FixedAccess(unittest.TestCase):
    def test_direction(self):
        for code, kind in (("0f1183a8000000", "write"), ("0f1083a8000000", "read"),
                           ("818ba800000000040000", "rmw"), ("8983a8000000", "write")):
            raw = bytes.fromhex(code)
            self.assertEqual(fa.scan(raw, [(0, len(raw))])[0][3], kind)
        wrong = bytes.fromhex("f680a800000004")
        with self.assertRaises(ValueError):
            fa.scan(wrong, [(0, len(wrong))])

    def test_partial_overlap(self):
        self.assertEqual(fa.possible_bias(168, 4, 4), [0])
        self.assertEqual(fa.possible_bias(168, 4, 1), list(range(-3, 4)))
        self.assertEqual(fa.possible_bias(168, 8, 8), [0])
        self.assertEqual(fa.possible_bias(168, 8, 4), [-4, 0])
        self.assertEqual(fa.possible_bias(170, 1, 8), [0])
        self.assertEqual(fa.possible_bias(160, 16, 8), [0, 8])
        self.assertEqual(fa.possible_bias(168, 16, 8), [-8, 0])
        self.assertEqual(fa.possible_bias(160, 8, 8), [8])
        self.assertEqual(fa.possible_bias(164, 1, 8), [])
        with self.assertRaises(ValueError):
            fa.possible_bias(168, 4, 32)

    def test_branches(self):
        # The two edges into the load carry different argument registers.
        raw = bytes.fromhex("48 89 f8 74 03 48 89 f0 8b 80 a8000000 c3")
        _, pred, _ = fa.graph(raw, 0, len(raw))
        self.assertEqual(fa.origins(raw, 0, pred, 8, "rax"),
                         [("entry", 0, "rdi"), ("entry", 0, "rsi")])
        cmov = bytes.fromhex("48 89 f8 48 0f 44 c6 8b 80 a8000000 c3")
        _, pred, _ = fa.graph(cmov, 0, len(cmov))
        self.assertEqual(fa.origins(cmov, 0, pred, 7, "rax"),
                         [("entry", 0, "rdi"), ("entry", 0, "rsi")])

    def test_call_boundaries(self):
        raw = bytes.fromhex("48 89 fb e8 00000000 c3")
        _, pred, _ = fa.graph(raw, 0, len(raw))
        self.assertEqual(fa.origins(raw, 0, pred, 8, "rax"), [("call", 3, "rax")])
        self.assertEqual(fa.origins(raw, 0, pred, 8, "rbx"), [("entry", 0, "rdi")])
        with self.assertRaises(ValueError):
            fa.graph(bytes.fromhex("ff e0"), 0, 2)

    def test_prior_filter(self):
        r = record("fixed-access")
        self.assertEqual(r["read_filter"], record("observer-epoch")["nonindexed_sites"])
        raw, missed, false = map(set, (r["read_filter"], r["missed_stores"], r["false_reads"]))
        self.assertEqual((len(raw), len(missed), len(false)), (123, 15, 5))
        self.assertTrue(false <= raw and not missed & raw)
        self.assertEqual({pc for pc, row in r["details"].items() if row["mode"] == "write"},
                         missed | false)
        self.assertEqual(r["precedes_row_284"], ["0x2238c33"])
        self.assertEqual(sum(len(row) == 2 for row in r["vector_biases"].values()), 9)
        self.assertEqual(len(r["details"]), len(r["table"])+r["unique_bias"]+9)


if __name__ == "__main__":
    unittest.main()
