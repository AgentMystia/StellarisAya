"""The bit projection, the protected interval and retained-copy reversal."""
import json
from pathlib import Path
import sys
import unittest

if __package__:
    from . import marker_projection as mp, marker_reverse as mr, observer_epoch as oe
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import marker_projection as mp, marker_reverse as mr, observer_epoch as oe


def record(name):
    folder = "evidence" if __package__ else "results"
    return json.loads((Path(__file__).resolve().parents[1]/folder/(name+".json")).read_text())


class Projection(unittest.TestCase):
    def test_widths(self):
        for select in ("ah","eax", "upper"):
            raw = {"ah":"f6c401", "eax":"a900010000","upper":"a900000020"}[select]
            with self.subTest(select=select),self.assertRaises(ValueError):
                oe.fc.insensitive(bytes.fromhex(raw+" 31c0 c3"),0,{"rax.1","rax.2"},high=True)
        checks = oe.fc.insensitive(bytes.fromhex("a900040000 31c0 c3"),0,{"rax.1","rax.2"},high=True)
        self.assertEqual(checks["masked_at"],{"0x0":"0x400"})

    def test_obligations(self):
        report = mp.verify()
        self.assertEqual(report,record("marker-projection"))
        self.assertEqual(sum(v=="unsat" for v in report["proof"].values()),16)
        self.assertEqual(sum(v=="sat" for v in report["proof"].values()),5)

    def test_offsets(self):
        for n in (-1,0,284,596,597,598,599,600,(1<<31)-1):
            self.assertEqual(mr.protected(n*176),n in mr.o.ROWS)
        self.assertEqual(set(mr.BINDINGS),{0x5910F00,0x5910F40})

    def test_reverse_and_forward(self):
        forward = record("merge-chain")["cases"]
        reverse = record("marker-reverse")["cases"]
        self.assertEqual(reverse["stock"],reverse["guard_model"])
        for entry,rows in reverse["stock"].items():
            for n,item in rows.items():
                pos = int(n)-597
                early = forward["stock"][entry][pos]
                other = reverse["v9"][entry][n]
                self.assertTrue(item["visible"])
                self.assertFalse(other["visible"])
                self.assertEqual(item["text"],early["before"])
                self.assertEqual(other["text"],early["after"])
                self.assertEqual([item["published_word"],other["published_word"]],
                                 mr.matched_order(int(n)))

    def test_bit8_is_not_always_invisible(self):
        q = record("script-flag")
        self.assertEqual(q["stock"],q["restored"])
        self.assertEqual(q["v9"],record("marker-reverse")["unprotected_control"])
        self.assertEqual(q["stock"]["before"],q["v9"]["before"])
        self.assertNotEqual(q["stock"]["after"]["diagnostic"],q["v9"]["after"]["diagnostic"])
        self.assertIn(q["row"],record("economic-ids")["excluded"])
        owners = record("observer-epoch")["owners"]
        self.assertEqual(set(record("economic-ids")["tests"]),
                         {pc for pc,dest in owners.items() if int(dest,16) in oe.CHECKS})


if __name__=="__main__":
    unittest.main()
