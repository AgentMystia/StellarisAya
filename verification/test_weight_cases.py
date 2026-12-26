"""Boundary witnesses, including rules hidden by matching RNG counts."""
import json
from pathlib import Path
import sys
import unittest
if __package__:
    from . import weight_arithmetic as w
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import weight_arithmetic as w


class Weights(unittest.TestCase):
    def test_model_and_proofs(self):
        folder = "evidence" if __package__ else "results"
        p = Path(__file__).resolve().parents[1]/folder/"weight-cases.json"
        data = json.loads(p.read_text())
        self.assertEqual(w.reciprocals(),data["reciprocals"])
        self.assertEqual(w.bounds(),data["arithmetic"])
        self.assertEqual(len(data["observations"]),22)
        for key,row in data["observations"].items():
            with self.subTest(case=key):
                n = len(row["weights"])
                allow = [not (row["deny"] & (1<<i)) for i in range(n)]
                draw = max(0,row["choice_word"])
                result = w.choose(row["weights"],allow,draw)
                self.assertEqual(result.total,row["choice"]["total"])
                self.assertEqual(result.selected,row["choice"]["selected"])
                self.assertEqual(result.drawn,row["choice_word"]!=-1)
                self.assertEqual([list(s) for s in result.visits],row["choice"]["visits"])

    def test_zero_and_small_positive(self):
        # Zero retries without drawing; one consumes a word and calls the
        # first getter again, even though that option itself has weight zero.
        x = w.choose([0,0],[1,1],42)
        y = w.choose([0,1],[1,1],42)
        self.assertEqual((x.selected,x.drawn),(None,False))
        self.assertEqual((y.selected,y.drawn,y.visits[0][1]),(0,True,0))
        self.assertEqual(w.choose([5,99],[0,1],42).selected,1)
        self.assertEqual(w.choose([0,100],[1,1],42).selected,1)

    def test_truncate_toward_zero(self):
        self.assertEqual(w.trunc(-13,5),-2)
        self.assertEqual(w.contribution(-1,3)[:2],(-33333,0))
        self.assertEqual(w.contribution(-9,3)[:2],(-300000,-3))
        with self.assertRaises(ValueError):
            w.contribution(10,0)

    def test_signed_widths(self):
        self.assertEqual(w.choose([w.MAX,1],[1,1],15).total,w.MIN)
        self.assertEqual(w.choose([w.MIN,w.MIN,100],[1,1,1],42).selected,2)
        self.assertEqual(w.contribution(w.MAX,1)[:2],(-100000,-1))
        self.assertEqual(w.contribution((1<<31)+42,1)[1],-(1<<31)+42)
        self.assertEqual(w.contribution((1<<32)+42,1)[1],42)

    def test_large_stable_positive(self):
        d = 3000000000000
        p = w.choose([42*d,58*d+100],[1,1],42)
        q = w.choose([42*d-1,58*d+101],[1,1],42)
        self.assertEqual(p.total,q.total)
        self.assertEqual((p.selected,q.selected),(0,1))
        self.assertEqual(42*d//p.divisor,41)
        self.assertEqual(p.visits[0][4],42)
        self.assertEqual(w.contribution(w.LIMIT,10**10)[2],"direct")
        self.assertEqual(w.contribution(w.LIMIT+1,10**10)[2],"reduced divisor")
        self.assertEqual(w.contribution(w.LIMIT+1,10**10-1)[2],"split numerator")

    def test_resampled_weight(self):
        # A getter may return a different value on its next evaluation.
        result = w.choose([42000,58000],[1,1],42,second=[41000,58000])
        self.assertEqual((result.total,result.selected),(100000,1))
        self.assertEqual([r[4] for r in result.visits],[41,99])
        self.assertIsNone(w.choose([42000,58000],[1,1],42,second=[1,2]).selected)
        self.assertEqual(w.choose([1,2],[0,0],0).visits,())

    def test_machine_evidence(self):
        if __package__:
            # Package tests require no game; the CLI runs the image check.
            from . import weight_cases as wc
            self.assertEqual(len(wc.cases()),22)
            return
        import weight_cases as wc
        from blocks import patch
        result = wc.verify(patch.ORIGINAL.read_bytes(),*( (patch.OUT/"candidates"/tag/"stellaris").read_bytes()
                                                       for tag in ("v9","v10ordered")))
        path = Path(__file__).resolve().parents[1]/"results/weight-cases.json"
        self.assertEqual(result,json.loads(path.read_text()))


if __name__=="__main__":
    unittest.main()
