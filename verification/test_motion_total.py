"""Independent checks for the combined archived root and component costs."""
import json
from math import isqrt
from random import Random
import unittest

from verification.cost_dominance import verify
from verification.motion_total import (FILE,WORD,SIGN,SWITCH,TOP,SITES,build,counts,delta,
                                       line,machines,negative,stock,trial)


def ref(n,y):
    r = isqrt(n)
    d,k = y-r,1
    while d:
        d = (d*d+n-r*r)//(2*(d+r))
        k += 1
    return k


class MotionTotal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = build()

    def test_interval_rounds(self):
        rng = Random(27144646)
        for a,b,kind,m,d,c in self.data["seed_lines"]:
            for n in (a,a+1,b-2,b-1,*(rng.randrange(a,b) for _ in range(45))):
                self.assertEqual(line(n),(kind,m,d,c))
                y = (n*m+c*d)//d
                self.assertGreaterEqual(y,isqrt(n))
                self.assertLessEqual(16*y*y,25*n)
                path,k,t = counts(n)
                self.assertEqual((path,k,t),(kind,ref(n,n//2),ref(n,y)))
                self.assertLessEqual(t,6)
                if n>=65536:
                    self.assertGreaterEqual(k,10)
                    for site in SITES:
                        upper = self.data["small"][site]["upper"][kind]
                        self.assertTrue(all(x<=y for x,y in zip(delta(site,n),upper,strict=True)))
        for n in (WORD,2*WORD,3*WORD,1<<35,TOP,SWITCH):
            self.assertNotEqual(line(n-1),line(n))

    def test_exact_local_corners(self):
        for s in SITES:
            for n in range(2,32):
                self.assertEqual(counts(n)[2],0)
                self.assertEqual(counts(n)[1],ref(n,n//2))
                self.assertEqual(delta(s,n)[-1],int(n>=8))
        self.assertEqual(delta("A",9),(-12,-20,0,-2,1))
        self.assertEqual(delta("B",2),(-4,-3,2,-1,0))
        self.assertEqual(delta("C",2),(-3,-6,2,-1,0))
        self.assertEqual(negative(33),(-202,-604,-21,0,0))
        self.assertTrue(all(a<=b for a,b in zip(negative(64),negative(33),strict=True)))

    def test_certificate_replay(self):
        saved = json.loads(FILE.read_bytes())
        self.assertEqual(saved,json.loads(json.dumps(self.data)))
        for domain in saved["domains"].values():
            for item in domain["examples"].values():
                models = machines(domain["rows"],item["prices"])
                self.assertTrue(verify(*models,item["certificate"]))
        self.assertEqual(self.data["groups"]["tick31"]["delta_upper"],(-82880,-236370,-10988,-4956,262))
        self.assertEqual(sum(self.data["groups"][k]["delta_upper"][-1] for k in
                             ("tick31","tick1801","tick3451")),795)

    def test_price_implications(self):
        rng = Random(555)
        for name,domain in self.data["domains"].items():
            for _ in range(500):
                i,b,j,d,m = (rng.randrange(v) for v in (4,4,12,9,550))
                allowed = (m<=54*i+132*b+8*j+2*d if name=="paired" else
                           m<=12*i+20*b+2*d and 2*j<=min(4*i+3*b+d,3*i+6*b+d))
                actual = all(sum(x*y for x,y in zip(row,(i,b,j,d,m),strict=True))<=0
                             for row in domain["rows"].values())
                self.assertEqual(allowed,actual)
            expect = "dominates" if name=="paired" else "regression"
            for key in ("jump_exception","multiply_13","multiply_54"):
                self.assertEqual(domain["examples"][key]["certificate"]["verdict"],expect)
            self.assertEqual(domain["examples"]["multiply_55"]["certificate"]["verdict"],"regression")


if __name__=="__main__":
    unittest.main()
