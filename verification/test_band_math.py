"""Independent quotient and flag-boundary controls for the exact 34-bit band."""
from math import isqrt
from random import Random
from unittest import TestCase
from unittest.mock import patch

from . import band_math as m


class Terminal(TestCase):
    def test_rounding_and_exhaustion(self):
        report=m.certificate()
        self.assertEqual(report["cover"]["bins"],601)
        self.assertEqual(report["cover"]["inputs"],120300000)
        self.assertEqual(sum(report["cover"]["counts"].values()),120300000)
        self.assertEqual(report["cover"]["counts"]["1"],600)
        bound=report["bound"]
        self.assertEqual(bound["delta"],288168)
        self.assertLess(2*bound["total_upper_numerator"],bound["denominator"])
        self.assertEqual(report["cost"]["saved_instructions"]["root_a"]["v9"],
                         dict(fast=8,fallback=4))
        self.assertEqual((m.DELTA,m.WIDTH),(1400067908,120300000))

    def test_power_boundaries(self):
        for r in range(99950,100550):
            for k in (0,1,r-1,r,r+1,2*r-1,2*r):
                n=r*r+k
                total=r+n//r
                self.assertEqual(m.result(n),(r,total,total//2))
                self.assertEqual(total,isqrt(4*n+4))
                self.assertEqual(m.result(n)[2],isqrt(n+1))

    def test_reciprocal_endpoints(self):
        for t,lo,hi in m.bins():
            self.assertLessEqual(t*t-t,lo)
            self.assertLessEqual(hi,t*t+2*t)
            for n in (lo,hi-1):
                root=isqrt(n)
                self.assertEqual(m.result(n),(root,root+n//root,isqrt(n+1)))
        for v in (m.LO-1,m.HI,m.LO-m.WORD,m.HI-1+m.WORD,(1<<64)-1):
            self.assertFalse(m.selected(v))
            with self.assertRaises(ValueError):
                m.result(v)
        for v in (-1,1<<64,False):
            with self.assertRaises(ValueError):
                m.selected(v)

    def test_guards(self):
        rng=Random(27144646)
        for _ in range(5000):
            n=rng.getrandbits(64)
            self.assertEqual(m.selected(n),m.LO<=n<m.HI)
            n=m.BASE+rng.getrandbits(32)
            self.assertEqual(m.selected(n),m.LO<=n<m.HI)

    def test_reject_wrong_seed_and_bounds(self):
        for field,value in (("BIAS",50124),("MULTIPLIER",175483152),("MULTIPLIER",175484210),
                            ("RADIUS",350)):
            with patch.object(m,field,value),self.assertRaises(ValueError):
                m.certificate()
