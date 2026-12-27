"""Check the independent high-word-two certificate and its failure cases."""
from dataclasses import replace
from unittest import TestCase

from . import band_polynomial as poly


class Polynomial(TestCase):
    def test_ranges_and_endpoints(self):
        certificate = poly.proof()
        self.assertEqual(certificate["coverage"]["inputs"], 1 << 32)
        self.assertEqual(certificate["coverage"]["squares"], 20831)
        self.assertEqual(certificate["ranges"]["p_min"], 92682)
        self.assertEqual(certificate["ranges"]["p_max"], 113511)

    def test_range_controls(self):
        c = poly.choose()
        for invalid in (replace(c, b=poly.Q), replace(c, c=0), replace(c, linear=1 << 31),
                        replace(c, constant=1 << 63), replace(c, constant=c.constant - poly.SCALE)):
            with self.assertRaises(ValueError):
                poly.ranges(invalid)
        for n in (poly.START-1, poly.STOP):
            with self.assertRaises(ValueError):
                c.seed(n)

    def test_terminal_requirements(self):
        r = 100000
        for k in (0, r-1, r, r+1, 2*r-1, 2*r):
            n = r*r+k
            expected = r + n//r
            for p in (r, r+1):
                correct = (p == r and k < 2*r) or (p == r+1 and k >= r)
                self.assertEqual(poly.terminal(n, p) == (r, expected, expected >> 1), correct)

    def test_static_operation_counts(self):
        tab = {name: poly.cost(seq) for name, seq in poly.instructions(poly.choose()).items()}
        self.assertEqual({k: x["instructions"] for k, x in tab.items()},
                         {"band_hit": 19, "band_miss_to_loop": 8, "quartic": 26,
                          "quartic_after_miss": 30})
        self.assertEqual(tab["quartic"]["depth_imul3"], 19)
        self.assertEqual(tab["band_hit"]["depth_imul3"], 12)
