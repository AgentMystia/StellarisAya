"""Arithmetic and archived-observation checks. The game files are not needed."""
import json
from pathlib import Path
import unittest

from . import band_trig as m


HERE = Path(__file__).resolve().parent
MATH = HERE/"band_trig_math.json"
PROOF = HERE/"band_trig_proof.json"


class AngleInputs(unittest.TestCase):
    def test_ascending_and_wrapped_reduction(self):
        self.assertEqual(m.signed(m.FIRST_WRAP-1+m.QUARTER), m.SIGN-1)
        self.assertEqual(m.signed(m.FIRST_WRAP+m.QUARTER), -m.SIGN)
        self.assertEqual(m.MOD % m.PERIOD, 622949)
        for angle in (-m.SIGN, -m.SIGN+1, -m.PERIOD-1, -m.PERIOD, -1, 0, 1,
                      m.PERIOD-1, m.PERIOD, m.SIGN-1, m.SIGN, m.MOD-1):
            z = m.signed(angle)
            high = (z*m.PIECE) >> 64
            q = (high >> 12) + (high < 0)
            self.assertEqual(q, (abs(z)//m.PERIOD)*(-1 if z < 0 else 1))
            r = z-q*m.PERIOD
            self.assertEqual(r+m.PERIOD if r < 0 else r, z % m.PERIOD)
        with self.assertRaisesRegex(ValueError, "floor not proved"):
            m.division_lemma(m.PIECE-1, m.PERIOD, 76, m.SIGN)

    def test_all_folded_terms_against_high_products(self):
        for x in range(m.QUARTER+1):
            b = (((x*x >> 5) * m.SQUARE) >> 64) >> 7
            c = ((b*x*m.PRODUCT) >> 64) >> 14
            d = ((c*x*m.PRODUCT) >> 64) >> 14
            e = ((d*x*m.PRODUCT) >> 64) >> 14
            negative = (c*(m.NEGATIVE-m.MOD)) >> 64
            positive = ((e*(m.FIFTH-m.MOD)) >> 64) + e
            actual = x + negative + (negative < 0) + (positive >> 6)
            self.assertEqual(actual, m.quarter(x))

    def test_partition_and_support(self):
        result = json.loads(MATH.read_bytes())
        self.assertEqual(m.certificate(), result)
        self.assertEqual(result["ordinary"]["angle_words"] + result["wrap"]["angle_words"], m.MOD)
        domain = result["independent"]
        self.assertEqual(domain["component_max"], 100453)
        self.assertEqual(domain["component_count"], 99141)
        self.assertEqual(domain["bypass_pairs"]+sum(v["pairs"] for v in domain["high_words"].values()),
                         1 << 128)
        self.assertEqual(domain["bypass_pairs"]+sum(v["unequal_reads"] for v in domain["high_words"].values()),
                         (1 << 128)-m.MOD)
        for h, row in domain["high_words"].items():
            for side in ("minimum", "maximum"):
                case = row[side]
                n = m.pair(case["left"], case["right"])
                self.assertEqual(n, case["n"])
                self.assertEqual(int(h), n >> 32)

    def test_same_square_different_sign(self):
        x = m.FIRST_WRAP
        y = x % m.PERIOD
        self.assertEqual(m.first(x), m.first(y))
        self.assertEqual(m.first(x+m.QUARTER), 2685)
        self.assertEqual(m.first(y+m.QUARTER), -2685)
        self.assertEqual(m.pair(x, x), m.pair(y, y))
        self.assertNotEqual(m.pair(x+1, x+1), m.pair(y+1, y+1))
        proof = json.loads(PROOF.read_bytes())
        wrapped, equivalent = (proof["stable"]["same_roots"][str(k)] for k in (x, y))
        self.assertEqual(wrapped["roots"], equivalent["roots"])
        self.assertEqual(wrapped["output"]["factor"], 765441)
        self.assertEqual(equivalent["output"]["factor"], 793469)
        self.assertNotEqual(wrapped["output"]["point"], equivalent["output"]["point"])

    def test_two_independent_reads(self):
        self.assertEqual(m.pair(0, -m.QUARTER), 0)
        self.assertEqual(m.pair(0, 1-m.QUARTER), 1)
        self.assertEqual(m.pair(78540, 0), 15091416434)
        self.assertEqual(m.pair(78540, 78540), 10001222450)
        data = json.loads(PROOF.read_bytes())
        self.assertEqual(data["native"]["crossed"], m.QUARTER)
        self.assertEqual(data["native"]["pairs"], 4*m.PERIOD)
        self.assertEqual(data["stable"]["calls"], 160)
        self.assertEqual(set(data["stable"]["native"]), set(data["images"]))
        read = data["interleaved"]
        self.assertEqual((read["read_pairs"], read["calls"]), (57, 399))
        for site, values in read["classes"].items():
            self.assertEqual(set(values), {"0", "1", "2", "3", "4", "bypass"})
            self.assertEqual(sum(values.values()), len(read["templates"][site])*read["read_pairs"])
        for label in ("same_square", "controls"):
            self.assertEqual({row["site"] for row in read[label] if row["changed"]}, set("abc"))


if __name__ == "__main__":
    unittest.main()
