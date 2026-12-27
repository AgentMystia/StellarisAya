"""Numerical boundaries and negative controls for A's H=3 candidate."""
import json
from math import isqrt
from pathlib import Path
import unittest

from . import band_exact3_bench as trial, band_exact3_math as arithmetic


MATH = Path(__file__).with_name("band_exact3_math.json")


class TestSingleCorrection(unittest.TestCase):
    def test_coefficients_and_logical_shift(self):
        self.assertEqual(arithmetic.derive(), (arithmetic.C0, arithmetic.C1, arithmetic.C2, arithmetic.C3))
        # The last bin sets bit 31 before the logical shift. An arithmetic
        # shift of the signed 32-bit word would give a negative value.
        d = arithmetic.SPAN-1
        a = ((d*d >> 7) * (arithmetic.C3*d + arithmetic.C2)) >> 17
        u = ((a + arithmetic.C1*d) >> 22) + arithmetic.C0
        self.assertEqual(u, 2147496350)
        self.assertEqual(u >> 14, 131072)
        self.assertEqual((u-(1 << 32)) >> 14, -131072)

    def test_terminal_boundaries(self):
        for r in (113512, 120000, 122607, 131071):
            for k in (0, 1, r-1, r, r+1, 2*r-1, 2*r):
                n = r*r + k
                expected = r + n//r
                for p in (r, r+1):
                    self.assertEqual(arithmetic.terminal(n, p), (r, expected, expected//2))

    def test_pinned_witnesses(self):
        evidence = json.loads(MATH.read_bytes())
        self.assertEqual(evidence["covered"], 1 << 32)
        self.assertEqual(evidence["p_equals_r"] + evidence["p_equals_r_plus_one"], 1 << 32)
        bad = evidence["counterexamples"]
        self.assertEqual(set(bad), set(arithmetic.MUTATIONS))
        for key, row in bad.items():
            n, d = row["n"], row["d"]
            self.assertEqual((n >> 12) - arithmetic.CENTER, d)
            self.assertEqual(isqrt(n), row["expected"])
            p = arithmetic.estimate(d)
            self.assertEqual(arithmetic.terminal(n, p)[0], isqrt(n))
            altered = arithmetic.estimate(d, *arithmetic.MUTATIONS[key])
            self.assertEqual(altered, row["p"])
            result = arithmetic.terminal(n, altered)
            self.assertEqual((row["result"], row["sum"]), result[:2])
            self.assertNotEqual(result[0], isqrt(n))

    def test_proof_and_flags(self):
        proof = json.loads(trial.PROOF.read_bytes())
        self.assertEqual(proof["candidate"], trial.candidate.EXPECTED)
        self.assertEqual(proof["layout"]["size"], trial.check.WIDTH)
        queries = proof["paths"]["queries"]
        self.assertEqual(len(queries), 7)
        self.assertTrue(all(q["status"] == "unsat" for q in queries.values()))
        bad = proof["controls"]
        self.assertEqual(len(bad), 8)
        self.assertTrue(all(q["solver"]["status"] == "sat" for q in bad.values()))
        self.assertEqual((bad["af"]["stock"], bad["af"]["damaged"]), (16, 68))
        self.assertEqual(proof["exhaustive"]["counts"], [2147438740, 2147510995, 17561])
        self.assertEqual(proof["exhaustive"]["bins"], 1 << 20)
        for name in ("root_a", "root_b", "root_c"):
            self.assertEqual(proof["native"]["trial"]["sites"][name]["inputs"], 2220074)
            self.assertEqual(proof["exhaustive"]["trial"]["sites"][name]["inputs"],
                             1 << 32 if name == "root_a" else 0)

    def test_new_cases(self):
        seq = trial.designed()
        self.assertEqual(tuple(seq), trial.NEW)
        self.assertFalse(any(map(trial.corrected, seq["lower_3"])))
        self.assertTrue(all(map(trial.corrected, seq["upper_3"])))
        self.assertEqual(sorted(seq["alternating_36"]), sorted(seq["shuffled_36"]))
        self.assertEqual(len(seq["squares_3"]), 7231)
        row = {}
        trial.fields(row, seq["upper_mixture"])
        self.assertEqual((row["selected"], row["extra_test"]), (256, 1280))
        self.assertEqual(trial.EXACT3.savings(row, "root_a"), (616, 0))
        for name in ("root_b", "root_c"):
            self.assertEqual(trial.EXACT3.savings(row, name), (0, 0))


if __name__ == "__main__":
    unittest.main()
