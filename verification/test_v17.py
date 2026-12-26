"""Source-only checks of the v17 serial SIMD proof and site partition."""
import unittest

from . import v17


class Functions(unittest.TestCase):
    def test_shapes_and_partition(self):
        self.assertEqual(v17.SHAPES, {(2, 1, 2), (4, 1, 4), (4, 4, 1)})
        self.assertEqual(len(v17.SIMD), 18)
        self.assertEqual(len(v17.SCALAR), 18)
        self.assertFalse(v17.SIMD & v17.SCALAR)
        self.assertEqual(v17.SIMD | v17.SCALAR, set(__import__("patcher").build.PRECISE_SCANS))

    def test_block_proofs(self):
        for shape in ((2, 1, 2), (4, 1, 4), (4, 4, 1)):
            result = v17.block_proof(*shape)
            self.assertEqual(result.pop("lanes"), 256)
            self.assertEqual(set(result.values()), {"unsat"})


if __name__ == "__main__":
    unittest.main()
