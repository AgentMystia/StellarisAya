"""Independent checks of the arithmetic budget and the annual boundary."""
import json
from unittest import TestCase

from . import annual_math as m


class AnnualMath(TestCase):
    def test_exact_boundary(self):
        self.assertTrue(m.estimate(100, 97, 3, 100)["sufficient"])
        self.assertFalse(m.estimate(100, 97, 3, 101)["sufficient"])
        with self.assertRaises(ValueError):
            m.estimate(100, 97, 4, 3)

    def test_run_and_successor_are_separate(self):
        rows = [(i, 1, op, "", "load" if op == "read" else "pure", False)
                for i, op in enumerate("a b read a b c read a b c".split())]
        hits = {i: [1, 2] for i in range(len(rows))}
        result = m.group_by_operations([(0, 10, rows, hits)], {"pure"})
        self.assertEqual(set(result), {"a b c"})
        self.assertEqual([result["a b c"][k] for k in ("sites", "first", "second")],
                         [2, 6, 12])

    def test_two_clocks(self):
        result = m.public(json.loads(m.SAMPLES.read_bytes()))
        for rows in result["projection_2307"].values():
            self.assertEqual([x["needed_ms"] for x in rows], [14949, 14064])
            self.assertTrue(all(not x["sufficient"] and x["remaining_ms"] > 2000 for x in rows))
