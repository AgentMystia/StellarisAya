from fractions import Fraction
import json
from pathlib import Path
import unittest

from benchmarks.trade_tolerance import RADIUS,compute,table


class TradeTolerance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder=Path(__file__).resolve().parents[1]/"evidence"
        cls.clock,cls.history,cls.data=[json.loads((folder/(name+".json")).read_bytes()) for name in
                                       ("clock-observations","trade-predicates","trade-tolerance")]

    def test_all_replayed_values_and_bounds(self):
        self.assertEqual(self.data["products"],self.history["products"])
        self.assertEqual(RADIUS,10)
        self.assertEqual([len(row) for row in self.data["local"]],[21]*50)
        actual=compute(self.clock,self.history,self.data["local"])
        self.assertEqual(actual,self.data["limits"])
        for key,limits in actual.items():
            measured=key=="measured"
            for name in ("second","counter","remainder"):
                self.assertEqual(limits[name]["ratio"]["lower"]["value"],"1")
            cases=limits["decision"]
            a,b=(cases["ratio"][k] for k in ("lower","upper"))
            self.assertTrue(a["closed"])
            self.assertFalse(b["closed"])
            self.assertEqual([a["index"],b["index"]],[21,26])
            self.assertLess(Fraction(a["probe"]),Fraction(a["value"]))
            self.assertEqual(b["probe"],b["value"])
            self.assertEqual([a["value"],b["value"]],
                             ["21719384218/22517827481","52438766883/52404462989"] if measured else
                             ["21730825388/22517827481","52404462990/52404462989"])
            self.assertEqual([cases["shift"][k]["value"] for k in ("lower","upper")],
                             [-1596886526,34303893] if measured else [-1574004186,0])

    def test_bad_operand(self):
        local=json.loads(json.dumps(self.data["local"]))
        local[0][0][1]^=1
        with self.assertRaises(ValueError):
            table(self.clock,self.history,local,"decision")
