"""Private-stream probes and clock boundary checks. Portable part requires no save."""
import json
from pathlib import Path
import sys
import unittest

if __package__:
    from . import country_rolls as c
    from . import country_prefix as p
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import country_rolls as c
    import country_prefix as p


class CountryRolls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = "evidence" if __package__ else "results"
        cls.record = json.loads((Path(__file__).resolve().parents[1]/folder/"country-rolls.json").read_text())
        cls.samples = cls.record["cases"]

    def test_state_pairs(self):
        self.assertEqual(c.separating_days(c.STATE_A,c.STATE_B),[129,129])
        self.assertEqual(c.separating_days(c.WEEK_A,c.WEEK_B),[97,169])
        self.assertEqual(c.separating_days(c.STATE_A,c.STATE_A),None)
        self.assertIsNone(c.separating_days(c.STATE_A,c.STATE_B,180,52))
        for name in ("controller_","week_"):
            a,b = [self.samples[name+t]["result"] for t in "ab"]
            self.assertFalse(a["ready"])
            self.assertTrue(b["ready"])

    def test_boundary(self):
        hit = self.samples
        self.assertIsNone(hit["not_yet"]["result"]["draw"])
        self.assertIsNotNone(hit["first_hour"]["result"]["draw"])
        self.assertIsNone(hit["deadline"]["result"]["draw"])
        self.assertTrue(hit["deadline"]["result"]["ready"])
        self.assertTrue(hit["instant"]["incoming"]["ready"])
        self.assertIsNone(hit["instant"]["incoming"]["draw"])
        self.assertIsNotNone(hit["instant"]["result"]["draw"])

    def test_rare(self):
        hit = self.samples
        self.assertIsNone(hit["zero_duration"]["result"]["ready"])
        self.assertEqual(hit["zero_duration"]["result"]["after"],c.STATE_A[0]+1)
        self.assertEqual(hit["wrapped_diff"]["result"]["remaining"],-89478485)
        self.assertEqual(hit["private_wrap"]["result"]["after"],0)
        self.assertFalse(hit["zero_roll"]["result"]["ready"])

    def test_symbolic(self):
        self.assertEqual(c.math_checks(),self.record["proof"])
        self.assertEqual(self.record["proof"]["different_decisions_iff"],"unsat")
        self.assertEqual(self.record["proof"]["strict_equality_control"],"sat")

    def test_evidence(self):
        for name,row in self.samples.items():
            today,end,duration,cooldown,state,*args = row["inputs"]
            with self.subTest(name=name):
                self.assertEqual(c.predict(today,end,duration,cooldown,state),row["result"])
                if args:
                    self.assertEqual(c.predict(today,end,duration,cooldown,state,True),row["incoming"])

    def test_equal_private_state_distinct_first_due(self):
        days = [150,150,40,40]
        a,b = [p.prefix(days,state) for state in (c.STATE_A,c.STATE_B)]
        self.assertEqual(a["after"],b["after"])
        self.assertEqual(a["draws"],b["draws"][1:])
        self.assertEqual((a["selected"],b["selected"]),(2,3))
        self.assertEqual(a["visited"],[0,1,2])

    def test_skip_and_expiry(self):
        empty = p.prefix([],c.STATE_A)
        expiry = p.prefix([180,179,0,40],c.STATE_A)
        self.assertIsNone(empty["selected"])
        self.assertEqual(empty["after"],expiry["after"])
        self.assertEqual(expiry["selected"],2)
        self.assertEqual(p.prefix([180],c.STATE_A,True)["draws"],[])


if __name__=="__main__":
    unittest.main()
