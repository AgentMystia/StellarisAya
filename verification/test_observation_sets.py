"""Constructive matches and non-inclusion, with independent concrete replay."""
import json
from pathlib import Path
import sys
import unittest
if __package__:
    from .observation_sets import Observations,history,verify
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from observation_sets import Observations,history,verify


class ObservationSets(unittest.TestCase):
    def test_same_order_and_same_language_differ(self):
        a = Observations(history(["h","w","r"]))
        order = "h w w+ h+ r".split()
        self.assertNotEqual(a.signature(order,0),a.signature(order,1))
        self.assertEqual(a.signature(order,0),a.signature(a.reorder(order,0,1),1))
        self.assertEqual(a.signature(order,1),a.signature(a.pull(order,"H"),0))
        self.assertTrue(a.classify()["equal"])

    def test_external_order_is_an_observation(self):
        m = history(["h","w f x","r"])
        order = "h w w+ h+ f x r".split()
        self.assertTrue(Observations(m).classify()["equal"])
        a = Observations(m,["x"])
        b = a.signature(order,0)
        self.assertIsNone(a.admit(b,1))
        self.assertIsNotNone(a.admit(list(reversed(b)),1))
        self.assertFalse(a.classify()["stock_in_v9"])

    def test_local_clear_does_not_force_public_zero(self):
        a = Observations(history(["b r","r2"]))
        order = "b r r2 b+".split()
        self.assertTrue(a.normal(a.signature(order,0)))
        self.assertEqual(a.signature(order,0),[("r",False),("r2",True)])
        self.assertIsNotNone(a.admit(a.signature(order,0),1))

    def test_two_reads_cannot_be_reordered_independently(self):
        a = Observations(history(["h","b","r","r2"]))
        out = a.signature("h b b+ r h+ r2".split(),0)
        self.assertFalse(a.normal(out))
        self.assertIsNone(a.admit(out,1))
        self.assertIsNotNone(a.admit(list(reversed(out)),1))
        self.assertTrue(a.classify()["v9_in_stock"])

    def test_pull_through_a_local_backlog(self):
        # While a retained K is pending, two hits must both forward its one.
        a = Observations(history(["k h h2 r","b","r2"]))
        v = "k b b+ h h2 r k+ r2 h+ h2+".split()
        o = a.pull(v,"H")
        self.assertEqual(o,"k b b+ h h2 r k+ h+ h2+ r2".split())
        self.assertEqual(a.signature(v,1),a.signature(o,0))
        self.assertFalse(a.clean("K"))

    def test_unjustified_pull(self):
        a = Observations(history(["h r","b"],["h b+ r h+"]))
        order = "h b b+ r h+".split()
        with self.assertRaises(ValueError):
            a.pull(order,"H")
        self.assertIsNone(a.admit(a.signature(order,1),0))
        self.assertIsNone(a.classify()["v9_in_stock"])
        self.assertFalse(a.classify([order])["v9_in_stock"])

    def test_cannot_claim_when_retained_markers_can_revive(self):
        a = Observations(history(["h","k","w","r r2"]))
        self.assertFalse(a.clean("K"))
        # Both sides can revive. Abnormal alone no longer decides inclusion.
        self.assertIsNotNone(a.abnormal(1))
        self.assertIsNone(a.classify()["stock_in_v9"])

    def test_legacy_model_and_replay(self):
        result = verify()
        folder = "evidence" if __package__ else "results"
        self.assertEqual(result,json.loads((Path(__file__).resolve().parents[1]/folder/
                                            "observation-sets.json").read_text()))
        gap = result["cases"]["reader_gap"]
        self.assertFalse(gap["stock_in_v9"])
        self.assertTrue(gap["v9_in_stock"])


if __name__=="__main__":
    unittest.main()
