"""Independent release gates for the ordered candidate. No installation access."""
import unittest
from pathlib import Path
import sys

if __package__:
    from . import ordered_suite as suite
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import ordered_suite as suite


class Ordered(unittest.TestCase):
    def test_header_intervals(self):
        data = suite.evidence("header-exclusion")
        self.assertEqual(suite.header_exclusion.prove(),data["proof"])
        self.assertEqual(data["ownership"]["inline"],[[32,48],[72,136]])
        self.assertEqual(data["proof"]["row_borrowed_overwrites_header"],"unsat")
        self.assertEqual(data["proof"]["key_forged"],"sat")
        self.assertEqual(data["invalid_view"]["stock"]["records"],0)
        self.assertEqual(data["invalid_view"]["v10"]["records"],1)

    def test_negations_and_stream_observations(self):
        tree = suite.evidence("negated-logic")
        overlay = suite.evidence("stream-overlay")
        self.assertEqual(tree["images"],suite.evidence("ordered-delta")["images"])
        self.assertEqual(tree["images"],overlay["images"])
        self.assertFalse(tree["operators"]["nor"]["shortcut_in_candidate"])
        self.assertEqual(tree["cases"]["above"]["event"]["rolls"],[17,3,51,69])
        self.assertEqual(tree["cases"]["blocked"]["colliding_validations"],["outer","outer"])
        a,b = overlay["original_and_v10"],overlay["v9"]
        self.assertEqual(a["padding"]["memory"],b["padding"]["memory"])
        self.assertNotEqual(a["padding"]["result"],b["padding"]["result"])
        self.assertEqual(a["interleaved"]["keys"],[1,4,5])
        self.assertEqual(b["interleaved"]["keys"],[1,2,4,5])

    def test_identity_and_writes(self):
        r = suite.evidence("ordered-delta")
        wanted = [suite.blocks.patch.SHA,suite.ordered_delta.V9,suite.ordered_delta.CANDIDATE]
        self.assertEqual(r["images"],wanted)
        self.assertEqual(suite.evidence("ordered-copy")["images"],wanted)
        self.assertEqual(suite.evidence("residual-cases")["images"],wanted[::2])
        self.assertEqual(r["code"]["original_rmw"],["0xa37d66","0xa380f9"])
        self.assertEqual(r["code"]["ordered_stores"],[4,4,8,4,4,4])
        self.assertEqual(len(r["code"]["direct"]),3)
        self.assertEqual(r["paired"]["short"],"native dispatch")
        self.assertEqual(r["paired"]["script"]["writes"],1)
        self.assertEqual(len(r["exceptions"]["thunks"]),3)

    def test_both_publication_orders(self):
        current = suite.evidence("ordered-delta")["paired"]
        previous = suite.evidence("merge-chain")["cases"]
        for family in current["forward"].values():
            self.assertEqual(family,previous["stock"])
            self.assertNotEqual(family,previous["v9"])
            for entry, cases in family.items():
                for forward,reverse in zip(cases,current["reverse"][entry],strict=True):
                    self.assertNotEqual(forward["after"],forward["before"])
                    self.assertEqual(forward["before"],reverse["text"])
                    self.assertTrue(reverse["visible"])

    def test_copy_induction(self):
        r = suite.evidence("ordered-copy")
        self.assertEqual(suite.ordered_copy.induction(),r["proof"])
        self.assertEqual(r["proof"]["ignored_exclusion"],"sat")
        self.assertEqual(r["proof"]["wrong_source_width"],"sat")
        self.assertEqual(r["loop"]["widths"],[4,4,16,4])
        self.assertEqual(r["control"]["offset"],4)
        self.assertEqual(r["replay"]["signed_index"]["accepted"],1)
        self.assertEqual(r["replay"]["all_reject"]["accepted"],0)
        self.assertEqual(r["replay"]["same_outputs"]["accepted"],4)

    def test_wrong_inputs(self):
        with self.assertRaisesRegex(ValueError,"unsupported image"):
            suite.ordered_delta.verify(b"",b"",b"")
        with self.assertRaises(ValueError):
            suite.ordered_delta.markers(bytes(200),bytes(200),bytes(200))


if __name__=="__main__":
    unittest.main()
