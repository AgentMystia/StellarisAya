"""Exactness, negative controls and independent FIFO replay."""
import json
from pathlib import Path
import sys
import unittest

if __package__:
    from . import marker_order as m
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import marker_order as m


def history(threads,*edges):
    return m.History([[(e,e[0].upper()) for e in t.split()] for t in threads],edges)


class ObserverOrder(unittest.TestCase):
    def test_graph_last_publication(self):
        # A required non-writer between w and r is allowed. A required
        # writer is not. The optional writer y can be postponed.
        g = m.Graph("wxyzr",{("w","x"),("x","r"),("z","r"),("w","y")})
        self.assertEqual(g.consecutive("w","r",{"w","y","z"}),list("zwxry"))
        self.assertIsNone(g.consecutive("w","r",set("wxyz")))
        self.assertIsNone(g.consecutive("y","r",set("wxyz")))

    def test_no_replay_of_impossible_order(self):
        for t,edges in ((["h h","r"],[]),(["k h r"],[("h+","k+")]),
                        (["h f r"],[("f","h+")]),(["h r"],[("other","h")])):
            with self.subTest(t=t),self.assertRaises(ValueError):
                history(t,*edges)
        case = history(["h k r"])
        for order in ("h k k+ h+ r","h k r","h k r h+ k+ k+"):
            with self.assertRaises(ValueError):
                case.replay(order.split())
        with self.assertRaises(ValueError):
            case.replay("h k r h+ k+".split(),7)

    def test_local_last_issue_depends_on_projection(self):
        # K forwards 1 from the last pending H only on the original.
        case = history(["h k","w w2","r"])
        order = "h w w+ k h+ w2 w2+ k+ r".split()
        self.assertEqual(case.replay(order),([0x20000107],[0x20000103]))
        self.assertEqual(case.replay(order,0x20000103),([0x20000103],[0x20000103]))
        with self.assertRaises(ValueError):
            case.captured()

    def test_reject_unjustified_constant_capture(self):
        # H can read zero even before B publishes, because B is local.
        for case in (history(["b h","r"],("h","b+")),history(["b","h","r"])):
            with self.assertRaises(ValueError):
                case.captured()
        self.assertIsNone(history(["b h","r"],("h","b+")).witness())

    def test_latest_local_must_drain(self):
        # The observer's own W is later than the only marker publication.
        # Pending or drained, W defeats the candidate stale observation.
        case = history(["b","h","w r"],("h","b+"),("b+","h+"),("h+","w+"))
        self.assertIsNone(case.captured())
        self.assertIsNone(case.witness())

    def test_witness_is_a_real_extension(self):
        case = history(["h","h2","w","r r2"],("h","w+"),("h2","w+"))
        for order in (case.captured(),case.witness()):
            self.assertIsNotNone(order)
            a,b = case.replay(order)
            self.assertNotEqual(a,b)

    def test_report(self):
        result = m.verify()
        folder = "evidence" if __package__ else "results"
        path = Path(__file__).resolve().parents[1]/folder/"marker-order.json"
        self.assertEqual(result,json.loads(path.read_text()))
        cases = result["cases"]
        self.assertEqual(sum(v["graph_criterion"] for v in cases.values()),8)
        self.assertEqual(sum(v["distinguishable"] for v in cases.values()),7)
        self.assertEqual((cases["reverse"]["stock"],cases["reverse"]["v9"]),([0],[4]))
        self.assertEqual(cases["intermediate_only"]["stock"],[4,0])
        self.assertFalse(cases["reader_prefix"]["distinguishable"])
        self.assertTrue(cases["reader_gap"]["distinguishable"])


if __name__=="__main__":
    unittest.main()
