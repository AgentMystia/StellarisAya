import unittest
from .annual_inputs import inspect


class TestOperations(unittest.TestCase):
    def run_case(self, events, inputs="830607 0 Return\n", end=True):
        old = b"[12:00:00][irrelevant]: startup\n"
        done = b"[12:27:00][gamestate.cpp:2990]: Performance run took 123.5s\n"
        return inspect(old, old+events+(done if end else b""), inputs,
                       dict(date="2307.03.17",tick=4),dict(date="2308.03.17",tick=0))

    def test_keeps_occurrences_and_order_independent_of_input(self):
        event = (b"[12:10:05][eventcommands.cpp:88]: Event test.8 added info about event selection. "
                 b"selectedOption 2, human -1, playerEventId 5\n")
        effect = b"[12:10:04][effect_impl.cpp:22]: [2307.3.28] Log effect, test\n"
        first = self.run_case(event+effect+event)
        second = self.run_case(effect+event+event)
        self.assertEqual(first["inputs"],[[830607,0,"Return"]])
        self.assertEqual(first["decisions"],[["test.8",2,-1,5]]*2)
        self.assertEqual(first["decision_sha256"],second["decision_sha256"])
        self.assertNotEqual(first["ordered"],second["ordered"])

    def test_end_and_bounds(self):
        for keys in ("830595 0 Return", "830597 0 Return\n830596 9 Return", "830606 10 Return",
                     "830600 6 invalid","830956 1 Return"):
            with self.assertRaises(ValueError):
                self.run_case(b"", keys)
        with self.assertRaises(ValueError):
            self.run_case(b"", end=False)
        with self.assertRaises(ValueError):
            self.run_case(b"[12:00:00][eventcommands.cpp:88]: unknown\n")
