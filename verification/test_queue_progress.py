"""Cross the two July inputs independently against both local game images."""
from pathlib import Path
from unittest import TestCase, skipUnless

from verification import queue_progress as qp


ROOT = Path(__file__).resolve().parents[2]
STOCK = ROOT.parent / "bootstrap/stellaris"
CANDIDATE = ROOT / "build/static-recompile/candidates/v30d/stellaris"


@skipUnless(STOCK.is_file() and CANDIDATE.is_file() and (qp.TOOLS / "machine.py").is_file(),
            "requires local StellarisRE oracle, original 27144646 and v30d")
class QueueProgress(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = qp.compare(STOCK, CANDIDATE)

    def test_one_draw_and_one_unit_per_update(self):
        days = self.report["days"]
        self.assertEqual(days[177]["command_tick"], 1774)
        self.assertEqual(days[177]["update_ticks"], [1780, 1790, 1800])
        self.assertEqual(days[178]["command_tick"], 1784)
        self.assertEqual(days[178]["update_ticks"], [1790, 1800])
        self.assertEqual([days[d]["progress"] for d in range(175, 180)],
                         [500000, 400000, 300000, 200000, 100000])
        self.assertEqual([days[d]["after"] for d in (177, 178)], [5215553, 5233426])
        self.assertEqual([days[d]["draw"] for d in (177, 178)], [798845369, 1721808307])

    def test_changing_counter_alone_does_not_change_progress(self):
        days, controls = self.report["days"], self.report["controls"]
        for day, case in [(177, "counter178_three_days"), (178, "counter177_two_days")]:
            self.assertNotEqual(days[day]["draw"], controls[case]["draw"])
            self.assertEqual(days[day]["updates"], controls[case]["updates"])
            self.assertEqual(days[day]["progress"], controls[case]["progress"])

    def test_queue_gates_modifiers_completion_and_wrap(self):
        controls = self.report["controls"]
        for case, value in [("disabled", 0), ("no_slot", 0), ("faster", 375000),
                            ("slower", 225000), ("complete", 9000000), ("wrap", 300000)]:
            self.assertEqual(controls[case]["progress"], value)
        self.assertEqual(controls["complete"]["done"], 1)
        self.assertEqual(controls["wrap"]["after"], 0)
