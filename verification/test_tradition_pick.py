"""Small regression checks requiring neither ELF files nor private saves."""
import json
from pathlib import Path
from unittest import TestCase

from .tradition_pick import NAMES, TOTAL, draw, pick, transitions
from .tradition_pick_history import POINT, TICKS, locate


class TraditionPick(TestCase):
    def test_all_boundary_pairs(self):
        edges = list(transitions())
        self.assertEqual((edges[0], edges[-1], len(edges)), (0, 0x7fffffff, 1858))
        self.assertEqual(edges, sorted(set(edges)))
        self.assertEqual(TOTAL, 30_000_000)
        for i, (a, b) in enumerate(zip(edges[1:-1:2], edges[2:-1:2], strict=True)):
            self.assertEqual(b, a + 1)
            self.assertEqual((pick(a), pick(b)), (i % 13, (i+1) % 13))

    def test_two_adjacent_private_counts(self):
        self.assertEqual(draw(16_779_036), 1_767_025_283)
        self.assertEqual(draw(16_779_037), 1_382_430_242)
        self.assertEqual(NAMES[pick(draw(16_779_036))], "tr_subterfuge_adopt")
        self.assertEqual(NAMES[pick(draw(16_779_037))], "tr_discovery_adopt")

    def test_last_draw_vs_constant_offset(self):
        def row(start, end, key):
            windows = dict.fromkeys(TICKS, (0, 0))
            windows[POINT] = start, end
            return windows, f"tr_{key}_adopt"

        rows = [row(16_778_987+i, 16_779_033+i, key) for i, key in enumerate(
            ("discovery", "domination", "discovery", "subterfuge", "subterfuge", "discovery"))]
        self.assertEqual(locate(rows), dict(tested_per_direction=46,
                                            forward=[(834, 45)], backward=[(834, 0)]))
        # eq08wT1 has the same starting count as one row above but one fewer draw.
        rows.append(row(16_778_990, 16_779_035, "discovery"))
        self.assertEqual(locate(rows), dict(tested_per_direction=45, forward=[], backward=[(834, 0)]))
        rows[-1] = row(16_778_990, 16_779_035, "subterfuge")
        self.assertEqual(locate(rows)["backward"], [])

    def test_recorded_predictions(self):
        report = json.loads(Path(__file__).with_name("tradition_pick_report.json").read_bytes())
        for counter, (value, residue, label) in report["draws"].items():
            self.assertEqual(draw(int(counter)), value)
            self.assertEqual((value % TOTAL, NAMES[pick(value)]), (residue, label))
        for before, after, label in report["history"]["examples"].values():
            self.assertIn(after-before, (45, 46))
            self.assertEqual(NAMES[pick(draw(after-1))], label)
