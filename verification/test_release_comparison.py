"""Check archived controls everywhere and replay the three private ELFs locally."""
from copy import deepcopy
import json
from pathlib import Path
from unittest import TestCase, skipUnless

from . import release_comparison as comparison


HERE = Path(__file__).resolve().parents[1]
REPORT = HERE / "evidence/v30d/release-comparison.json"
CANDIDATES = HERE.parent / "build/static-recompile/candidates"
FILES = (HERE.parents[1] / "bootstrap/stellaris", CANDIDATES / "v9/stellaris",
         CANDIDATES / "v30d/stellaris")


class ReleaseComparison(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(REPORT.read_bytes())

    def test_extent_and_loading(self):
        self.assertEqual(self.report["sha256"], comparison.IDENTITIES)
        layout, edits = self.report["layout"], self.report["edits"]
        self.assertEqual(layout["stock"], layout["v30d"])
        self.assertEqual(len(layout["stock"]["loads"]), 4)
        self.assertEqual([s["flags"] for s in layout["v9"]["loads"]], [4, 5, 4, 6, 4, 5])
        self.assertEqual(layout["v9"]["unwind_entries"] - layout["stock"]["unwind_entries"], 34)
        for label, count, size in (("v9", 35, 367), ("v30d", 6, 341)):
            entry = edits[label]
            self.assertEqual(len(entry["sites"]), count)
            self.assertEqual(sum(entry["sites"].values()), size)
            self.assertEqual(entry["site_bytes_changed"], size)
            self.assertEqual(layout[label]["file_bytes"] - layout["stock"]["file_bytes"],
                             entry["appended_file_bytes"])
        self.assertEqual(edits["v30d"]["other_changed_bytes"], {})
        self.assertEqual(sum(edits["v9"]["other_changed_bytes"].values()), 2146)

    def test_common_coordinate_exits_and_division_exceptions(self):
        control = self.report["coordinate_control"]
        self.assertEqual(control["normal_per_elf"], 80)
        self.assertEqual(control["exceptions_per_elf"], 456)
        self.assertEqual(control["division_pcs"], dict(root_a="0x1c2c715", root_b="0x1c2bb85",
                                                       root_c="0x1c2cc85", root_d="0x1c2ba15"))

    def test_only_one_name_history_changes_result(self):
        observed = self.report["observed"]
        comparison.check_observations(observed)
        original, legacy = (observed[k]["names"] for k in ("stock", "v9"))
        self.assertEqual(set(original), {"0_to_0", "0_to_1", "1_to_0", "1_to_1"})
        self.assertEqual([k for k in original if original[k]["result"] != legacy[k]["result"]],
                         ["0_to_1"])

    def test_early_visibility_and_delayed_marker(self):
        original, legacy, current = (self.report["observed"][k]["marker"]
                                     for k in ("stock", "v9", "v30d"))
        self.assertEqual(original, current)
        self.assertEqual(original["before"], legacy["before"])
        self.assertEqual((original["after"]["leaf"], legacy["after"]["leaf"]), (2, 0))
        self.assertEqual(int(original["after"]["word"], 16) ^ int(legacy["after"]["word"], 16),
                         1 << 8)

    def test_negative_controls(self):
        with self.assertRaisesRegex(ValueError, "expected stock"):
            comparison.verify(b"stock", b"v9", b"v30d")
        with self.assertRaisesRegex(ValueError, "unclassified"):
            comparison.changes(bytes(4097), b"x" + bytes(4095) + b"y", {"first": (0, 1)})
        for section in ("names", "marker"):
            for wrong in ("v9", "v30d"):
                trial = deepcopy(self.report["observed"])
                trial[wrong][section] = trial["stock" if wrong == "v9" else "v9"][section]
                with self.subTest(wrong=wrong, section=section), self.assertRaises(ValueError):
                    comparison.check_observations(trial)

    @skipUnless(all(p.is_file() for p in FILES), "requires local 27144646, v9 and v30d")
    def test_replay_matches_archived_report(self):
        self.assertEqual(comparison.verify(*(p.read_bytes() for p in FILES)), self.report)
