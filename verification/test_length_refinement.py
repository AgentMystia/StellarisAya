"""Public checks for the name mismatch edge and its sole selection rule."""
import unittest

from patcher import ORIGINAL, V20, V21B, NAME_LENGTH, refined
from . import length_refinement as length


class NameLength(unittest.TestCase):
    def test_mismatch_is_a_full_width_test(self):
        results = length.prove()
        self.assertEqual(sum(value=="unsat" for value in results.values()), 5)
        self.assertEqual({key for key,val in results.items() if val=="sat"},
                         {"negative_low_word", "negative_prefix_only", "negative_no_bcmp"})

    def test_fallthrough_and_resume(self):
        length.replacement(bytes.fromhex("75e66690"))
        for change in ("74e66690", "75e56690", "75e667", "75e66691", "75e6669090"):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "mismatch edge"):
                length.replacement(bytes.fromhex(change))

    def test_refined_family_keeps_ownership_native(self):
        sites, features, options = refined.selection(refined.GROUPS)
        self.assertEqual(len(sites), 42)
        self.assertNotIn("rarity", features)
        self.assertNotIn("simd_scans", options)
        self.assertEqual(sites["rarity"][1:3], (length.SLOT, length.AFTER))
        self.assertEqual(set(sites) - refined.GROUPS["scans"].keys(),
                         {"rarity", "root_a", "root_b", "root_c", "visibility", "release_hint"})
        self.assertEqual(len({ORIGINAL, V20, V21B, NAME_LENGTH}), 4)
        for groups in ([], ["length","wrong"]):
            with self.assertRaises(ValueError):
                refined.selection(groups)

    def test_reject_unidentified_input(self):
        with self.assertRaisesRegex(ValueError, "original"):
            length.verify(b"", b"")
