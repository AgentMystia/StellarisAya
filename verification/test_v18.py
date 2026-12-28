"""Regression tests for single-pass SIMD and its independent controls."""
import json
from hashlib import sha256
from pathlib import Path
import unittest

import aya
from patcher import ORIGINAL, V17, V18
from patcher.release import PRODUCT as DEFAULT_PRODUCT
from . import ordered_delta, v17, v17_evidence


class SinglePass(unittest.TestCase):
    def test_experiment_keeps_default(self):
        self.assertEqual(aya._variant(False, False)[1], DEFAULT_PRODUCT)
        self.assertEqual(aya._variant(False, "v17")[1], V17)
        self.assertEqual(aya._variant(False, "v18")[1], V18)
        self.assertEqual(ordered_delta.candidate_hash("v18"), V18)
        self.assertNotEqual(V17, V18)

    def test_reads_are_contiguous_and_disjoint(self):
        for width in (2, 4):
            for n in (1, 7, 8, 9, 15, 16, 17, 18, 24, 25, 33):
                for pad in (0, 1):
                    base = 4096 - width * n + pad
                    for hit in range(-1, n):
                        reads = v17.read_trace(base, width, n, hit, single_pass=True)
                        end = base
                        for _, address, size in reads:
                            self.assertEqual(address, end)
                            end += size
                        used = (end - base) // width
                        self.assertLessEqual(used, n)
                        need = hit + 1 if hit >= 0 else n
                        self.assertTrue(need <= used <= need + 7)
                        if pad or hit == 0 or n <= 8:
                            self.assertEqual(used, need)
                        if not pad and n >= 9 and hit != 0:
                            self.assertEqual(reads[1][1:], (base + width, 8))

    def test_counterexamples_detect_duplicate_reads(self):
        for width in (2, 4):
            for lane in (0, 3):
                counts = []
                for once in (False, True):
                    trace = v17.read_trace(0, width, 9, 3, single_pass=once)
                    counts.append(sum(a <= lane * width < a + size for _, a, size in trace))
                self.assertEqual(counts, [2, 1])

    def test_obligations(self):
        for shape in v17.SHAPES:
            answers = v17.block_proof(*shape, single_pass=True)
            for claim in ("probe_threshold", "probe_progress", "disjoint_reads", "equality_flags"):
                self.assertEqual(answers[claim], "unsat")
            for control in ("without_extra_lane", "without_captured_equality"):
                self.assertEqual(answers[control], "sat")

    def test_offline_receipt(self):
        folder = Path(__file__).resolve().parents[1] / "evidence"
        receipt = json.loads((folder / "proof-receipt-v18.json").read_bytes())
        self.assertEqual((receipt["original"], receipt["candidate"]), (ORIGINAL, V18))
        self.assertTrue(receipt["native_unwind"])
        result = {}
        for part in (*v17_evidence.PARTS, "interference"):
            name = f"v18-{part}.json"
            data = (folder / name).read_bytes()
            self.assertEqual(sha256(data).hexdigest(), receipt["evidence"][name])
            result[part] = json.loads(data)
        counts = v17_evidence.coverage(result, "v18")
        self.assertEqual(receipt["coverage"], counts)
        self.assertEqual(counts["v17_interference"],
                         dict(controls=216, changed_exit=72, changed_flags=72))
        self.assertEqual(counts["search_obligations"], {"unsat": 55, "sat": 19})
        self.assertEqual(counts["block_masks"], 4608)
        self.assertEqual(counts["search_mutations"], 363)
        self.assertEqual(counts["marker_schedules"],
                         dict(pairs=168, blocks=132, v9_text_differences=42))
