"""Source-only checks of the v17 serial SIMD proof and site partition."""
import hashlib
import json
from pathlib import Path
import unittest

import unicorn as uc
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from patcher import V13, V17, build

from . import contracts, ordered_delta, v17, v17_evidence


class Functions(unittest.TestCase):
    def test_shapes_and_partition(self):
        self.assertEqual(v17.SHAPES, {(2, 1, 2), (4, 1, 4), (4, 4, 1)})
        self.assertEqual(len(v17.SIMD), 18)
        self.assertEqual(len(v17.SCALAR), 18)
        self.assertFalse(v17.SIMD & v17.SCALAR)
        self.assertEqual(v17.SIMD | v17.SCALAR, set(build.PRECISE_SCANS))

    def test_candidate_identity(self):
        self.assertEqual(ordered_delta.candidate_hash("v13"), V13)
        self.assertEqual(ordered_delta.candidate_hash("v17"), V17)
        self.assertNotEqual(V13, V17)

    def test_report_identity_and_coverage(self):
        folder = Path(__file__).resolve().parents[1] / "evidence"
        receipt = json.loads((folder / "proof-receipt-v17.json").read_text())
        self.assertEqual(receipt["candidate"], V17)
        self.assertEqual(receipt["original"], build.SHA)
        self.assertTrue(receipt["native_unwind"])
        result = {}
        for part in v17_evidence.PARTS:
            name = f"v17-{part}.json"
            payload = (folder / name).read_bytes()
            self.assertEqual(hashlib.sha256(payload).hexdigest(), receipt["evidence"][name])
            result[part] = json.loads(payload)
        counts = v17_evidence.coverage(result)
        self.assertEqual(receipt["coverage"], counts)
        self.assertEqual(set(result["scans"]["sites"]), set(build.PRECISE_SCANS))
        self.assertEqual((counts["searches"], counts["other"]), (36, 15))
        self.assertEqual(counts["block_masks"], 256 * len(v17.SIMD))
        self.assertEqual(counts["dynamic_controls"], 3 * len(v17.SIMD) + 2 * len(v17.SCALAR))
        self.assertEqual(counts["search_obligations"], {"unsat": 43, "sat": 13})
        self.assertEqual(len(counts["shared"]), 9)
        self.assertEqual(counts["v12u_first_match"], 16)
        self.assertEqual(counts["protected_stores_and_loads"], 17)
        self.assertEqual(counts["marker_schedules"],
                         dict(pairs=168, blocks=180, v9_text_differences=42))

    def test_scratch_scope_is_local_to_decoded_loop(self):
        dis = Cs(CS_ARCH_X86, CS_MODE_64)
        dis.detail = True
        # The same continuation consumes R10. Only the SIMD variant dirties it.
        image = bytes.fromhex("4c89d0 c3")
        site = ("serial_scans", 0, 0, 0, 0)
        with self.assertRaisesRegex(AssertionError, "r10"):
            contracts.verify(dis, image, image, "flag", site, simd=True)
        contracts.verify(dis, image, image, "flag", site, simd=False)

    def test_probe_block_and_suffix_reads(self):
        def reads(base, width, n, hit):
            trace = v17.read_trace(base, width, n, hit)
            self.assertTrue(all(op == uc.UC_MEM_READ for op, _, _ in trace))
            return [(addr-base, size) for _, addr, size in trace]
        self.assertEqual(reads(4064, 4, 8, 0), [(0, 4)])
        wide = [(0, 4), (0, 8), (8, 8), (16, 8), (24, 8)]
        self.assertEqual(reads(4064, 4, 8, 2), wide + [(8, 4)])
        self.assertEqual(reads(4065, 4, 8, 2), [(0, 4), (4, 4), (8, 4)])
        self.assertEqual(reads(100, 4, 10, -1), wide + [(32, 4), (36, 4)])
        self.assertEqual(reads(1, 2, 9, 8), [(0, 2), (0, 8), (8, 8), (16, 2)])

    def test_block_proofs(self):
        for shape in ((2, 1, 2), (4, 1, 4), (4, 4, 1)):
            result = v17.block_proof(*shape)
            self.assertEqual({k for k,v in result.items() if v == "unsat"},
                             {"block", "lane", "advance", "tail", "page_test", "wide_byte",
                              "first_hit", "hit_cursor", "miss_progress"})
            self.assertEqual({k for k,v in result.items() if v == "sat"},
                             {"without_first_bound", "without_page_test", "without_index_conversion"})


if __name__ == "__main__":
    unittest.main()
