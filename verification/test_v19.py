"""An ordered read in the presence of an intervening move and append."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import unittest

import aya
from patcher import ORIGINAL, V13, V17, V18, V19
from patcher.release import PRODUCT as DEFAULT_PRODUCT
from . import content_paths, contracts, ordered_reads, v17_evidence

EVIDENCE = Path(__file__).resolve().parents[1] / "evidence"


def load(name):
    return json.loads((EVIDENCE / name).read_bytes())


class OrderedFlags(unittest.TestCase):
    def test_distinct_build(self):
        self.assertEqual(aya._variant(False, False)[1], DEFAULT_PRODUCT)
        self.assertEqual(aya._variant(False, "v19")[1], V19)
        self.assertEqual(contracts.simd_sites("v18") - contracts.simd_sites("v19"), {"flag"})
        self.assertEqual(len(contracts.simd_sites("v19")), 17)

    def test_reader_writer_cuts(self):
        report = load("v19-flag-cut.json")
        self.assertEqual(report["images"], dict(stock=ORIGINAL, v13=V13, v17=V17, v18=V18, v19=V19))
        answers = report["answers"]
        self.assertEqual(answers["stock"], answers["v19"])
        self.assertEqual(answers["stock"], answers["v13"])
        self.assertEqual(len(answers["stock"]), 6)
        for layout in ("same_page/", "cross_page/"):
            self.assertEqual(answers["stock"][layout + "remove_last"], [0] + [1]*9)
            self.assertEqual(answers["stock"][layout + "move_only"], [1]*10)
            self.assertEqual(answers["stock"][layout + "move_then_append"], [1, 1] + [0]*7 + [1])
        self.assertEqual(answers["v18"]["same_page/move_then_append"], [1]*3)

    def test_save_queries(self):
        replay = load("v19-save-flags.json")
        self.assertEqual(replay["images"].pop("v19"), V19)
        self.assertEqual(replay, load("v18-save-flags.json"))
        self.assertEqual(replay["calls_per_image"], 1302)
        self.assertEqual([len(r["input"]["required_dlcs"]) for r in replay["cases"]], [29]*6 + [0])

    def test_memory_step(self):
        scans = load("v19-scans.json")
        groups = scans["ordered_reads"]
        self.assertIn("flag", groups["2/1"]["sites"])
        for shape, group in groups.items():
            self.assertEqual(group["obligations"], ordered_reads.induction(*map(int, shape.split("/"))))
        self.assertEqual(set(scans["simd"]), contracts.simd_sites("v19"))
        self.assertEqual(len(scans["scalar"]), 19)

    def test_short_circuit_partition(self):
        for neutral, operator in ((True, all), (False, any)):
            for n in range(1, 9):
                counts = dict(content_paths.classes(n, neutral))
                for bits in product((False, True), repeat=n):
                    prefix, = [p for p in counts if bits[:len(p)] == p]
                    self.assertEqual(prefix[-1], operator(bits))
                    self.assertTrue(all(b == neutral for b in prefix[:-1]))
                    counts[prefix] -= 1
                self.assertFalse(any(counts.values()))

    def test_event_inputs(self):
        report = load("v19-content-paths.json")
        self.assertEqual((report["original"], report["candidate"]), (ORIGINAL, V19))
        self.assertEqual(report["bits"], 29)
        classes = dict(content_paths.classes(report["bits"], True))
        self.assertEqual(sum(classes.values()), 2**29)
        self.assertEqual(report["classes_per_operator"], len(classes))
        # Two operators and two initial tables per representative.
        self.assertEqual(report["event_pairs_per_image"], 4*sum(min(count, 2) for count in classes.values()))

    def test_receipt(self):
        receipt = load("proof-receipt-v19.json")
        self.assertEqual((receipt["original"], receipt["candidate"]), (ORIGINAL, V19))
        self.assertEqual(receipt["sites"], 51)
        self.assertTrue(receipt["native_unwind"])
        reports = {}
        for part in (*v17_evidence.PARTS, "interference"):
            name = f"v19-{part}.json"
            raw = (EVIDENCE / name).read_bytes()
            self.assertEqual(sha256(raw).hexdigest(), receipt["evidence"][name])
            reports[part] = json.loads(raw)
        counts = v17_evidence.coverage(reports, "v19")
        self.assertEqual(receipt["coverage"], counts)
        self.assertEqual(counts["block_masks"], 17*256)
        self.assertEqual(counts["v17_interference"],
                         dict(controls=216, changed_exit=72, changed_flags=72))
