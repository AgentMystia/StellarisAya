"""Read order, event composition and offline receipts for v20."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

import aya
from patcher import ORIGINAL, RELEASE, V13, V19, V20, build
from patcher.release import PRODUCT as DEFAULT_PRODUCT
from . import contracts, ordered_reads, serial_vectors, v17_evidence

EVIDENCE = Path(__file__).resolve().parents[1] / "evidence"


def load(name):
    return json.loads((EVIDENCE / name).read_bytes())


class FourWay(unittest.TestCase):
    def test_group_sizes(self):
        self.assertEqual(aya._variant(False, "v20")[1], V20)
        self.assertEqual(aya._variant(False, False)[1], DEFAULT_PRODUCT)
        self.assertNotIn(V20, (V13, V19, RELEASE))
        report = load("v20-scans.json")
        self.assertEqual(set(report["scalar"]), set(build.PRECISE_SCANS))
        self.assertEqual(set(report["quad"]), contracts.simd_sites("v19"))
        self.assertEqual(report["simd"], [])
        self.assertEqual(report["proofs"], {})
        self.assertEqual(set(report["ordered_reads"]), set(report["scalar_proofs"]))
        self.assertEqual(len(report["ordered_reads"]), 6)
        for shape, data in report["ordered_reads"].items():
            width, step, *arity = map(int, shape.split("/"))
            lanes = arity[0] if arity else 8
            self.assertEqual(data["obligations"], ordered_reads.induction(width, step, lanes))
            self.assertEqual(report["scalar_proofs"][shape],
                             serial_vectors.bounds(width, step, lanes=lanes, precise=True))
            for name in data["sites"]:
                self.assertEqual(lanes, 4 if name in report["quad"] else 8)
                self.assertEqual(report["sites"][name]["width"], width)
                self.assertEqual(report["sites"][name]["step"], step)

    def test_move_during_search(self):
        old, new = (load(f"{v}-move-key.json") for v in ("v19", "v20"))
        self.assertEqual((old["candidate"], new["candidate"]), (V19, V20))
        self.assertEqual(set(old["sites"]["lost_miss"]), contracts.simd_sites("v19"))
        self.assertEqual(old["same_page"]["simd"], [1, 2, 2])
        self.assertEqual(new["sites"]["lost_miss"], [])
        self.assertEqual(set(new["sites"]["same_observations"]), set(build.PRECISE_SCANS))
        self.assertEqual(new["same_page"]["scalar"], new["same_page"]["stock"])
        self.assertEqual(new["trials_per_image"], 432)

    def test_dlc_probes_are_not_saved_requirements(self):
        report = load("v20-dlc.json")
        self.assertEqual(report["differences"], [])
        original, trial = report["runs"]
        self.assertEqual((original["image"], trial["image"]), (ORIGINAL, V20))
        self.assertEqual(original["result"], trial["result"])
        requirements, = report["requirements"]
        self.assertEqual(len(requirements["dates"]), 6)
        self.assertEqual(requirements["confirmed_by_host"], [[], []])
        probe = trial["result"]
        self.assertEqual(probe["local"], probe["host"])
        self.assertEqual(set(probe["host"]["disabled"]), set(requirements["required"]))
        self.assertEqual(len(probe["host"]["unknown"]), 4)
        self.assertEqual(probe["host"]["enabled"], [])

    def test_flag_and_event_traces(self):
        cuts = load("v20-flag-cut.json")
        self.assertEqual(cuts["images"]["v20"], V20)
        self.assertEqual(cuts["answers"]["stock"], cuts["answers"]["v20"])
        saves = load("v20-save-flags.json")
        self.assertEqual(saves["images"].pop("v20"), V20)
        self.assertEqual(saves, load("v19-save-flags.json"))
        events = load("v20-content-paths.json")
        self.assertEqual(events["candidate"], V20)
        self.assertEqual(events, load("v19-content-paths.json") | {"candidate": V20})

    def test_receipt(self):
        receipt = load("proof-receipt-v20.json")
        self.assertEqual((receipt["original"], receipt["candidate"]), (ORIGINAL, V20))
        self.assertTrue(receipt["native_unwind"])
        reports = {}
        for part in (*v17_evidence.PARTS, "interference"):
            name = f"v20-{part}.json"
            raw = (EVIDENCE / name).read_bytes()
            self.assertEqual(sha256(raw).hexdigest(), receipt["evidence"][name])
            reports[part] = json.loads(raw)
        counts = v17_evidence.coverage(reports, "v20")
        self.assertEqual(receipt["coverage"], counts)
        self.assertEqual((counts["searches"], counts["other"]), (36, 15))
        self.assertEqual(counts["block_masks"], 0)
        self.assertEqual(counts["dynamic_controls"], 72)
        self.assertEqual(counts["search_mutations"], 288)
        self.assertEqual(counts["search_obligations"], {"sat": 12, "unsat": 48})
        self.assertEqual(counts["ordered_reads"], {"sat": 18, "unsat": 48})
