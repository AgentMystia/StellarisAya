from collections import Counter
from itertools import product
import json
from pathlib import Path
from unittest import TestCase

from . import page_lifetime as pg


class TestPageLifetime(TestCase):
    def setUp(self):
        self.data = json.loads((pg.PLAN.parents[1]/"evidence/page-lifetime.json").read_bytes())

    def test_inputs(self):
        d = self.data
        self.assertEqual((d["A"]["elf"], d["J"]["elf"], d["M"]["elf"]), (pg.ORIGINAL, pg.PRODUCT, pg.PARENT))
        for p in [pg.PLAN, pg.DRIVER, Path(pg.__file__), Path(pg.native.__file__), pg.native.BASE_SOURCE]:
            self.assertEqual(pg.build.digest(p.read_bytes()), d["files"][p.name])
        for name in ["runner", "output"]:
            self.assertEqual(d["A"][name], d["M"][name])
            self.assertNotEqual(d["A"][name], d["J"][name])
        self.assertEqual(d["fallback"]["first"], "0x2d7f290")
        self.assertEqual(d["fallback"]["stop"], "0x2d7f320")

    def test_schedule(self):
        d = self.data
        self.assertEqual(d["cases"], len(pg.LENGTHS)*len(pg.OFFSETS))
        hist = {"steady": Counter(), "revoked": Counter()}
        for n, off in product(pg.LENGTHS, pg.OFFSETS):
            label = "steady" if off > 4092 else "revoked"
            signed = int.from_bytes(bytes([n % 256]), "little", signed=True)
            target = "original" if label == "steady" or signed > 1 else (
                "block" if (off+17) & 4080 else "tail")
            self.assertEqual(pg.schedule(n, off), target)
            hist[label][target] += 1
        self.assertEqual(hist, d["results"])
        self.assertEqual(hist["steady"], {"original": 1034})
        self.assertEqual(hist["revoked"], {"original": 1512, "tail": 530, "block": 1060})
        self.assertEqual(d["simulated_pairs"], 88)

    def test_distinct_exception_contexts(self):
        block, tail = (self.data["first"][k] for k in ["block", "tail"])
        self.assertEqual(block["count"], tail["count"])
        self.assertEqual(block["count"], 128)
        self.assertEqual(block["fields"]["rip"], ["0x2d7f2f0", "0x3829c16"])
        self.assertEqual(block["fields"]["rcx"], ["0x80", "0x77"])
        self.assertEqual(block["fields"]["rdx"], ["0x6111000", "0x6111011"])
        self.assertEqual(block["status"], ["0x10", "0x4"])
        self.assertEqual(tail["fields"], {"rip": ["0x2d7f2f0", "0x3829d57"]})
        self.assertEqual(tail["status"], ["0x10", "0x10"])
        for r in [block, tail]:
            self.assertEqual(int(r["address"], 16), pg.START+r["offset"]+2)
