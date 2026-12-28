"""Keep the public function map and examples tied to the verified executable."""
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from benchmarks import band_trig
from patcher import motion_local
from . import motion_work, v30d_diff


ROOT = Path(__file__).resolve().parents[1]
STOCK = Path(os.environ.get("GAME", ROOT.parents[1] / "bootstrap/stellaris"))
DOCS = (ROOT / "docs/v30d-diff.md", ROOT / "docs/v30d-diff.zh-CN.md")


class PublicDiff(TestCase):
    def test_reject_partial_instructions(self):
        self.assertEqual(v30d_diff.disassemble(b"\x90\xc3", 0, 2), ["0x0  nop\n", "0x1  ret\n"])
        with self.assertRaisesRegex(ValueError, "incomplete disassembly"):
            v30d_diff.disassemble(b"\x90\x0f", 0, 2)

    def test_reject_wrong_inputs(self):
        with self.assertRaisesRegex(ValueError, "unknown interval"):
            v30d_diff.compare(b"", b"", site="root_e")
        with self.assertRaisesRegex(ValueError, "verified v30d"):
            v30d_diff.compare(b"", b"", summary=True)

    def test_published_ranges(self):
        changed = json.loads((ROOT / "evidence/v30d/proof.json").read_bytes())["changed"]
        intervals = list(v30d_diff.intervals())
        self.assertEqual(len(intervals), 6)
        self.assertEqual(sum(stop-start for _, _, start, stop in intervals), 437)
        self.assertEqual(sum(changed.values()), 341)
        for doc in DOCS:
            text = doc.read_text()
            for name, entry, start, stop in intervals:
                with self.subTest(doc=doc.name, site=name):
                    self.assertIn(f"region_{entry:x}", text)
                    self.assertIn(f"`{name}` | `[{start:#x}, {stop:#x})` | {changed[name]}/{stop-start} |", text)

    def test_worked_example(self):
        self.assertEqual(band_trig.quarter(157080), 100453)
        n = band_trig.pair(0, 0)
        self.assertEqual((n, n >> 1, (21*n >> 22)+49933), (10090805209, 5045402604, 100455))
        self.assertEqual(motion_work.counts(n), (20, 2))


@skipUnless(STOCK.is_file(), "local 27144646 input required")
class LocalDiff(TestCase):
    def test_two_images(self):
        stock = STOCK.read_bytes()
        with TemporaryDirectory() as tmp:
            trial, _ = motion_local.assemble(stock, Path(tmp))
        full = v30d_diff.compare(stock, trial)
        self.assertEqual(full.count("--- stock/"), 6)
        summary = v30d_diff.compare(stock, trial, summary=True)
        self.assertEqual(len(summary.splitlines()), 6)
        self.assertIn("region_34920b0/wave  [0x34920d8, 0x3492137)  87/95 bytes changed", summary)
        seed = v30d_diff.compare(stock, trial, site="root_d_seed")
        self.assertEqual(seed.count("--- stock/"), 1)
        self.assertIn(seed, full)
        wave = v30d_diff.compare(stock, trial, site="wave")
        for doc in DOCS:
            text = doc.read_text()
            self.assertIn(seed, text)
            excerpt = re.search(r"~~~diff\n(-0x34920d8 .*?)\n~~~", text, re.S)
            self.assertIsNotNone(excerpt)
            before, after = excerpt[1].split("\n+", 1)
            self.assertIn(before + "\n", wave)
            self.assertIn("+" + after + "\n", wave)
        with self.assertRaisesRegex(ValueError, "27144646"):
            v30d_diff.compare(trial, trial, site="wave")
