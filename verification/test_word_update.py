"""Run with python3 -B -m unittest verification.test_word_update."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
from struct import pack_into, unpack_from
from tempfile import TemporaryDirectory
import unittest

from benchmarks import word_update as bench
from . import word_update as update


class WordUpdate(unittest.TestCase):
    def test_identities(self):
        results = update.proof()
        self.assertEqual(Counter(results.values()), {"sat": 2, "unsat": 5})
        self.assertEqual(results["wrong rotation"], "sat")
        self.assertEqual(results["wrong displacement"], "sat")

    def test_original_parent_examples(self):
        # Observed pairs of output words from the original function.
        # The residual high bytes survive even if the new count is zero.
        checks = [(0, 4, 0x9e0b5e49, 0x04030200), (1, 3, 0xceb95ba3, 0xa1ad2500),
                  (2, 2, 0x56ddf912, 0xf0861b00), (3, 1, 0x9d5503a6, 0x34e3dd00),
                  (3, 2, 0x9d5503a6, 0x0234e301), (3, 5, 0xa2e71df6, 0x34e3dd00),
                  (0, 3, 0x12345678, 0x03020103), (0, 7, 0x9e0b5e49, 0x07060503),
                  (0, 8, 0x489ae632, 0x04030200), (2, 6, 0x582f2d90, 0xf0861b00),
                  (2, 7, 0x582f2d90, 0x07f08601)]
        for used, n, value, packed in checks:
            memory = bytearray(264)
            pack_into("<II", memory, 32, 0x12345678, 0x04030200 | used)
            memory[256:264] = bytes(range(1, 9))
            result, events = update.model(memory, 32, 36, 256, n)
            self.assertEqual(unpack_from("<II", result, 32), (value, packed))
            self.assertEqual(sum(x[2] for x in events[2:-2]), n)
            self.assertEqual([x[1]-update.HEAP for x in events[-2:]], [32, 36])

    def test_work_and_balance(self):
        for pos in zip(*bench.ORDERS, strict=True):
            self.assertEqual(Counter(pos), dict(O=2, R=2, A=2, B=2))
        for idx in range(0, 8, 2):
            self.assertEqual(bench.tasks(idx), bench.tasks(idx+1)[::-1])
        for n in range(4):
            self.assertEqual(bench.work(str(n))[2], 0)
        for k in range(1, 4):
            calls, size, words = bench.work(f"buffer{k}")
            self.assertEqual((size, words), (64*calls, 15*calls))

    def test_candidate_bytes(self):
        source = bench.HERE.parents[2]/"bootstrap/stellaris"
        if not source.exists():
            self.skipTest("Original Linux build needed to verify the parent image")
        raw = source.read_bytes()
        evidence = json.loads((bench.HERE/"word_update.json").read_bytes())
        location = bench.HERE.parents[1]/"build/aya-mutation-proof"
        location.mkdir(mode=0o700, parents=True, exist_ok=True)
        for k in "ORAB":
            with TemporaryDirectory(dir=location) as tmp:
                image, _ = update.inplace.replace(raw, update.assemble(Path(tmp), k))
            self.assertEqual(update.digest(image), evidence["proof"]["variants"][k]["image"])
            self.assertEqual(update.digest(image[update.START:update.END]), evidence["files"][k+".parent"])
            if k == "R":
                result = update.verify(raw, image, combined=False)
                self.assertEqual(result["parent"], evidence["proof"]["parent"])
                self.assertEqual(set(result["negative"]), {"rotation", "constant", "stride"})
                changed = bytearray(image)
                changed[update.LOOP+8] ^= 1
                with self.assertRaises(ValueError):
                    update.body(changed, k)

    def test_all_rounds(self):
        runs = json.loads((bench.HERE/"word_update.json").read_bytes())
        proof = runs["proof"]
        self.assertEqual(proof["proof"], update.proof())
        self.assertEqual([proof["variants"][k]["loop"] for k in "ORAB"], [13, 11, 12, 10])
        self.assertEqual(proof["parent"]["counts"]["fault"], 148)
        self.assertEqual(proof["parent"]["counts"]["publication"], 96)
        self.assertEqual(proof["parent"]["counts"]["alias"], 180)
        self.assertEqual({k: v["changed"] for k, v in proof["negative"].items()},
                         {"rotation": 4, "constant": 4, "stride": 4})
        for k in "ORAB":
            self.assertEqual(proof["variants"][k]["iteration"], {"done": 128, "again": 128})
        self.assertEqual(len(bench.summary(runs)), 30)
        directions = Counter(r["R"]["direction"] for r in bench.summary(runs).values())
        self.assertEqual(directions, {"faster": 24, "mixed": 6})
        missing = deepcopy(runs)
        missing["records"].pop()
        with self.assertRaisesRegex(ValueError, "task set"):
            bench.summary(missing)
        swapped = deepcopy(runs)
        swapped["records"][:2] = swapped["records"][1::-1]
        with self.assertRaisesRegex(ValueError, "process order"):
            bench.summary(swapped)
