"""Unittest checks for the linked linear tangent, including actual Linux #DE."""
from hashlib import sha256
import json
from math import isqrt
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from benchmarks import compact_roots as bench
from patcher import ORIGINAL, V22P, inplace
from . import blocks, linear_roots as linear, mutation_refinement_roots as roots, tangent_faults


MEASURED = {
    "root_a": "550560ed5156413a8ccf3c58e62a58da93e71b133599762c13cfdeb3f5a81b9c",
    "root_b": "bf484d09ceda1752147926f6d11f052493a45ba8e46e7d4c86a3b236a581f66a",
    "root_c": "3dbbf88f8f3d3da42ce32928d81077c69a010fb3a5054cb997dbd9253a575d03",
}


class LinearTests(unittest.TestCase):
    def test_both_tangencies_and_boundaries(self):
        for n in range(2, linear.D+1):
            self.assertTrue(isqrt(n) <= linear.seed(n) <= n//2)
        for n in (4, (linear.D//2)**2):
            self.assertEqual(linear.seed(n), isqrt(n))
        for n in (roots.SIGN, roots.SIGN+1, roots.MASK):
            self.assertEqual(linear.seed(n), n//2)

    def test_assembly_and_native_comparison(self):
        folder = bench.REPO/"build/aya-mutation-proof"
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        with TemporaryDirectory(dir=folder) as tmp:
            output = Path(tmp)
            with patch.dict(inplace.GROUPS, linear=("linear_roots.S", inplace.ROOTS)):
                chunks = inplace.compile_blocks(output, ["linear"])
            self.assertEqual({key: sha256(data).hexdigest() for key, (_, data) in chunks.items()},
                             MEASURED)
            if not bench.SOURCE["stock"].exists():
                self.skipTest("Stock executable required for the original-machine comparison")
            raw = bench.SOURCE["stock"].read_bytes()
            self.assertEqual(sha256(raw).hexdigest(), ORIGINAL)
            candidate, _ = inplace.replace(raw, chunks)
            result = linear.verify(raw, candidate)
            self.assertEqual(result["proof"]["maximum_positive_divisions"], 21)
            self.assertEqual(len(result["negative"]), 9)
            for name in MEASURED:
                self.assertEqual(result["negative"][name+"/flags"], ["eflags"])
                self.assertIn("rip", result["negative"][name+"/round"])
                self.assertIn("rsi", result["negative"][name+"/lower"])
            if bench.SOURCE["v22p"].exists():
                base = bench.SOURCE["v22p"].read_bytes()
                self.assertEqual(sha256(base).hexdigest(), V22P)
                data, _ = inplace.replace(base, chunks)
                evidence = json.loads(Path(__file__).with_name("tangent_evidence.json").read_bytes())
                self.assertEqual(sha256(data).hexdigest(), evidence[2]["images"]["linear"]["image"])
            trial = output/"linear"
            trial.write_bytes(candidate)
            check = tangent_faults.audit(output, {"stock": bench.SOURCE["stock"], "linear": trial})
            self.assertEqual(check["contexts"]["stock"], check["contexts"]["linear"])
            self.assertEqual(check["contexts"]["linear"]["count"], 342)

    @unittest.skipUnless(bench.SOURCE["stock"].exists() and
                         (bench.LAB/"candidates/v8/stellaris").exists() and
                         (bench.LAB/"live/yearV8Inputs/sim.tsv.inputs").exists(),
                         "Local historical norm samples are needed")
    def test_exact_division_counts(self):
        raw = bench.SOURCE["stock"].read_bytes()
        norm, _ = bench.history(raw)
        rows = bench.datasets(norm)
        extra = {a+b for a in [roots.ROOT_LIMIT, 1 << 20, linear.D, 100000**2] for b in range(-4, 5)}
        values = sorted({n for seq, _ in rows.values() for n in seq} | extra | set(tangent_faults.witnesses()))
        self.assertEqual(len(values), 1929)
        with TemporaryDirectory(dir=bench.REPO/"build/aya-mutation-proof") as tmp:
            with patch.dict(inplace.GROUPS, linear=("linear_roots.S", inplace.ROOTS)):
                chunks = inplace.compile_blocks(Path(tmp), ["linear"])
            candidate, _ = inplace.replace(raw, chunks)
        for name, (reg, _, _, wide, *_) in roots.LOOPS.items():
            rng = Random(bench.SEED)
            a = roots.Run(raw, name)
            b = roots.Run(candidate, name, iteration_pc=wide+5)
            measured = {}
            for n in values:
                state = blocks.registers(rng) | {reg: n}
                state["eflags"] |= rng.getrandbits(16) & (roots.STATUS | 0x400)
                self.assertEqual(a.run(state), b.run(state), (name, n))
                self.assertEqual(a.iterations, bench.calculate(n, "stock")[1])
                self.assertLessEqual(b.iterations, a.iterations)
                count = a.iterations
                if 2 <= n < roots.SIGN:
                    y, count = linear.seed(n), 1
                    while y > isqrt(n):
                        y = (y+n//y)//2
                        count += 1
                    self.assertEqual(y, isqrt(n))
                    self.assertLessEqual(count, 21)
                self.assertEqual(b.iterations, count, (name, n))
                measured[n] = count
            self.assertEqual(sum(measured[n] for n in norm), 3318)
