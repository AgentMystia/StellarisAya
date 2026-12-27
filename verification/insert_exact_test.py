"""Run explicitly with python3 -B -m unittest verification.insert_exact_test."""
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from . import insert_events, insert_exact


class InsertTests(unittest.TestCase):
    def test_all_address_bits(self):
        proof = insert_exact.proof()
        self.assertEqual(Counter(proof.values()), {"sat": 3, "unsat": 3})
        self.assertEqual(proof["fold_32"], "unsat")
        self.assertEqual(proof["return_pointer"], "unsat")

    def test_assembled_sizes_and_relocations(self):
        with TemporaryDirectory() as base:
            # Zero-filled non-executable fixture, used only for placement.
            data = insert_exact.apply(Path(base)/"insert", bytes(0xa38400))
        spans = 0
        for name, (_, start, end, hit, _) in insert_exact.SITES.items():
            raw = data[start:end]
            self.assertEqual(raw, insert_exact.PATCH[name])
            op, = insert_exact.DIS.disasm(raw, start)
            self.assertEqual(op.size, end-start)
            if name == "insert_key":
                self.assertEqual(op.mnemonic, "je")
                self.assertEqual(op.operands[0].imm, hit)
            else:
                self.assertEqual(op.mnemonic, "lea")
                self.assertEqual(op.disp_size, 4)
                self.assertEqual(op.disp, -32 if name == "insert_link" else -16)
            spans += len(raw)
        self.assertEqual(spans, 30)
        self.assertEqual(len(data), 0xa38400)

    def test_return_pointer_only_on_the_equal_edge(self):
        # Reallocation and general insertion can land on the very LEA that
        # is redundant in the tail. Do not filter those visits away.
        for previous in (0xa2b2bf, 0xa2b345, 0xa2b36f, 0xa2b394):
            pcs = [previous, 0xa2b396, 0xa2b39a]
            self.assertEqual(insert_events.expected_pcs(pcs), pcs)
        self.assertEqual(insert_events.expected_pcs([0xa2b2e5, 0xa2b396, 0xa2b39a]),
                         [0xa2b2e5, 0xa2b39a])

    def test_non_tail_paths_keep_their_calls(self):
        for mode in ("copy", "merge", "scaled", "link"):
            cases = insert_events.cases(mode)
            self.assertIn("publish", cases)
            self.assertIn("interior", cases)
            self.assertEqual("red_zone" in cases, mode != "link")
        trace = [0xa2b2e5, 0xa2b2eb, 0xa2b4a4, 0xa2b4a8, 0xa2b4ac,
                 0xa382e5, 0xa382e9, 0xa382ed, 0xa2b6dd, 0xa2b6e1, 0xa2b6e5]
        self.assertEqual(insert_events.expected_pcs(trace),
                         [0xa2b2e5, 0xa2b2eb, 0xa2b4a4, 0xa2b4ac,
                          0xa382e5, 0xa382ed, 0xa2b6dd, 0xa2b6e5])
