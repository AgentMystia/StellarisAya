"""Self-contained regression tests for the linked scalar loop verifier."""
import unittest

from . import scan_refinement as scans


SPEC = scans.Inputs("rsi", "rax", "rcx", "edx", 4, 1)


def code(hex_string):
    raw = bytes.fromhex(hex_string)
    return scans.instructions(raw, 0, len(raw))


def four_way():
    """A synthetic four-way machine in the verifier's register notation."""
    return [
        ("test",), ("jne", 19), ("cmp", "l", 16), ("jb", 19), ("sub", "l", 16),
        ("read", 0), ("je", 31), ("read", 4), ("je", 29),
        ("read", 8), ("je", 27), ("read", 12), ("je", 25),
        ("add", "p", 16), ("cmp", "p", "l"), ("jbe", 5),
        ("lea", "l", 16), ("cmp", "l", "p"), ("je", "miss"),
        ("read", 0), ("je", "hit"), ("add", "p", 4), ("cmp", "l", "p"),
        ("jne", 19), ("jmp", "miss"),
        ("lea", "p", 12), ("jmp", 31), ("lea", "p", 8), ("jmp", 31),
        ("lea", "p", 4), ("jmp", 31), ("lea", "l", 16), ("jmp", "hit"),
    ]


class ScanRefinement(unittest.TestCase):
    def test_arbitrary_cursor_needs_full_guard(self):
        valid = four_way()
        self.assertEqual(scans.prove(valid, SPEC, arbitrary=True), 6)
        valid[:2] = [("nop",), ("nop",)]
        self.assertEqual(scans.prove(valid, SPEC, arbitrary=False), 6)
        with self.assertRaisesRegex(ValueError, "invalid step"):
            scans.prove(valid, SPEC, arbitrary=True)

    def test_reads_flags_and_progress(self):
        for pc, change in (
            (1, ("je", 19)),               # inverted guard
            (2, ("cmp", "l", 12)),         # permits an incomplete block
            (6, ("je", 7)),                # first hit reads again
            (7, ("read", 8)),              # wrong displacement
            (13, ("add", "p", 12)),        # revisit a key
            (18, ("je", "hit")),           # swapped exit
            (21, ("add", "p", 8)),         # wrong tail stride
            (23, ("jne", 23)),             # silent internal cycle
            (29, ("lea", "p", 8)),         # wrong first hit index
            (31, ("add", "l", 16)),        # same limit, different flags
        ):
            with self.subTest(pc=pc), self.assertRaises(ValueError):
                modified = four_way()
                modified[pc] = change
                scans.prove(modified, SPEC, arbitrary=True)

    def test_actual_operand_widths(self):
        self.assertEqual(scans.decode(code("4885c0 391406"), SPEC, 6, 10)[0], ("test",))
        for bad in ("4085c0 391406",         # test eax, eax
                    "4885c9 391406",         # wrong input register
                    "4885c0 67391406",       # address size 32
                    "4885c0 66391406",       # narrow read
                    "4885c0 391c06",         # wrong key
                    "4885c0 391446",         # wrong scale
                    "4885c0 893406"):        # store
            with self.subTest(code=bad), self.assertRaises(ValueError):
                scans.decode(code(bad), SPEC, len(bytes.fromhex(bad)), 30)

    def test_caller_demand_tracks_upper_half_and_partial_writes(self):
        # mov ecx, [rdi]; test ecx, ecx; jle exit; shl rcx, 2; xor eax, eax
        prefix = "8b0f 85c9 7e07 48c1e102 31c0"
        def verify(text):
            seq = code(text + " 90 c3")
            pc = seq[-2].address
            return scans.entry(seq, {pc: (SPEC, pc + 1, pc + 1, pc + 2)}, pc)[1]
        self.assertEqual(verify(prefix)["u32"], ["0x0"])
        for broken in (prefix.replace("8b0f", "668b0f"),
                       prefix.replace("85c9", "85c9 fec1"),
                       prefix.replace("7e07", "7607"),
                       prefix.replace("48c1", "40c1"),
                       prefix.replace("31c0", "6631c0")):
            with self.subTest(code=broken), self.assertRaises(ValueError):
                verify(broken)
