"""Wave metadata evidence and deliberately malformed local transfers."""
import json
from struct import pack_into
from unittest import TestCase

from . import trig_compatibility as check, trig_wave as w


class Compatibility(TestCase):
    def test_archived_positions(self):
        evidence = json.loads(check.PROOF.read_bytes())
        self.assertEqual(evidence["images"], check.EXPECTED)
        self.assertEqual(evidence["block"], check.proof.BLOCK)
        self.assertEqual(evidence["previous"], w.sha_file(check.previous.PROOF))
        self.assertEqual(set(evidence["results"]), set(check.ROLES))
        for key, row in evidence["results"].items():
            self.assertEqual(row["callers"], [hex(x) for x in check.CALLS])
            self.assertEqual(row["unwind"]["signal_positions"], 604)
            self.assertEqual(row["unwind"]["index_entries"], 147531+(key != "stock"))
            self.assertEqual(row["unwind"]["slots"], {"ra": -8, "rbx": -24, "r14": -16})
            self.assertEqual(row["projection"]["references"]["actual_rip_operands"], 0)
            self.assertEqual(row["projection"]["direct"]["rel32"], 0)
            self.assertEqual(list(row["overlay"]["direct"].values()),
                             [hex(w.SECOND), hex(w.FOURTH), hex(w.EXIT)])

    def test_overlapping_and_misaligned_transfers(self):
        # A synthetic body exercises the overlay's independent checks. The
        # instruction allowlist and the signed arithmetic have separate tests.
        local = bytearray([0x90])*(w.END-w.ENTRY)
        def jump(at, to):
            pack_into("<Bi", local, at-w.ENTRY, 0xe9, to-at-5)
        jump(w.START, w.SECOND)
        jump(w.START+8, w.FOURTH)
        jump(w.STOP-5, w.EXIT)
        self.assertEqual(len(check.overlay(bytes(local), [])["direct"]), 3)
        with self.assertRaisesRegex(ValueError, "helper overlap"):
            check.overlay(bytes(local), [(w.END-1, w.END+3)])
        jump(w.START, w.START+1)
        with self.assertRaisesRegex(ValueError, "misaligned or external"):
            check.overlay(bytes(local), [])
        jump(w.START, w.SECOND)
        # A rel32 sequence inside MOVABS does not appear as a decoded jump.
        pc, target = w.START+20, 0x1c2ba0a
        pack_into("<BBQ", local, pc-w.ENTRY, 0x48, 0xb8, 0)
        jump(pc+2, target)
        with self.assertRaisesRegex(ValueError, "overlapping rel32"):
            check.overlay(bytes(local), [(target, target+6)])
