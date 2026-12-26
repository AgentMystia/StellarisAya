"""Small synthetic instruction streams exercise the verifier independently."""
import unittest

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

if __package__:
    from . import contracts, effects, search
else:
    import contracts
    import effects
    import search


class ScratchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dis = Cs(CS_ARCH_X86, CS_MODE_64)
        cls.dis.detail = True

    def walk(self, dirty, instructions):
        return contracts.inspect(self.dis, bytes.fromhex(instructions), 0, dirty, "fixture")

    def test_high_byte(self):
        # mov al,0 writes neither AH nor bits 16..63.
        with self.assertRaisesRegex(AssertionError, "rax.1"):
            self.walk("rax", "b000 0fb6c4 c3")
        self.walk("rax", "b400 0fb6c4 c3")

    def test_low_byte_then_reuse(self):
        # r8b is redefined before testing bit 0, as in the native merge loop.
        self.walk("r8", "41b001 4180e001 c3")
        with self.assertRaisesRegex(AssertionError, "r8.1"):
            self.walk("r8", "41b001 4489c0 c3")

    def test_partial_callee_saved_write(self):
        with self.assertRaisesRegex(AssertionError, "rbp"):
            self.walk("rbp", "66bd0000 c3")
        self.walk("rbp", "bd00000000 c3")

    def test_no_false_kill_on_conditional_move(self):
        with self.assertRaisesRegex(AssertionError, "rax"):
            self.walk("rax", "85db 0f44c3 c3")

    def test_alignment_nop_does_not_read_pointer(self):
        self.walk("rax", "0f1f0400 31c0 c3")
        with self.assertRaisesRegex(AssertionError, "rax"):
            self.walk("rax", "8b0400 c3")

    def test_partial_vector_write(self):
        # MOVHLPS xmm1,xmm0 followed by MOVD eax,xmm1 reads fresh data.
        self.walk("xmm1", "0f12c8 660f7ec8 c3")
        # MOVHLPS xmm2,xmm1 would instead consume the preserved half.
        with self.assertRaisesRegex(AssertionError, "xmm1"):
            self.walk("xmm1", "0f12c8 0f12d1 c3")
        with self.assertRaisesRegex(AssertionError, "xmm0"):
            self.walk("xmm0", "0f12c8 c3")

    def test_unexpected_memory_effect(self):
        def inspect(hex_bytes):
            ins, = self.dis.disasm(bytes.fromhex(hex_bytes),0)
            return effects.store(ins)
        self.assertIsNone(inspect("0f10040f"))  # MOVUPS load
        store = inspect("0f11040f")              # MOVUPS store
        self.assertEqual(store, (16,"rdi + rcx"))
        with self.assertRaisesRegex(ValueError, "unexpected writes"):
            effects.verify("combine",[store])
        with self.assertRaisesRegex(ValueError, "unclassified"):
            inspect("f3aa")  # REP STOSB

    def test_duplicate_store_is_not_a_set(self):
        expected = effects.STORES["visibility"]
        self.assertEqual(effects.verify("visibility",expected),1)
        with self.assertRaisesRegex(ValueError, "unexpected writes"):
            effects.verify("visibility",expected*2)

    def test_intersection_at_join(self):
        # mov ecx,[rdi], test ecx,ecx, jle exit, shl rcx,2, xor eax,eax
        code = bytes.fromhex("8b0f 85c9 7e07 48c1e102 31c0 90 c3")
        loop = search.Loop("rsi","rax","rcx","edx","",4,13,13)
        def check(data):
            return search.verify_entry(self.dis.disasm(data,0),12,loop)
        check(code)
        # Accepting zero length, skipping the clear or entering the loop via
        # a second edge that bypasses the clear must invalidate the proof.
        for data in (code.replace(b"\x7e",b"\x7c"),
                     code.replace(b"\x31\xc0",b"\x90\x90"),
                     code[:4]+b"\x7e\x06"+code[6:]):
            with self.assertRaises(search.InvalidSearch):
                check(data)


if __name__ == "__main__":
    unittest.main()
