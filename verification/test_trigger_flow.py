"""Counterexamples for the native trigger input and unwind checks."""
import struct
from types import SimpleNamespace
import unittest

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

if __package__:
    from . import trigger_flow as flow
else:
    import trigger_flow as flow


class Frame(dict):
    lsda_pointer = 0


class TestTriggerFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dis = Cs(CS_ARCH_X86, CS_MODE_64)
        cls.dis.detail = True

    def test_accumulator_checks_cannot_zero_the_upper_half(self):
        for opcode in ("a9", "3d", "f7c0", "81f8"):
            with self.subTest(opcode=opcode):
                # The low word is known. An unknown high half must
                # survive the immediate comparison into MOV RSI,RAX.
                data = bytes.fromhex(opcode+"00040000 4889c6 c3")
                op = flow.decode(self.dis,data,0)
                reads,writes = flow.access(op)
                self.assertTrue(flow.units("eax") <= reads)
                self.assertEqual(writes,{"flags"})
                self.assertIn("rax.3",flow.access(flow.decode(self.dis,data,op.size))[0]-writes)

    def test_filter_checks_address_width_slot_and_continuation(self):
        # Independent fragment with short failure branches, synthetic
        # bounds and multiplier. No game executable is needed here.
        slots = SimpleNamespace(FIRST=4096,LIMIT=8192,FACTOR=12345)
        site,miss = 0x124AE87,120
        code = bytearray()
        def relative(op,target):
            code.extend(bytes.fromhex(op))
            code.extend(struct.pack("<i",target-len(code)-4))
        relative("48 8d 0d",slots.FIRST)
        code.extend(bytes.fromhex("48 89 c2 48 29 ca"))
        cmp_at = len(code)
        code.extend(bytes.fromhex("48 81 fa 38 0f 00 00"))
        code.extend([0x77,miss-len(code)-2])
        code.extend(bytes.fromhex("44 69 c2 39 30 00 00 41 c1 e8 18"))
        table = len(code)
        relative("48 8d 0d",flow.FILTER_TABLE)
        key = len(code)
        code.extend(bytes.fromhex("42 39 14 81"))
        code.extend([0x75,miss-len(code)-2])
        code.extend(bytes.fromhex("48 83 c0 10 4c 89 fe"))
        relative("e9",flow.FILTER_HITS[site])
        flow.verify_filter(self.dis,code,0,site,miss,slots)
        for pos,mask in ((cmp_at,8),(cmp_at+7,8),(table+3,4),(key+1,1),(-1,1)):
            with self.subTest(position=pos):
                altered = code.copy()
                altered[pos] ^= mask
                with self.assertRaises(ValueError):
                    flow.verify_filter(self.dis,altered,0,site,miss,slots)

    def test_jumps_into_helper_are_checked(self):
        # Direct helper returns an independent constant. Redirect it to read
        # the volatile RCX before defining it, keeping the same call site.
        call = "e801000000 c3 "
        ok = flow.trace(self.dis,bytes.fromhex(call+"31c0 c3"),{0},set())
        self.assertEqual(ok["entries"],2)
        with self.assertRaisesRegex(ValueError,"input observed"):
            flow.trace(self.dis,bytes.fromhex(call+"89c8 c3"),{0},set())

    def test_boolean_return_needs_a_fresh_low_byte(self):
        flow.trace(self.dis,bytes.fromhex("b001 c3"),{0},set())
        with self.assertRaisesRegex(ValueError,"return depends"):
            flow.trace(self.dis,bytes.fromhex("b401 c3"),{0},set())

    def test_entry_flags_are_not_parameters(self):
        with self.assertRaisesRegex(ValueError,"input observed"):
            flow.trace(self.dis,bytes.fromhex("7402 b001 c3"),{0},set())

    def test_reject_read_of_padding(self):
        flow.check_padding(self.dis,bytes.fromhex("4883c408 c3"),0)
        with self.assertRaisesRegex(ValueError,"stack word exposed"):
            flow.check_padding(self.dis,bytes.fromhex("488b0424 4883c408 c3"),0)

        with self.assertRaisesRegex(ValueError,"call target"):
            flow.check_padding(self.dis,bytes.fromhex("ff1424 4883c408 c3"),0)

    def test_saved_register_is_not_an_input(self):
        flow.local_frame(self.dis,bytes.fromhex("53 31db 89d8 5b c3"),0)
        with self.assertRaisesRegex(ValueError,"saved input observed"):
            flow.local_frame(self.dis,bytes.fromhex("53 89d8 5b c3"),0)
        with self.assertRaisesRegex(ValueError,"write before saving"):
            flow.local_frame(self.dis,bytes.fromhex("31db c3"),0)

    def test_saved_stack_word_and_return_address(self):
        for code in ("53 488b0424 5b c3","488b0424 c3"):
            with self.assertRaisesRegex(ValueError,"saved word accessed"):
                flow.local_frame(self.dis,bytes.fromhex(code),0)
        with self.assertRaisesRegex(ValueError,"restore mismatch"):
            flow.local_frame(self.dis,bytes.fromhex("53 5d c3"),0)

    def test_partial_boolean_after_call(self):
        # Aligned call. The callee may preserve arbitrary high bits of EDX.
        call = "53 e800000000 "
        finish = "89d1 89c8 5b c3"
        flow.local_frame(self.dis,bytes.fromhex(call+"b201 "+finish),0)
        with self.assertRaisesRegex(ValueError,"dirty boolean return"):
            flow.local_frame(self.dis,bytes.fromhex(call+finish),0)
        # Widen the consumer from CL to ECX and the high bits escape.
        with self.assertRaisesRegex(ValueError,"input observed"):
            flow.local_frame(self.dis,bytes.fromhex(call+"b201 89d1 85c9 5b c3"),0)

    def test_exception_table(self):
        frame = Frame(initial_location=32,address_range=32)
        data = bytes.fromhex("ffff01 04 00 06 08 00")
        self.assertEqual(flow.landing(data,frame,37),40)
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            flow.landing(data,frame,38)
        with self.assertRaisesRegex(ValueError,"catch or filter"):
            flow.landing(data[:-1]+b"\x01",frame,37)
        with self.assertRaisesRegex(ValueError,"truncated"):
            flow.landing(data[:-1]+b"\x80",frame,37)

    def test_unknown_indirect_call(self):
        with self.assertRaisesRegex(ValueError,"unknown transfer"):
            flow.trace(self.dis,bytes.fromhex("ff16 c3"),{0},set())


if __name__=="__main__":
    unittest.main()
