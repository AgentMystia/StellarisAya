"""Synthetic CFI regressions independent of the native stack sampler."""
import unittest

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

if __package__:
    from . import frames
else:
    import frames


class FrameContracts(unittest.TestCase):
    def setUp(self):
        self.dis = Cs(CS_ARCH_X86,CS_MODE_64)
        self.dis.detail = True

    def leaf(self, code, rules):
        image = bytes.fromhex(code)
        frame = {"initial_location":0,"address_range":len(image)}
        def state(_frame,pc):
            depth,saved = rules[pc]
            return depth, {16:-8, **saved}
        return frames.walk(self.dis,image,frame,state,(8,{16:-8}),set(),[])

    def test_live_and_just_popped_registers(self):
        # push rbp, push rbx, pop rbx, pop rbp, ret
        two = {6:-16,3:-24}
        prefix = [(8,{}),(16,{6:-16}),(24,two)]
        self.assertEqual(self.leaf("55 53 5b 5d c3",prefix+[(16,two),(8,two)]),5)
        self.assertEqual(self.leaf("55 53 5b 5d c3",prefix+[(16,{6:-16}),(8,{})]),5)
        with self.assertRaises(AssertionError):
            self.leaf("55 53 5b 5d c3",prefix+[(16,{6:-16,3:-16}),(8,two)])

    def test_red_zone_write_after_pop(self):
        # Overwrite the word that would still supply RBX to the unwinder.
        rule = (8,{3:-16})
        with self.assertRaisesRegex(AssertionError,"red zone"):
            self.leaf("53 5b 48894424f8 c3",{0:(8,{}),1:(16,{3:-16}),2:rule,7:rule})

    def test_extra_register_cannot_appear(self):
        with self.assertRaises(AssertionError):
            self.leaf("c3",[(8,{3:-16})])

    def test_return_address_is_part_of_the_contract(self):
        with self.assertRaises(AssertionError):
            self.leaf("c3",[(8,{16:-24})])


if __name__=="__main__":
    unittest.main()
