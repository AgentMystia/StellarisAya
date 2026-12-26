"""Local negative controls for dispatch, construction and early profile sampling."""
import json
from pathlib import Path
import struct
import sys
import unittest

if __package__:
    from . import residual_cases as r
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import residual_cases as r


class Rarity(unittest.TestCase):
    def test_unaccounted_derivation_and_effect(self):
        refs = {r.VT-8:r.BASE, r.VT+0x30:r.BASE, r.NULL+16:r.BASE,
                r.NV-8:r.NULL, r.NV+0x30:r.NULL,
                r.VT+16:0x118E730, r.NV+16:0xA34FE0}
        r.incoming(refs)
        for changed in ({0x500:r.BASE},{0x500:r.NULL},{r.NULL+16:0},
                        {r.VT-8:r.NULL},{r.VT+16:0x118E731},{r.NV+16:0x118E730}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                r.incoming(refs|changed)

    def test_subobject(self):
        # A replacement can keep both LEAs while publishing the secondary
        # pointer at the wrong address, or install a different primary vptr.
        raw = (b"\x48\x8d\x05"+struct.pack("<i",0x200-7)+b"\x48\x89\x03"+
               b"\x48\x8d\x05"+struct.pack("<i",0x238-17)+b"\x48\x89\x43\x78")
        self.assertEqual(r.install(raw,0,0x200),len(raw))
        for index in (3,8,13,20):
            with self.subTest(index=index), self.assertRaises(ValueError):
                faulty = bytearray(raw)
                faulty[index] ^= 8
                r.install(bytes(faulty),0,0x200)

    def test_alternate_predecessor(self):
        # Two paths join. Both must pass through the installation at PC 3.
        def verify(raw):
            data = bytes.fromhex(raw)
            code,_ = r.fc.routine(data,0,len(data))
            r.dominates(code,{4:{3}})
        verify("74 01 90 90 c3")
        with self.assertRaisesRegex(ValueError,"bypass"):
            verify("74 02 90 90 c3")
        with self.assertRaisesRegex(ValueError,"missing normal path"):
            verify("eb fe 90 90 c3")
        with self.assertRaises(ValueError):
            verify("ff e0 90 90 c3")

    def test_wrapper_prefix(self):
        def run(raw):
            data = bytes.fromhex(raw)
            return r.private_prefix(data,0,len(data))
        self.assertEqual(run("53 48 89 04 24"),8)
        for bad in ("53 48 89 44 24 01",   # partial overlap with return address
                    "53 48 89 07",         # visible object write
                    "53 48 8b 07",         # extra sample
                    "53 48 89 fc",         # stack replaced
                    "53 e8 00000000",      # callback before sample
                    "53 64 48 89 04 24"):  # segment-relative store
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                run(bad)

    def test_record(self):
        directory = "evidence" if __package__ else "results"
        path = Path(__file__).resolve().parents[1]/directory/"residual-cases.json"
        result = json.loads(path.read_text())
        self.assertEqual(result["insert_calls"],list(map(hex,r.SITES)))
        self.assertEqual(result["primary_slots"],{"0x4561b00":"0x118e730","0x44f3280":"0xa34fe0"})
        self.assertEqual(len(set(result["images"])),2)
        self.assertEqual(len(result["rarity_calls"]),30)
        self.assertEqual(len(set(result["profile"]["early"].values())),3)


if __name__=="__main__":
    unittest.main()
