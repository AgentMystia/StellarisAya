"""Synthetic checks of reference publication and the catch-all LSDA decoder."""
from pathlib import Path
import struct
import sys
import unittest

if __package__:
    from . import retain_flow as flow
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import retain_flow as flow


def uleb(value):
    if value<128:
        return bytes([value])
    return bytes([128+value%128])+uleb(value>>7)


def fixture(*rows):
    calls = b"".join(uleb(field) for row in rows for field in row)
    tail = b"\x01"+uleb(len(calls))+calls+b"\x01\x00"+bytes(4)
    return b"\xff\x9b"+uleb(len(tail))+tail


class RetainFlow(unittest.TestCase):
    def test_cleanup_and_catch_all(self):
        data = fixture((0,128,0,0),(129,4,250,0),(133,11,160,1))
        self.assertEqual(flow.actions(data,0,256),[(0,128,0,0),(129,133,250,0),(133,144,160,1)])
        for broken in (data[:-1],data[:-1]+b"\x01",b"\xff\xff"+data[2:]):
            with self.assertRaisesRegex(ValueError,"encoding|catch-all|header"):
                flow.actions(broken,0,256)

    def test_invalid_ranges(self):
        for row in ((39,2,0,0),(40,0,0,0),(40,4,0,1),(40,4,56,2),(40,4,128,0),(127,2,0,0)):
            with self.subTest(row=row),self.assertRaisesRegex(ValueError,"invalid retain call range"):
                flow.actions(fixture((16,24,100,0),row),0,128)

    def test_identity_address(self):
        # EDX truncation must not accept a low-address collision.
        pc,target = 5,114
        data = bytes(pc)+bytes.fromhex("48 8d 15")+struct.pack("<i",target-pc-7)
        self.assertEqual(flow.address(data,pc,"rdx",target),len(data))
        with self.assertRaisesRegex(ValueError,"address point"):
            flow.address(data,pc,"rdx",target+(1<<32))
        with self.assertRaisesRegex(ValueError,"address point"):
            flow.address(data,pc,"rax",target)

    def test_widths_padding_and_sentinel_order(self):
        # An independent register assignment for the five destination
        # fields. The sentinel store must follow the name transfer.
        first = bytes.fromhex("49 89 01 49 89 51 08 49 89 71 10")
        clear = bytes.fromhex("4c 89 44 24 10")
        last = bytes.fromhex("41 89 79 18 41 88 49 1c")
        def validate(data):
            return flow.transfer(data,0,"r9",("rax","rdx","rsi","edi","cl"))
        good = first+clear+last
        self.assertEqual(validate(good),len(good))
        for bad in (first[:7]+clear+first[7:]+last,first+clear+last[:-1]+b"\x1d",
                    first+clear+last.replace(b"\x41\x88",b"\x41\x89")):
            with self.assertRaisesRegex(ValueError,"retain instruction"):
                validate(bad)


if __name__=="__main__":
    unittest.main()
