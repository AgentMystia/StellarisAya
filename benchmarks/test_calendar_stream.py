import json
from struct import pack
import unittest

from . import calendar_stream as c
from .test_controlled_history import point, encode
from verification.annual_counter_report import anchors


class CalendarCase(unittest.TestCase):
    def setUp(self):
        self.counters = {0x1000000: (6, 18, 124), 31: (2, 27, 352)}
        self.start = dict(date="2310.03.25", day=831684, tick=6, count=2**32-5, seed=1729)

    def test_exact_record(self):
        raw = c.encode(point(), self.counters)
        expected = pack("<iIIIBBHH", 831684,6,1729,2**32-5,1,0,2,1)
        expected += pack("<8I",0x1000000,3,91,6,18,124,10,47)
        expected += pack("<8I",31,0,14,2,27,352,12,35)
        expected += pack("<I",2)
        self.assertEqual(raw, expected)
        for i in (1, 22, len(raw)-1):
            with self.assertRaises(ValueError):
                list(c.frames(raw[:i]))

    def test_compatible_with_old_audit(self):
        raw = b"".join(c.encode(point(i), self.counters) for i in range(3594))
        record = c.audit(raw, (encode(point(i)) for i in range(3594)), self.start)
        self.assertEqual(record["low"], [2,18,124])
        self.assertEqual(record["high"], [6,27,352])
        check = dict(ticks_sha256=record["sha256"], controller_records=7188, unattached_ids=3594)
        self.assertEqual(len(anchors(raw,self.start,check)), 3594)

    def test_delta_after_matching_prefix(self):
        a = c.encode(point(), self.counters)
        b = c.encode(point(), self.counters | {31:(2, 22, 352)})
        self.assertEqual(c.first_difference(a+a+a,a+b+a),
                         dict(index=1, day=831684, tick=6, field="month", country=31,
                              position=1, observed=[27,22]))
        self.assertEqual(c.first_difference(a,a+a), dict(index=1,field="length"))
        self.assertIsNone(c.first_difference(a,a))

    def test_missing_or_different_controller(self):
        p = point()
        a = c.encode(p,self.counters)
        p["controllers"][2][3]+=5
        with self.assertRaisesRegex(ValueError,"RNG"):
            c.audit(a,[encode(p)],self.start)
        with self.assertRaisesRegex(ValueError,"unknown"):
            c.encode(p,self.counters|{99:(0,0,0)})
