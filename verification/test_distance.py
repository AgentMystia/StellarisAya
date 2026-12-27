"""Signed grid arithmetic and complete round accounting."""
from collections import Counter
from copy import deepcopy
import json
from struct import pack
import unittest

from benchmarks import distance as bench
from . import distance


class Distance(unittest.TestCase):
    def test_byte_classification(self):
        self.assertEqual(distance.classification(),dict(keys=256,byte_pairs=65536,valid=16,zero=2,three=6))

    def test_grid_updates(self):
        def cell(x,y,d,flag):
            return pack("<hhiB3s",x,y,d,flag,b"abc")
        for flag, neighbor, xy, expected in (
                (0,0,(3,4),(3,5,34)), (1,1,(3,4),(3,5,-34)),
                (0,1,(3,4),(0,0,0)), (1,0,(3,4),(0,1,-1)),
                (0,0,(-32768,32767),(-32768,-32768,-2147483648))):
            b=cell(*xy,0,neighbor)
            a=cell(0,0,-100 if flag else 100,flag)
            changed=cell(*expected,flag)
            self.assertEqual(distance.model(a+b,0,1,1),changed+b)
            self.assertEqual(distance.model(b+a,1,-1,1),b+changed)

    def test_counterexamples(self):
        raw=json.loads((bench.HERE/"distance.json").read_bytes())
        self.assertEqual(raw["proof"]["cases"],dict(normal=643,updates=80,faults=93))
        self.assertEqual(raw["proof"]["variants"]["Z"]["changed"],11)
        tests=bench.report(raw)
        self.assertEqual(tests["alternating/repeated"]["B"]["direction"],"slower")
        self.assertEqual(tests["zeros/reset"]["T"]["direction"],"slower")
        self.assertEqual(Counter(r["Z"]["direction"] for r in tests.values()),dict(mixed=13,faster=13))
        self.assertGreater(tests["ones/repeated"]["Z"]["median_pct"],0)
        for col in zip(*raw["order"],strict=True):
            self.assertEqual(Counter(col),dict(S=2,Z=2,T=2,B=2))
        fewer=deepcopy(raw)
        fewer["cases"]["random/reset"]["ns"]["S"].pop()
        with self.assertRaisesRegex(ValueError,"round count"):
            bench.report(fewer)
