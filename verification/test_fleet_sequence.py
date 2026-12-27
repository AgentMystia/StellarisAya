from json import loads
from pathlib import Path
from unittest import TestCase

from patcher import ORIGINAL,V25RA
from .fleet_sequence import LIMIT,advance,aligned,at,formula


class Ordinals(TestCase):
    def test_additive_counts(self):
        for start in (0,5,6,3,1<<31,LIMIT-1,LIMIT):
            x=start
            for k in range(1024):
                self.assertEqual(advance(start,k),x)
                chosen=0 if x==LIMIT else x
                self.assertEqual(at(start,k),(chosen,chosen+1))
                x=chosen+1
            for a,b in ((0,LIMIT),(1,2),(1<<32,1<<80),(LIMIT*314+5,LIMIT*71-7)):
                self.assertEqual(advance(advance(start,a),b),advance(start,a+b))
                self.assertEqual(at(start,a+LIMIT),at(start,a))
        self.assertTrue(aligned(0,LIMIT,0,0))
        self.assertNotEqual(advance(0,0),advance(LIMIT,0))
        self.assertEqual(advance(0,1),advance(LIMIT,1))

    def test_boundaries(self):
        for old,count in ((-1,0),(LIMIT+1,1),(5,-1),(1.0,0),(True,0),(0,False)):
            with self.assertRaises(ValueError):
                at(old,count)
        self.assertEqual(at(LIMIT-1,0),(LIMIT-1,LIMIT))
        self.assertEqual(at(LIMIT-1,1),(0,1))

    def test_observed_offsets(self):
        for pair,d in (((5,6),1),((3,5),2)):
            for n in (0,1,2,1<<31,LIMIT-4,2*LIMIT+21,10**100):
                self.assertFalse(aligned(*pair,n,n))
                self.assertTrue(aligned(*pair,n+d,n))
                self.assertEqual(at(pair[0],n+d),at(pair[1],n))

    def test_linked(self):
        result=loads((Path(__file__).resolve().parents[1]/"evidence/fleet-sequence.json").read_bytes())
        self.assertEqual((result["original"],result["product"]),(ORIGINAL,V25RA))
        self.assertEqual(result["checks"],formula())
        self.assertEqual(result["both"]["calls"],3*result["inputs"])
        for name,row in result["checks"].items():
            self.assertEqual(row["status"],"sat" if name=="naive_wrap" else "unsat")
