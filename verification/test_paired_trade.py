"""Check the nonuniform dual bounds against independent short sequences."""
from itertools import combinations_with_replacement,product
from random import Random
import json
import unittest

from benchmarks import paired_trade as trial
from . import paired_clock as pc


class Phase(unittest.TestCase):
    def test_small_sequences(self):
        rng=Random(27144646)
        for _ in range(72):
            origin=rng.randrange(-2,3)
            period=rng.randrange(1,5)
            l=sorted(rng.randrange(8) for _ in range(3))
            r=sorted(rng.randrange(8) for _ in range(3))
            left=[(a,a) for a in l]
            right=[(b,b+1) for b in r]
            q=[(a+origin)//period for a in l]
            labels=[{i:rng.randrange(2) for i in range(-3,21)} for _ in q]
            args=period,[origin,origin+1],left,right,q,labels
            candidates=[]
            bases=[b for b in product(*[range(lo,hi+1) for lo,hi in right]) if list(b)==sorted(b)]
            for y in combinations_with_replacement(range(17),3):
                if any(field[(v+origin)//period]!=field[z] for field,z,v in zip(labels,q,y,strict=True)):
                    continue
                for x in bases:
                    delta=tuple(abs(b-c) for b,c in zip(x,y,strict=True))
                    candidates.append((max(delta),tuple(i for i,v in enumerate(delta) if v)))
            j=min(v for v,_ in candidates)
            options=[ix for v,ix in candidates if v==j]
            self.assertEqual(trial.equal_limit(args),j)
            path=pc.witness(*args,origin,jitter=j)
            sparse=trial.fewest(args,path)
            changed=[(i,) for i,(a,b) in enumerate(zip(sparse["right"],sparse["original_right"],strict=True))
                     if a!=b]
            self.assertEqual(len(changed),min(map(len,options)))
            self.assertEqual(set(trial.mandatory(args,j,changed)),set.intersection(*map(set,options)))

    def test_observed(self):
        saved=json.loads((trial.HERE/"paired-trade.json").read_bytes())
        for label,data in zip(("clock","history","nearby"),trial.inputs(),strict=True):
            self.assertEqual(trial.digest(data),saved["inputs"][label])
        tables=saved["results"]
        for key,equal,different,forced in (("A",0,34303894,[]),("B",0,115467710,[]),
                                           ("E",465473619,0,[26]),("S",1764608742,0,[26,27,41])):
            groups=tables[key]["measured"]
            result=groups["decision"]
            self.assertEqual(result["equal"]["ns"],equal)
            self.assertEqual(result["different"]["ns"],different)
            self.assertEqual(result["different"]["first"],26)
            self.assertEqual(result["equal"]["mandatory"],forced)
            self.assertFalse(result["equal"]["unknown"])
            for field in trial.FIELDS:
                entry=groups[field]["equal"]
                self.assertEqual([x[0] for x in entry["edits"]],entry["mandatory"])
                self.assertEqual(groups[field]["different"]["ns"]==0 or entry["ns"]==0,True)
        self.assertEqual(tables["S"]["measured"]["second"]["equal"]["ns"],8108600469)
        self.assertEqual(tables["S"]["measured"]["decision"]["equal"]["edits"][1][2],50438766883)
