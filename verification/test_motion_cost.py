"""Independent endpoints, arbitrary price vectors and mixed invocation certificates."""
from copy import deepcopy
from fractions import Fraction as Q
import json
from math import isqrt
from random import Random
import unittest

from verification.cost_dominance import verify
from verification.motion_cost import (FILE,HI,LO,METRICS,MOD,SIGN,WORD,build,delta,inputs,
                                      machines,partition,permitted,rounds,select,validate,weights)


def component(a):
    n = ((a+SIGN)%MOD-SIGN)%628319
    h = n-314159 if n>=314160 else n
    x = min(h,314160-h)
    powers = [x]
    for _ in range(4):
        powers.append(powers[-1]*x//100000)
    return x-powers[2]//6+powers[4]//120


def alternate_steps(n):
    r = isqrt(n)
    d = n//2-r
    count = 1
    while d:
        d = (d*d+n-r*r)//(2*(d+r))
        count += 1
    return count


class MotionCost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases,cls.facts = inputs()

    def test_round_intervals_and_controls(self):
        for key,data in self.facts["motion_inputs"].items():
            a,b = data["inputs"]
            n = component(a)**2+component(b+157080)**2
            self.assertEqual(data["n"],n,key)
            self.assertEqual(data["k"],alternate_steps(n) if n>=2 else 0,key)
        for n in range(2,65536):
            self.assertEqual(rounds(n),alternate_steps(n))
        rng = Random(27144646)
        intervals = ((2,WORD,1,20),(WORD,LO,19,21),(LO,HI,20,21),
                     (HI,20181610419,19,21),(HI,SIGN,19,36))
        for a,b,lo,hi in intervals:
            for n in [a,b-1]+[rng.randrange(a,b) for _ in range(600)]:
                k = rounds(n)
                self.assertTrue(lo<=k<=hi)
                self.assertEqual(k,alternate_steps(n))
        self.assertEqual(partition(LO-1)[0],"wide")
        self.assertEqual(partition(HI)[0],"wide")
        self.assertEqual(partition(SIGN)[0],"signed")

    def test_price_conditions_against_every_endpoint(self):
        rng = Random(41)
        for scope in ("D2","Wave","mixed","Motion"):
            vectors = [delta(p) for p in select(self.cases,scope).values()]
            for _ in range(400):
                prices = {k:Q(rng.randrange(v),rng.randrange(1,4))
                          for k,v in zip(METRICS,(3,2,4,4,750,32,20,5,48),strict=True)}
                expected = max(sum(d*w for d,w in zip(row,weights(prices),strict=True))
                               for row in vectors)<=0
                self.assertEqual(permitted(scope,prices),expected,(scope,prices))
            self.assertTrue(permitted(scope,{}))
            self.assertTrue(permitted(scope,{"I":1}))
        with self.assertRaises(ValueError):
            permitted("D2",{"M":1.0})
        with self.assertRaises(ValueError):
            permitted("mixed",{"D":-1})

    def test_cold_branches_and_combined_credit(self):
        self.assertEqual(delta(self.cases["Wave/large_square"]),(-6,0,-1,0,0,1,0,0,0))
        self.assertEqual(delta(self.cases["Wave/general"]),(-7,0,-1,0,0,1,0,0,0))
        self.assertEqual(delta(self.cases["Wave/direct"]),(-21,0,-4,0,0,3,1,0,0))
        self.assertFalse(permitted("Wave",dict(I=1,H=7)))
        self.assertTrue(permitted("Motion",dict(I=1,H=7)))
        self.assertTrue(permitted("D2",dict(I=2,M=275)))
        self.assertFalse(permitted("D2",dict(I=2,M=276)))
        self.assertTrue(permitted("Motion",dict(I=2,M=317)))
        self.assertFalse(permitted("Motion",dict(I=2,M=318)))
        self.assertTrue(permitted("D2",dict(I=19,U=106)))
        self.assertFalse(permitted("D2",dict(I=19,U=107)))

    def test_receipt_replay_and_damage(self):
        receipt = json.loads(FILE.read_bytes())
        self.assertEqual(json.loads(json.dumps(build())),receipt)
        self.assertTrue(validate(receipt))
        for name,entry in receipt["certificates"].items():
            pair = machines(self.cases,entry["scope"],entry["prices"])
            proof = entry["proof"]
            self.assertTrue(verify(*pair,proof))
            if name in ("first_wide","last_wide"):
                key = "wide_low" if name=="first_wide" else "wide_high"
                self.assertEqual(proof["bounds"]["cost"]["task"]["head"],["Motion/"+key])
        damaged = deepcopy(receipt["certificates"]["Motion"]["proof"])
        damaged["bounds"]["M"]["maximum"] = "0"
        with self.assertRaises(ValueError):
            verify(*machines(self.cases,"Motion"),damaged)
        damaged = deepcopy(receipt)
        damaged["price_constraints"]["Motion"]["implications"]["Motion/direct_high"]["slack"][0] += 1
        with self.assertRaisesRegex(ValueError,"wrong price implication"):
            validate(damaged)

    def test_observed_groups(self):
        ledger = self.facts["ledger"]
        self.assertEqual(ledger["independent_d"]["d_instructions"],[41669,12685])
        self.assertEqual(ledger["legacy"]["combined_instruction_delta"],-52489)
        for group in ("tick31","tick1801","tick3451"):
            self.assertEqual(ledger[group]["d_instructions"],[0,0])
            self.assertEqual(ledger[group]["combined_instruction_delta"],-21*ledger[group]["wave_visits"])


if __name__=="__main__":
    unittest.main()
