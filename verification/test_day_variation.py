"""Independent enumeration of count/date order and absolute counter values."""
from itertools import product
import random
import unittest

from .day_variation import down,solve,validate


def orders(dates,targets):
    # Each count and date can occur in either order in one call. No call
    # can overlap the following call. Enumerate assignments to date bins.
    observed=[sum(d>=t for t in targets) for d in dates]
    for bins in product(range(len(targets)+1),repeat=len(dates)):
        if all(max(x,i)<=min(y,j) for x,i,y,j in zip(observed,bins,observed[1:],bins[1:])):
            yield bins


def brute(left,right,days,upper):
    def table(stream):
        ds,cs=stream
        result={}
        for bins in orders(ds,days):
            for values in product(range(upper+1),repeat=len(days)):
                merged=[]
                for k in range(len(values)+1):
                    if k:
                        merged.append(values[k-1])
                    merged.extend(x for j,x in zip(bins,cs,strict=True) if j==k)
                cost=down(merged)-down(cs)
                if values not in result or result[values]>cost:
                    result[values]=cost
        return result
    a,b=map(table,(left,right))
    return min(a[key]+b[key] for key in a)


class JointMinimum(unittest.TestCase):
    def test_two_days_can_use_one_drop(self):
        ds=[0,0,2,2]
        a,b=(ds,[0]*4),(ds,[10]*4)
        result=solve(a,b,[1,2])
        self.assertEqual(result["independent"],20)
        self.assertEqual(result["extra"],10)
        self.assertEqual(result["joint_components"],1)
        self.assertEqual(result["by_stream"][0]+result["by_stream"][1],10)
        self.assertEqual(result["first"]["gap"],10)

    def test_existing_drop_costs_nothing_extra(self):
        ds=[0,0,1,1]
        a,b=(ds,[0,9,2,1]),(ds,[7,7,7,7])
        result=solve(a,b,[1])
        self.assertEqual(result["base"],[8,0])
        self.assertEqual(result["extra"],0)
        self.assertIsNone(result["first"])

    def test_binary_two_transition_records(self):
        dates=[0,0,2,2]
        for one,two in product(product(range(2),repeat=4),repeat=2):
            l,r=(dates,one),(dates,two)
            self.assertEqual(solve(l,r,[1,2])["extra"],brute(l,r,[1,2],1))

    def test_order_without_atomic_read(self):
        rng=random.Random(73027144646)
        for _ in range(75):
            def sample():
                middle=sorted(rng.randrange(4) for _ in range(rng.randrange(3)))
                dates=[0,0]+middle+[3,3]
                return dates,[rng.randrange(4) for _ in dates]
            a,b=sample(),sample()
            days=[1,2,3]
            result=solve(a,b,days)
            self.assertEqual(result["extra"],brute(a,b,days,3),(a,b))
            self.assertEqual(result["extra"],solve(b,a,days)["extra"])

    def test_reject_out_of_order_and_out_of_range(self):
        a=([0,0,0,1,1,1],[0]*6)
        b=(a[0],[1]*6)
        result=solve(a,b,[0,1,2])
        self.assertEqual((result["covered"],result["missing"]),(1,[0,2]))
        for wrong in ([ (1,1,3,0) ],[(1,3,3,1<<32)],[]):
            with self.assertRaises(ValueError):
                validate(a,b,[1],wrong)
        for changed in (([0,0,2,1],[0]*4),([0],[1,2]),([1],[-1])):
            with self.assertRaises(ValueError):
                solve(a,changed,[1])
