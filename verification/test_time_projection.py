from itertools import product
import unittest

from . import time_projection as model


def contains(intervals,t):
    return any(a<=t<b for a,b in intervals)


def value(period,start,elapsed,predicates):
    return next((i for i,(offset,same) in enumerate(zip(elapsed,predicates,strict=True))
                 if (start+offset)//period not in same),None)


class Times(unittest.TestCase):
    def test_complete_small_clocks(self):
        # Deliberately include non-injective projections and origins below zero.
        for period in (2,3,4):
            domain=(-period+1,1)
            for a,b in product(range(period),repeat=2):
                windows=((0,a),(a,a+b),(a+b,a+b+1))
                times=model.table(period,domain,windows)
                for i,w in enumerate(windows):
                    self.assertEqual(times[i],sorted({(x+y)//period for x in range(*domain)
                                                      for y in range(w[0],w[1]+1)}))
                for residues in product(range(3),repeat=len(windows)):
                    allowed=[{q for q in row if q%3!=r} for r,row in zip(residues,times,strict=True)]
                    part=model.classify(period,domain,windows,allowed)
                    for t in range(*domain):
                        paths=product(*(range(a,b+1) for a,b in windows))
                        expected={value(period,t,steps,allowed) for steps in paths}
                        found={k for k,v in part["possible_first"].items() if contains(v,t)}
                        always={k for k,v in part["guaranteed_first"].items() if contains(v,t)}
                        forced={k for k,v in part["first_forced_at"].items() if contains(v,t)}
                        self.assertEqual(found,expected-{None})
                        self.assertEqual(always,found if len(expected)==1 else set())
                        self.assertEqual(forced,set() if None in expected else {max(expected)})
                        self.assertEqual(contains(part["possible_equal"],t),None in expected)
                        self.assertEqual(contains(part["guaranteed_equal"],t),expected=={None})
                        for k in (None,0,1,2):
                            solution=model.realize(period,t,windows,allowed,k)
                            self.assertEqual(solution is not None,k in expected)
                            if solution is not None:
                                self.assertEqual(value(period,t,solution,allowed),k)
                                self.assertEqual(solution,sorted(solution))

    def test_boundary(self):
        p=10**9
        self.assertEqual(model.spans(p,(-1,p-1),[(0,2)]),[(-1,0),(0,p-2),(p-2,p-1)])
        # Both seconds at this boundary mean the same thing to the caller.
        self.assertEqual(model.classify(p,(0,p),[(0,2)],[{0,1}])["guaranteed_equal"],[[0,p]])
        self.assertEqual(model.classify(p,(0,p),[],[])["possible_equal"],[[0,p]])
        for bad in [((-1,1),),((1,0),),((0,p),),((1,5),(4,6)),((0,1.0),)]:
            with self.assertRaises(ValueError):
                model.spans(p,(0,p),bad)
        for dom in [(0,p+1),(0,0),(1,0),(False,1)]:
            with self.assertRaises(ValueError):
                model.table(p,dom,[(1,1)])
