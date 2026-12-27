"""Independent small lattice and joint-schedule checks for clock_tolerance."""
from copy import deepcopy
from fractions import Fraction
from itertools import product
from math import lcm
from random import Random
import unittest

if __package__:
    from .clock_tolerance import classify, tolerance, validate
else:
    from clock_tolerance import classify, tolerance, validate


def histories(period,domain,windows,reference):
    starts = sorted({t for left,right in domain for t in range(left,right)})
    result = []
    for xs in product(*(range(a,b+1) for a,b in windows)):
        if tuple(sorted(xs)) != xs:
            continue
        for t in starts:
            if [(t+x)//period for x in xs]==reference:
                result.append((t,xs))
    return result


def evaluate(period,cases,reference,tables,mode,value):
    if not cases:
        return "empty"
    if mode=="nonnegative_shift" and any(x+value<0 for _,xs in cases for x in xs):
        return "negative_offset"
    u,v,d = (value.numerator,value.denominator,0) if mode=="ratio" else (1,1,value)
    outcome = "equal"
    for t,xs in cases:
        for x,q,table in zip(xs,reference,tables,strict=True):
            y = ((t+d)*v+u*x)//(period*v)
            if y!=q:
                if y not in table or q not in table:
                    outcome = "unknown"
                elif table[y]!=table[q]:
                    return "different"
    return outcome


def lattice(cases,at,mode):
    # Every potential ratio breakpoint k/x is on this finite-denominator
    # lattice. The label at each point holds up to the next point.
    if mode=="ratio":
        denominators = {x for _,xs in cases for x in xs if x}
        if not denominators:
            return (0,None)
        step = Fraction(1,lcm(*denominators))
        start = Fraction(1)
    else:
        step,start = 1,0
    lo = hi = start
    while (mode!="ratio" or lo>0) and at(mode,lo-step)=="equal":
        lo -= step
    while at(mode,hi+step)=="equal":
        hi += step
    return (lo,hi+step if mode=="ratio" else hi)


class ClockTolerance(unittest.TestCase):
    def compare(self,period,domain,windows,reference,tables):
        args = period,domain,windows,reference,tables
        cases = histories(*args[:-1])
        actual = tolerance(*args)
        self.assertEqual({t for t,_ in cases},{t for a,b in actual["domain"] for t in range(a,b)},args)

        def at(mode,value):
            return evaluate(period,cases,reference,tables,mode,value)

        def check(mode,value):
            result = classify(*args,value,kind=mode)
            self.assertEqual(result["kind"],at(mode,value),(args,mode,value))
            if result["kind"] in ("equal","empty"):
                self.assertIsNone(result["witness"])
            else:
                self.assertTrue(validate(*args,result["witness"]))
                self.assertEqual(result["kind"],result["witness"]["kind"])

        for mode in ("ratio","shift","nonnegative_shift"):
            if not cases:
                self.assertIsNone(actual[mode])
                check(mode,1)
                continue
            expected = lattice(cases,at,mode)
            for side,point in zip(("lower","upper"),expected,strict=True):
                endpoint = actual[mode][side]
                self.assertEqual(endpoint["value"],str(point) if mode=="ratio" and point is not None
                                 else point,(args,mode,side))
                self.assertEqual(endpoint["closed"],mode!="ratio" or side=="lower")
                proof = endpoint["witness"]
                if proof:
                    self.assertTrue(validate(*args,proof))
                    self.assertIn((proof["origin"],tuple(proof["offsets"])),cases)
                    probe = Fraction(proof["probe"]) if mode=="ratio" else proof["probe"]
                    self.assertEqual(at(mode,probe),proof["kind"],(args,mode,probe))
                if point is not None:
                    check(mode,point)
            for value in ((0,Fraction(1,3),Fraction(7,5),3*period+2)
                          if mode=="ratio" else (-period-1,0,period+2)):
                check(mode,value)

    def test_exhaust_one_request(self):
        for period in (1,2,3):
            for a,b in ((0,0),(0,1),(0,2),(1,1),(1,2),(2,2)):
                for q in (-1,0,1):
                    for left,right in product((None,False,True),repeat=2):
                        table = {q:True}
                        if left is not None:
                            table[q-1] = left
                        if right is not None:
                            table[q+1] = right
                        self.compare(period,[(-5,5)],[(a,b)],[q],[table])

    def test_exhaust_overlaps_and_order(self):
        windows = [(a,b) for a in range(3) for b in range(a,3)]
        for first,second in product(windows,repeat=2):
            for labels in ((-1,0),(0,0),(0,1),(1,0)):
                tables = [{-1:0,0:1,1:1},{-1:0,0:0,1:1,2:0}]
                self.compare(2,[(0,3),(-4,-1)],(first,second),list(labels),tables)

    def test_seeded_wider_windows_and_sparse_tables(self):
        rng = Random(27144646)
        for j in range(120):
            period = rng.randrange(1,5)
            xs = sorted(rng.choices(range(5),k=rng.randrange(1,5)))
            windows = [(rng.randrange(x+1),rng.randrange(x,5)) for x in xs]
            t = rng.randrange(-6,6)
            seconds = [(t+x)//period for x in xs]
            tables = [{s:rng.randrange(2) for s in range(q-3,q+4) if rng.randrange(4)}
                      for q in seconds]
            domain = [(-6,-2),(0,6)] if j%2 else [(-5,5),(-6,-2)]
            self.compare(period,domain,windows,seconds,tables)

    def test_exact_second_boundary_and_negative_origin(self):
        args = 10,(-10,-9),[(10,10)],[0],[{-1:False,0:True,1:False}]
        result = tolerance(*args)
        self.assertEqual(result["domain"],[[-10,-9]])
        self.assertEqual(result["ratio"]["lower"]["value"],"1")
        self.assertTrue(result["ratio"]["lower"]["closed"])
        self.assertEqual(result["ratio"]["upper"]["value"],"2")
        self.assertFalse(result["ratio"]["upper"]["closed"])
        self.assertEqual(result["shift"]["lower"]["value"],0)
        self.assertEqual(result["shift"]["upper"]["value"],9)
        for ratio in (1,(1999,1000),"1.25"):
            self.assertEqual(classify(*args,ratio)["kind"],"equal")
        for ratio in ("999/1000",2):
            self.assertEqual(classify(*args,ratio)["kind"],"different")

    def test_endpoint_ties_unknown_and_distinct(self):
        args = 10,None,[(10,10)]*2,[0,0],[{}, {-1:2,0:1,1:2}]
        result = tolerance(*args)
        self.assertEqual(result["domain"],[[-10,0]])
        for endpoint in result["ratio"].values():
            self.assertEqual(endpoint["unknown"],[0])
            self.assertEqual(endpoint["different"],[1])
            self.assertEqual(endpoint["kind"],"different")
            self.assertTrue(validate(*args,endpoint["witness"]))
        args = 10,None,[(10,10)],[0],[{-1:False,0:False,1:False}]
        result = tolerance(*args)
        self.assertEqual(result["ratio"]["lower"]["value"],"0")
        self.assertEqual(result["ratio"]["upper"]["value"],"21/10")
        self.assertEqual(result["ratio"]["upper"]["kind"],"unknown")
        self.assertEqual(classify(*args,"21/10")["kind"],"unknown")

    def test_disconnected_safe_set_and_skipped_seconds(self):
        args = 5,(0,1),[(0,1)],[0],[{0:True,1:False,2:True}]
        self.assertEqual(tolerance(*args)["ratio"]["upper"]["value"],"5")
        self.assertEqual(classify(*args,5)["kind"],"different")
        self.assertEqual(classify(*args,10)["kind"],"equal")
        self.assertEqual(classify(*args,15)["kind"],"unknown")
        # Huge unknown gap, with no attainable seconds inside.
        n = 10**80
        args = args[:-1]+([{0:True,n:True}],)
        self.assertEqual(classify(*args,5*n)["kind"],"equal")
        self.assertEqual(classify(*args,5*n-1)["kind"],"unknown")

    def test_both_sides_of_the_origin_gap(self):
        # The continuous optimum t=3 can be missing from the allowed union.
        for domain,origin,ratio in (([(0,6)],3,"7/6"), ([(0,3),(4,6)],4,"6/5"),
                                    ([(7,9),(0,3)],2,"4/3")):
            args = 10,domain,[(0,6)],[0],[{0:0,1:1}]
            edge = tolerance(*args)["ratio"]["upper"]
            self.assertEqual(edge["value"],ratio)
            self.assertEqual(edge["witness"]["origin"],origin)
            self.assertTrue(validate(*args,edge["witness"]))

    def test_order_prunes_both_directions(self):
        args = 10,(0,1),[(2,9),(0,2)],[0,0],[{0:0,1:1}]*2
        result = tolerance(*args)
        self.assertEqual(result["ratio"]["upper"]["value"],"5")
        self.assertEqual(result["ratio"]["upper"]["different"],[0,1])
        self.assertEqual(result["shift"]["lower"]["value"],-2)
        self.assertEqual(result["shift"]["upper"]["value"],7)
        self.assertEqual(classify(*args,"499/100")["kind"],"equal")
        self.assertEqual(classify(*args,5)["witness"]["offsets"],[2,2])

    def test_long_duration_with_zero_first_offset(self):
        # A signed origin shift can be allowed even when an elapsed offset
        # would become negative. No ratio moves the first request.
        period = 10**9
        args = period,(17,18),[(0,0),(0,10**70)],[0,0],[{},{}]
        result = tolerance(*args)
        self.assertEqual(result["shift"]["lower"]["value"],-17)
        self.assertEqual(result["nonnegative_shift"]["lower"]["value"],0)
        self.assertEqual(classify(*args,-1,kind="shift")["kind"],"equal")
        self.assertEqual(classify(*args,-1,kind="nonnegative_shift")["kind"],"negative_offset")
        self.assertEqual(result["ratio"]["upper"]["unknown"],[1])
        self.assertEqual(result["ratio"]["upper"]["value"],"999999983/999999982")

    def test_large_absolute_epoch_and_small_fraction(self):
        period = 10**9
        x = 10**30
        t = -x+3
        args = period,(t,t+1),[(x,x)],[0],[{-1:-1,0:0,1:1}]
        result = tolerance(*args)
        self.assertEqual(Fraction(result["ratio"]["lower"]["value"]),Fraction(x-3,x))
        self.assertEqual(Fraction(result["ratio"]["upper"]["value"]),Fraction(x+period-3,x))
        for side in ("lower","upper"):
            self.assertTrue(validate(*args,result["ratio"][side]["witness"]))

    def test_validation_and_empty(self):
        args = 2,[(0,1),(1,2)],[(1,1)],[0],[{0:0,1:1}]
        proof = classify(*args,2)["witness"]
        self.assertTrue(validate(*args,proof))
        for key,value in (("origin",-1),("offsets",[2]),("seconds",[0]),
                          ("kind","equal"),("statuses",["equal"]),("index",1)):
            fake = deepcopy(proof)
            fake[key] = value
            with self.assertRaises(ValueError):
                validate(*args,fake)
        for domain in ([],(2,2),(2,3)):
            empty = (2,domain,*args[2:])
            self.assertIsNone(tolerance(*empty)["ratio"])
            self.assertEqual(classify(*empty,0)["kind"],"empty")
        for value in (-1,(-1,2),(1,0),"1/0",0.5,True):
            with self.assertRaises(ValueError):
                classify(*args,value)
        for data in ((2,None,[],[],[]),(2,(1,0),[],[],[]),(2,(False,1),[],[],[]),
                     (0,(1,2),[],[],[]),(2,None,[(1,0)],[1],[{}]),
                     (2,None,[(0,0)],[1],[{"1":True}]),(1,None,[(1,2)],[],[])):
            with self.assertRaises(ValueError):
                tolerance(*data)
        no_rows = tolerance(3,(0,1),[],[],[])
        self.assertEqual(no_rows["ratio"]["upper"]["kind"],"unbounded")
        self.assertIsNone(no_rows["shift"]["lower"]["value"])


if __name__=="__main__":
    unittest.main()
