"""Independent enumeration of tiny origins and complete ordered offset tapes."""
from copy import deepcopy
from itertools import combinations_with_replacement, product
from random import Random
import unittest

if __package__:
    from .clock_bounds import replay_bounds
    from .paired_clock import minimum_jitter, paired_clock, validate, witness
else:
    from clock_bounds import replay_bounds
    from paired_clock import minimum_jitter, paired_clock, validate, witness


def schedules(windows):
    return {s for s in product(*(range(a,b+1) for a,b in windows)) if tuple(sorted(s))==s}


def spans(points):
    result = []
    for p in sorted(set(points)):
        if result and p==result[-1][1]:
            result[-1][1] += 1
        else:
            result.append([p,p+1])
    return result


def labels(period,t,elapsed,reference,tables):
    result = []
    for y,q,table in zip(elapsed,reference,tables,strict=True):
        z = (t+y)//period
        if q not in table or z not in table:
            result.append("unknown")
        else:
            result.append("equal" if table[q]==table[z] else "different")
    return tuple(result)


def classify(statuses):
    first = next(((s,i) for i,s in enumerate(statuses) if s!="equal"),("equal",None))
    result = {first}
    for s in ("different","unknown"):
        if s in statuses:
            result.add(("any_"+s,statuses.index(s)))
    if first[0]=="unknown":
        result.add(("unknown_then_different" if "different" in statuses else "unknown_only",None))
    return result


def enumerate_tapes(period,domain,left,right,reference,tables,jitter):
    a = schedules(left)
    b = set()
    for original in schedules(right):
        b.update(schedules([(max(0,y-jitter),y+jitter) for y in original]))
    cases = {}
    for start in {t for low,high in domain for t in range(low,high)}:
        if b and any([(start+x)//period for x in xs]==reference for xs in a):
            cases[start] = [classify(labels(period,start,ys,reference,tables)) for ys in b]
    return cases


def expected(cases,n):
    def at(kind,first=None,quantifier=any):
        return spans(t for t,sets in cases.items() if quantifier(
            any(k==kind and (first is None or i==first) for k,i in outcomes) for outcomes in sets))

    def indices(kind,quantifier=any):
        return {i:s for i in range(n) if (s:=at(kind,i,quantifier))}

    result = dict(domain=spans(cases))
    for k in ("equal","different","unknown","any_different","any_unknown","unknown_only"):
        result["guaranteed_"+k] = at(k,quantifier=all)
        result["possible_"+k if k in ("equal","different","unknown") else k] = at(k)
    result["unknown_then_different"] = at("unknown_then_different")
    for k in ("different","unknown","any_different","any_unknown"):
        result["first_"+k] = indices(k)
        if k in ("different","unknown"):
            result["guaranteed_first_"+k] = indices(k,all)
    return result


def best_jitter(period,domain,left,right,reference,tables):
    # Dedicated tiny fixture bounds: t >= -2, max known key 4, T <= 2,
    # original offsets <= 4. Through a known difference y <= 11. Later
    # offsets can just stay at that value or follow larger original ones.
    costs = {}
    original = schedules(right)
    for start in {t for lo,hi in domain for t in range(lo,hi)}:
        if not original or not any([(start+x)//period for x in xs]==reference
                                   for xs in schedules(left)):
            continue
        for ys in combinations_with_replacement(range(12),len(right)):
            items = classify(labels(period,start,ys,reference,tables))
            if any(k=="different" for k,_ in items):
                distance = min(max(abs(x-y) for x,y in zip(xs,ys,strict=True)) for xs in original)
                costs[start] = min(costs.get(start,distance),distance)
    if not costs:
        return None
    minimum = min(costs.values())
    return minimum,spans(t for t,d in costs.items() if d==minimum)


class PairedClock(unittest.TestCase):
    def check(self,period,domain,left,right,reference,tables,jitter=0,proofs=False):
        args = period,domain,left,right,reference,tables
        cases = enumerate_tapes(*args,jitter)
        result = paired_clock(*args,jitter=jitter)
        self.assertEqual(result,expected(cases,len(left)),(args,jitter))
        if proofs:
            for t,sets in cases.items():
                for k,i in set.union(*sets):
                    proof = witness(*args,t,kind=k,first=i,jitter=jitter)
                    self.assertIsNotNone(proof,(args,jitter,k,i))
                    self.assertTrue(validate(*args,proof))
                    self.assertIn((k,i),classify(proof["statuses"]))
                for k in ("equal","different","unknown","any_unknown","any_different",
                          "unknown_only","unknown_then_different"):
                    proof = witness(*args,t,kind=k,jitter=jitter)
                    self.assertEqual(proof is not None,any(kk==k for choices in sets for kk,_ in choices))
        return result

    def test_exhaust_two_requests(self):
        windows = [(0,0),(0,1),(1,1)]
        tables = [[{-1:1,0:1,1:2},{-1:1,0:2,1:1}],
                  [{0:1,1:0},{0:1,1:0}],
                  [{-1:0,1:2},{-1:1,0:1,1:1}]]
        for a,b,c,d in product(windows,repeat=4):
            for q in ([-1,0],[0,0],[0,1],[1,0]):
                for mapping in tables:
                    self.check(2,[(-3,4)],[a,b],[c,d],q,mapping)

    def test_sparse_tables_and_ordered_jitter(self):
        rng = Random(27144646)
        for j in range(300):
            n = rng.randrange(1,5)
            period = rng.randrange(1,6)
            t = rng.randrange(-6,5)
            a = sorted(rng.choices(range(6),k=n))
            b = sorted(rng.choices(range(6),k=n))
            left = [(v,v+rng.randrange(3)) for v in a]
            right = [(max(0,v-rng.randrange(3)),v) for v in b]
            reference = [(t+v)//period for v in a]
            tables = [{s:rng.randrange(3) for s in range(-6,9) if rng.randrange(3)}
                      for _ in a]
            domain = [(-6,-2),(0,6)] if j%2 else [(0,6),(-6,1)]
            self.check(period,domain,left,right,reference,tables,int(j%3==0),j%6==0)

    def test_complete_identity_labels_recover_replay(self):
        rng = Random(265)
        for _ in range(140):
            period = rng.randrange(1,9)
            size = rng.randrange(1,9)
            t = rng.randrange(-9,10)
            left = [(x,x+rng.randrange(10)) for x in sorted(rng.choices(range(12),k=size))]
            right = [(x,x+rng.randrange(10)) for x in sorted(rng.choices(range(12),k=size))]
            q = [(t+x)//period for x,_ in left]
            tables = [{i:i for i in range(-50,51)}]*size
            r = paired_clock(period,None,left,right,q,tables)
            old = replay_bounds(period,[(*a,*b,z) for a,b,z in zip(left,right,q,strict=True)])
            for key in ("domain","possible_equal","guaranteed_equal"):
                self.assertEqual(r[key],old[key])
            self.assertEqual(r["first_different"],old["possible_first"])
            self.assertEqual(r["guaranteed_first_different"],old["guaranteed_first"])
            self.assertFalse(r["any_unknown"])

    def test_sparse_keys_across_large_origin_gaps(self):
        rng = Random(601)
        for j in range(70):
            # Broad A windows force almost no restriction on the origin.
            # Every start in the tiny comparison domain remains enumerable.
            period = rng.randrange(1,5)
            right = [(x,x+rng.randrange(3)) for x in sorted(rng.choices(range(15),k=3))]
            q = [0,0,0]
            tables = [{z:rng.randrange(2) for z in range(-14,16) if rng.randrange(2)}
                      for _ in q]
            for table in tables:
                table[0] = 1
            self.check(period,[(-15,-7),(-6,2)],[(0,15)]*3,right,q,tables,proofs=j%20==0)

    def test_marginals_cannot_rewind(self):
        args = 1,[(0,1)],[(0,0)]*2,[(1,2)]*2,[0,0],[{0:1,1:2,2:1},{0:1,1:1,2:2}]
        r = self.check(*args,proofs=True)
        self.assertEqual(r["guaranteed_different"],[[0,1]])
        self.assertEqual(r["first_different"],{0:[[0,1]],1:[[0,1]]})
        self.assertFalse(r["guaranteed_first_different"])
        self.assertIsNone(witness(*args,0))
        self.assertIsNone(witness(*args,0,kind="unknown",first=1))

    def test_unknown_precedes_known_difference(self):
        args = 1,[(0,1)],[(0,0)]*2,[(1,1),(2,2)],[0,0],[{0:1},{0:0,2:2}]
        r = self.check(*args,proofs=True)
        self.assertEqual(r["guaranteed_first_unknown"],{0:[[0,1]]})
        self.assertEqual(r["guaranteed_any_different"],[[0,1]])
        self.assertEqual(r["first_any_different"],{1:[[0,1]]})
        self.assertEqual(r["unknown_then_different"],[[0,1]])
        self.assertFalse(r["possible_different"])
        self.assertFalse(r["unknown_only"])
        self.assertEqual(minimum_jitter(*args)["jitter"],1)
        r = self.check(1,[(0,1)],[(0,0)],[(0,0)],[0],[{}],proofs=True)
        self.assertTrue(r["guaranteed_unknown_only"])
        self.assertFalse(r["possible_equal"])

    def test_jitter_minimum_independent_search(self):
        rng = Random(1948)
        for j in range(100):
            period = 1+j%2
            left = [(0,2),(1,3)]
            right = [(x,x+rng.randrange(2)) for x in sorted(rng.choices(range(4),k=2))]
            q = [rng.randrange(-1,1),rng.randrange(3)]
            tables = [{k:rng.randrange(2) for k in range(-2,5) if rng.randrange(3)} for _ in q]
            args = period,[(-2,0),(1,3)],left,right,q,tables
            actual = minimum_jitter(*args)
            expected = best_jitter(*args)
            self.assertEqual((actual["jitter"],actual["domain"]) if actual else None,expected,args)
            if actual:
                self.assertTrue(validate(*args,actual["witness"]))
                if actual["jitter"]:
                    self.assertFalse(paired_clock(*args,jitter=actual["jitter"]-1)["possible_different"])

    def test_unbounded_integer_precision_and_domain(self):
        period = 10**9
        x = period*(1<<100)
        args = period,None,[(x,x)],[(0,0)],[0],[{0:True,1:False}]
        r = paired_clock(*args)
        self.assertEqual(r["domain"],[[-x,-x+period]])
        self.assertEqual(r["guaranteed_unknown"],r["domain"])
        result = minimum_jitter(*args)
        self.assertEqual(result["jitter"],x+1)
        self.assertEqual(result["domain"],[[-x+period-1,-x+period]])
        self.assertTrue(validate(*args,result["witness"]))
        wide = paired_clock(1,None,[(0,x)],[(0,0)],[0],[{-x:1,0:0}])
        self.assertEqual(wide["possible_different"],[[-x,-x+1]])
        self.assertEqual(wide["possible_equal"],[[0,1]])
        self.assertEqual(wide["possible_unknown"],[[-x+1,0]])

    def test_empty_domains_and_validation(self):
        self.check(1,[(-1,1)],[],[],[],[],proofs=True)
        args = 1,[(0,1)],[(0,0),(0,1)],[(2,2),(0,1)],[0,1],[{0:1},{1:2}]
        self.assertFalse(self.check(*args,jitter=2)["domain"])
        self.assertIsNone(minimum_jitter(*args))
        self.assertIsNone(witness(*args,0))
        args = 1,(0,1),[(0,0)],[(1,1)],[0],[{0:True,1:False}]
        proof = witness(*args,0,kind="different")
        self.assertTrue(validate(*args,proof))
        for key,value in (("right",[0]),("original_right",[2]),("left",[1]),
                          ("statuses",["unknown"]),("start",-1),("first",None),("seconds",[2])):
            altered = deepcopy(proof)
            altered[key] = value
            with self.assertRaises(ValueError):
                validate(*args,altered)
        for bad in (-1,1.1,False):
            with self.assertRaises(ValueError):
                paired_clock(*args,jitter=bad)
        with self.assertRaises(ValueError):
            paired_clock(*args[:-1],[{"0":True}])
        with self.assertRaises(ValueError):
            paired_clock(1,None,[],[],[],[])
        with self.assertRaises(ValueError):
            witness(*args,0,kind="unknown",first=1)


if __name__=="__main__":
    unittest.main()
