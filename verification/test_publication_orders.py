"""Independently interleave every local instruction on small labeled instances."""
from copy import deepcopy
from itertools import product
from random import Random
import unittest

if __package__:
    from .publication_orders import MAX, solve, validate
else:
    from publication_orders import MAX, solve, validate


def universe(loads, mask):
    """Enumerate actual reads, writes and observations without eager reads."""
    observe = iter(mask)
    instructions = []
    for n in loads:
        line = []
        for _ in range(n):
            line.extend("RWO" if next(observe) else "RW")
        instructions.append(line)
    pc = [0]*len(loads)
    held = [None]*len(loads)
    records = [None]*(sum(loads)+sum(mask))
    start = []
    for i, line in enumerate(instructions):
        start.append(sum(op!="R" for thread in instructions[:i] for op in thread))
    results = set()
    def visit(value, remaining):
        if not remaining:
            results.add((*records,value))
            return
        for t,line in enumerate(instructions):
            pos = pc[t]
            if pos==len(line):
                continue
            pc[t] += 1
            before = held[t]
            if line[pos]=="R":
                held[t] = value
                visit(value,remaining-1)
            else:
                at = start[t]+sum(op!="R" for op in line[:pos])
                after = before+1 if line[pos]=="W" else value
                records[at] = after
                visit(after,remaining-1)
            held[t] = before
            pc[t] -= 1
    visit(0,sum(map(len,instructions)))
    return results


def decode(loads, mask, raw):
    fields = iter(raw)
    flags = iter(mask)
    writes, seen = [], []
    for n in loads:
        w, o = [], []
        for _ in range(n):
            w.append(next(fields))
            o.append(next(fields) if next(flags) else None)
        writes.append(w)
        seen.append(o)
    return writes, seen, next(fields)


class Histories(unittest.TestCase):
    def test_complete_small_languages(self):
        for loads in ((1,), (1,1), (2,1), (1,1,1)):
            n = sum(loads)
            for mask in product((0,1),repeat=n):
                allowed = universe(loads, mask)
                for raw in product(range(1,n+1),repeat=1+n+sum(mask)):
                    writes,seen,final = decode(loads,mask,raw)
                    r = solve(0,writes,final,observations=seen)
                    self.assertIs(r["possible"],raw in allowed,(loads,mask,raw))
                    if raw in allowed:
                        self.assertTrue(validate(0,writes,final,r,observations=seen))

    def test_delayed_observation(self):
        writes = {8:[2],4:[1],12:[3]}
        seen = {8:[2],4:[3]}
        r = solve(0,writes,3,observations=seen)
        self.assertTrue(validate(0,writes,3,r,observations=seen))
        self.assertEqual([i for i,k,_,_ in r["schedule"] if k=="write"],[4,8,12])
        self.assertEqual([i for i,k,_,_ in r["schedule"] if k=="observe"],[8,4])
        # The observation can share the plateau with the next worker-local read.
        self.assertTrue(solve(0,[[1,3],[2]],3,observations=[[2,3],None])["possible"])
        self.assertFalse(solve(0,[[1,3],[2]],3,observations=[[3,None],None])["possible"])

    def test_missing_source_and_invalid_last_writer(self):
        self.assertEqual(solve(0,[[2]],2)["reason"],"missing_predecessor")
        self.assertEqual(solve(0,[[1],[2]],2,observations=[[0],None])["reason"],"unpublished_observation")
        self.assertEqual(solve(0,[[1],[2]],2,observations=[None,[1]])["reason"],"no_last_writer")
        self.assertFalse(solve(0,[[1,1]],1)["possible"])
        self.assertFalse(solve(0,[[1,2],[3,2]],2)["possible"])
        self.assertTrue(solve(0,[[1,3,2],[2],[1]],2)["possible"])
        self.assertFalse(solve(MAX,[[0]],0)["possible"])
        self.assertFalse(solve(0,[[MAX]],MAX)["possible"])
        self.assertTrue(solve(MAX-1,[[MAX]],MAX)["possible"])

    def test_near_57(self):
        base = 16777626
        for loss in range(4):
            writes = {i:[] for i in range(1,12)}
            value = base
            for n in range(57):
                if n not in (8,25,42)[:loss]:
                    value += 1
                writes[n%11+1].append(value)
            self.assertEqual(value-base,57-loss)
            for seen in (None,writes):
                r = solve(base,writes,value,observations=seen)
                self.assertTrue(validate(base,writes,value,r,observations=seen))
                self.assertEqual(r["writes"],57)
                self.assertEqual(len(r["schedule"]),171 if seen else 114)

    def test_forced_rollback(self):
        # Worker 0 reads the initial value, then publishes only after
        # worker 3 has published. Worker 3 must observe the restored 1.
        writes = {0:[1],1:[1,2],3:[3]}
        seen = {0:[1],1:[1,3],3:[1]}
        for i in range(4,57):
            t = 3 if i<=6 else i%11
            writes.setdefault(t,[]).append(i-2)
            seen.setdefault(t,[]).append(None)
        r = solve(0,writes,54,observations=seen)
        self.assertTrue(validate(0,writes,54,r,observations=seen))
        self.assertEqual([v for _,op,_,v in r["schedule"] if op=="write"][:4],[1,2,3,1])

    def test_interleaved_57_with_cross_worker_reports(self):
        finals = []
        for seed in range(27144646,27144652):
            rng = Random(seed)
            remaining = [18,18]+[15]*9
            held = [None]*11
            writes, seen = [[] for _ in remaining], [[] for _ in remaining]
            current = 0
            while any(remaining):
                i = rng.choice([t for t,n in enumerate(remaining) if n])
                if remaining[i]%3==0:
                    held[i] = current
                elif remaining[i]%3==2:
                    current = held[i]+1
                    writes[i].append(current)
                else:
                    seen[i].append(current)
                remaining[i] -= 1
            finals.append(current)
            r = solve(0,writes,current,observations=seen,max_states=5000)
            self.assertTrue(validate(0,writes,current,r,observations=seen))
        self.assertEqual(finals,[16,14,14,17,18,9])

    def test_limit_and_symmetry(self):
        r = solve(0,[[1,2],[3]],3,max_states=1)
        self.assertIsNone(r["possible"])
        self.assertEqual(r["reason"],"state_limit")
        self.assertIsNone(r["schedule"])
        r = solve(0,[[1]]*128,1,max_states=128)
        self.assertTrue(r["possible"])
        self.assertEqual(r["states"],128)
        self.assertEqual(r["transitions"],128)
        self.assertTrue(solve(42,{0:[],7:[]},42)["possible"])
        self.assertFalse(solve(42,{},43)["possible"])

    def test_witness_tampering(self):
        writes = {0:[],1:[1],7:[2]}
        seen = {1:[2]}
        r = solve(0,writes,2,observations=seen)
        self.assertTrue(validate(0,writes,2,r,observations=seen))
        for k in range(len(r["schedule"])):
            broken = deepcopy(r)
            broken["schedule"][k][3] ^= 1
            with self.assertRaises(ValueError):
                validate(0,writes,2,broken,observations=seen)
        for bad in ([],r["schedule"][1:],r["schedule"][:-1],list(reversed(r["schedule"]))):
            with self.assertRaises(ValueError):
                validate(0,writes,2,r|{"schedule":bad},observations=seen)
        with self.assertRaises(ValueError):
            solve(0,writes,2,observations={1:[2,2]})
        with self.assertRaises(ValueError):
            solve(0,writes,2,observations={12:[]})
        with self.assertRaises(ValueError):
            solve(0,[[-1]],1)
