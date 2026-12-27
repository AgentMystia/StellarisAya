"""Enumerate event choices and times independently of the prefix solver."""
from dataclasses import replace
from functools import lru_cache
from itertools import product
from random import Random
from unittest import TestCase

from .annual_counter_path import MAX,Model,Read,Rejection


def exhaustive(streams,first,last):
    # An ordinary call has three unordered fields. A synchronous row is a
    # single indivisible point. Generate every possible next event, including
    # every matching observation time. Do not sort the counts.
    clock=(0,1,2,3,4,5,6,7,8,9,10,0)
    def mask(i,j):
        if j>=len(streams[i]):
            return 0
        return 4 if streams[i][j].fixed else 7
    @lru_cache(maxsize=None)
    def minimum(state,lower,peak):
        if not any(bits for _,bits in state):
            return 0
        best=MAX+1
        for i,(index,bits) in enumerate(state):
            if not bits:
                continue
            row=streams[i][index]
            for bit in (1,2,4):
                if not bits&bit:
                    continue
                tail=(index,bits^bit) if bits!=bit else (index+1,mask(i,index+1))
                nxt=state[:i]+(tail,)+state[i+1:]
                for s in range(lower,last+1):
                    if row.fixed and s!=12*row.day+row.tick:
                        continue
                    if bit==1 and s//12!=row.day or bit==2 and clock[s%12]!=row.tick:
                        continue
                    value=row.count if bit==4 else peak
                    best=min(best,max(peak-value,minimum(nxt,s,max(peak,value))))
        return best
    value=minimum(tuple((0,mask(i,0)) for i in range(len(streams))),first,0)
    minimum.cache_clear()
    return value


class CounterPath(TestCase):
    def compare(self,streams,first,last):
        expected=exhaustive(streams,first,last)
        model=Model(streams,first,last)
        if expected>MAX:
            with self.assertRaisesRegex(ValueError,"inconsistent clock"):
                model.solve()
        else:
            result=model.solve()
            self.assertEqual(result.drop,expected)
            model.check(result)

    def test_small_event_enumeration(self):
        rows=tuple(Read(d,t,c,locked) for d,t in ((0,9),(0,0),(1,0),(1,1))
                   for c in (1,4) for locked in (False,True))
        for x,y in product(rows,repeat=2):
            self.compare(((x,),(y,)),9,13)
        rng=Random(27144646)
        for _ in range(60):
            series=tuple(tuple(rng.choice(rows) for _ in range(rng.randrange(1,3))) for _ in range(2))
            self.compare(series,9,13)
        for a,b,c in product(rows[:4],repeat=3):
            self.compare(((a,),(b,),(c,)),9,11)

    def test_no_synthetic_snapshot(self):
        x,y=Read(0,8,20),Read(0,2,40)
        self.assertEqual(Model([[x],[y]],0,9).solve().drop,0)
        self.assertEqual(Model([[replace(x,fixed=True)],[replace(y,fixed=True)]],0,9).solve().drop,20)
        self.assertEqual(Model([[x]*3,[y]*3],0,9).solve().drop,20)

    def test_reset_before_date(self):
        sync=Read(0,9,10,True)
        data=[sync,Read(0,0,11),Read(1,0,12,True)]
        r=Model([data],9,12).solve()
        self.assertEqual((r.drop,r.positions[1][1]),(0,11))
        self.assertEqual(Model([[Read(0,3,MAX),Read(0,4,0)]],0,9).solve().drop,MAX)

    def test_exact_lower_evidence(self):
        model=Model([[Read(0,3,10)]*3,[Read(0,7,2)]*3],0,9)
        r=model.solve()
        self.assertEqual(r.drop,8)
        for bad in (replace(r,drop=7),replace(r,positions=r.positions[:-1]),
                    replace(r,lower=Rejection("clock",r.lower.chain[:-1])),
                    replace(r,lower=Rejection("stream",(2,5))),
                    replace(r,positions=((0,10,0),)+r.positions[1:])):
            with self.assertRaises(ValueError):
                model.check(bad)
        with self.assertRaises(ValueError):
            model.check_lower(r.drop,r.lower)

    def test_dropping_rows_cannot_strengthen(self):
        a=(Read(0,2,6),Read(0,2,6),Read(0,5,12),Read(0,5,13))
        b=(Read(0,8,5),Read(0,8,6),Read(0,8,6))
        limit=Model([a,b],0,9).solve().drop
        for i in range(len(a)):
            self.assertLessEqual(Model([a[:i]+a[i+1:],b],0,9).solve().drop,limit)

    def test_extremes_against_all_insertions(self):
        domain=(Read(0,1,1),Read(0,2,2),Read(0,3,3),Read(0,2,1,True))
        for a,b in product(domain,repeat=2):
            inputs=((a,b),)
            if exhaustive(inputs,0,4):
                continue
            low,high=Model(inputs,0,4).monotone_envelopes(0,4)
            for t,(x,y) in enumerate(zip(low,high,strict=True),1):
                allowed=[c for c in range(5) if exhaustive((*inputs,(Read(0,t,c,True),)),0,4)==0]
                self.assertEqual(allowed,list(range(x.count,y.count+1)))
        with self.assertRaisesRegex(ValueError,"endpoint"):
            Model([[Read(0,3,8)]],0,4).monotone_envelopes(0,7)
