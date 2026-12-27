"""Exhaust integer schedules independently of the clock interval algorithm."""
from itertools import product
from random import Random
import unittest

if __package__:
    from .clock_bounds import clock_bounds, replay_bounds, witness
    from .observation_bisimulation import clock_phases, replay_window
else:
    from clock_bounds import clock_bounds, replay_bounds, witness
    from observation_bisimulation import clock_phases, replay_window


def schedules(rows, column):
    ranges = [range(row[column], row[column+1]+1) for row in rows]
    return [s for s in product(*ranges) if list(s) == sorted(s)]


def seconds(period, start, schedule):
    return tuple((start+t)//period for t in schedule)


def first_difference(a, b):
    return next((i for i, (x,y) in enumerate(zip(a,b,strict=True)) if x != y), None)


def intervals(points):
    """Only used for the tiny independently enumerated domains."""
    merged = []
    for p in sorted(points):
        if merged and p == merged[-1][1]:
            merged[-1][1] += 1
        else:
            merged.append([p,p+1])
    return merged


def outcomes(period, rows, tape):
    a, b = schedules(rows,0), schedules(rows,2)
    if tape:
        # Include the integers on either side of any feasible start.
        q = tuple(row[4] for row in rows)
        starts = range(min(q)*period-max(r[1] for r in rows)-1, (max(q)+1)*period+2)
    else:
        starts = range(period)
    result = {}
    for start in starts:
        left = {seconds(period,start,s) for s in a}
        right = {seconds(period,start,s) for s in b}
        if tape:
            left.intersection_update({q})
        diffs = {first_difference(x,y) for x in left for y in right}
        if diffs:
            result[start] = diffs
    return result


def summarize(period, count, cases):
    def where(predicate):
        return intervals(x for x, labels in cases.items() if predicate(labels))

    def each(predicate):
        rows = {}
        for i in range(count):
            spans = where(lambda labels:predicate(i,labels))
            if spans:
                rows[i] = spans
        return rows

    return dict(period=period, domain=intervals(cases),
                possible_equal=where(lambda labels:None in labels),
                guaranteed_equal=where(lambda labels:labels == {None}),
                possible_first=each(lambda i,labels:i in labels),
                guaranteed_first=each(lambda i,labels:labels == {i}),
                forced_by=each(lambda i,labels:None not in labels and max(labels)<=i))


def width(spans):
    return sum(b-a for a,b in spans)


class ClockBounds(unittest.TestCase):
    def compare(self, period, rows, *, tape=False, examples=False):
        cases = outcomes(period, rows, tape)
        expected = summarize(period, len(rows), cases)
        fn = replay_bounds if tape else clock_bounds
        actual = fn(period, iter(rows))
        self.assertEqual(actual, expected, (period, rows))
        if not tape and cases:
            # Covering every phase is also characterized by the existence
            # of a single *elapsed* schedule common to both sides.
            a, b = set(schedules(rows,0)), set(schedules(rows,2))
            self.assertEqual(actual["possible_equal"] == actual["domain"], bool(a & b))
            self.assertEqual(actual["guaranteed_equal"] == actual["domain"], len(a | b)==1)
        if examples:
            for start, goals in cases.items():
                for first in (None, *range(len(rows))):
                    sample = witness(period, rows, start, conditioned=tape, first=first)
                    self.assertEqual(sample is not None, first in goals, (rows, start, first))
                    if sample is not None:
                        a, b = sample
                        self.assertIn(tuple(a), schedules(rows,0))
                        self.assertIn(tuple(b), schedules(rows,2))
                        left, right = seconds(period,start,a), seconds(period,start,b)
                        if tape:
                            self.assertEqual(left, tuple(r[4] for r in rows))
                        self.assertEqual(first_difference(left, right), first)
        return actual

    def test_exhaust_two_rows(self):
        ranges = [(a,b) for a in range(3) for b in range(a,3)]
        for a,b,c,d in product(ranges,repeat=4):
            self.compare(2, [a+b,c+d])

    def test_exhaust_three_rows_and_tapes(self):
        ranges = [(0,0),(0,1),(1,1)]
        for a,b,c,d,e,f in product(ranges,repeat=6):
            rows = [a+b,c+d,e+f]
            self.compare(2,rows)
            for tape in ((0,0,0),(0,0,1),(0,1,1),(-1,0,1)):
                self.compare(2,[r+(q,) for r,q in zip(rows,tape,strict=True)],tape=True)

    def test_seeded_witnesses_across_periods(self):
        rng = Random(27144646)
        for i in range(300):
            size = rng.randrange(1,5)
            period = rng.randrange(1,11)

            def ranges():
                lower = [rng.randrange(16) for _ in range(size)]
                if i%3:
                    lower.sort()
                return [(a,a+rng.randrange(3)) for a in lower]

            rows = [a+b for a,b in zip(ranges(), ranges(), strict=True)]
            self.compare(period,rows,examples=True)
            base = rng.randrange(-2*period,2*period+1)
            trace = [r+((base+r[0])//period,) for r in rows]
            self.compare(period,trace,tape=True,examples=True)

    def test_first_mismatch_cannot_rewind(self):
        rows = [(10,10,0,10),(10,10,0,10)]
        for tape in (False,True):
            data = [r+(1,) for r in rows] if tape else rows
            r = self.compare(10, data, tape=tape, examples=True)
            self.assertEqual(r["possible_first"],{0:[[0,10]]})
            self.assertEqual(r["possible_equal"], [[0,10]])
            self.assertEqual(r["guaranteed_equal"], [])
        self.assertIsNone(witness(10,rows,4,first=1))

    def test_any_first_vs_fixed_first(self):
        rows = [(10,10,0,10),(20,20,10,10)]
        for data in (rows, [rows[0]+(1,),rows[1]+(2,)]):
            r = self.compare(10,data,tape=data is not rows,examples=True)
            self.assertEqual(r["possible_first"],{0:[[0,10]],1:[[0,10]]})
            self.assertEqual(r["guaranteed_first"],{})
            self.assertEqual(r["forced_by"],{1:[[0,10]]})
            self.assertEqual(r["possible_equal"],[])

    def test_phase_arcs_wrap_split_and_merge(self):
        rows = [(0,0,0,1),(3,3,4,5),(8,8,9,10)]
        r = self.compare(10,rows,examples=True)
        self.assertEqual(r["possible_equal"], [[0,1],[2,6],[7,10]])
        self.assertEqual(r["guaranteed_equal"], [[2,5],[7,9]])
        self.assertEqual(r["guaranteed_first"], {1:[[6,7]],2:[[1,2]]})
        self.assertEqual(r["possible_first"], {0:[[9,10]],1:[[5,7]],2:[[0,2]]})
        self.assertEqual(r["forced_by"], {1:[[6,7]],2:[[1,2],[6,7]]})
        self.assertEqual(self.compare(10,[(8,8,11,11)])["possible_first"],{0:[[0,2],[9,10]]})
        self.assertEqual(self.compare(10,[(1,7,4,12)])["possible_first"],{0:[[0,10]]})
        self.compare(4,[(1,5,2,3),(2,2,1,6),(0,4,3,3)],examples=True)
        self.compare(1,[(0,2,1,1),(2,2,2,3),(2,3,3,4)],examples=True)

    def test_symmetry_and_whole_period_translation(self):
        rows=[(2,4,2,5),(8,9,9,10),(15,18,18,21)]
        expected=self.compare(7,rows,examples=True)
        self.assertEqual(clock_bounds(7,[(c,d,a,b) for a,b,c,d in rows]),expected)
        shifted=[tuple(k+7*10**16 for k in row) for row in rows]
        self.assertEqual(clock_bounds(7,shifted),expected)
        for first in (None,0,1,2):
            self.assertEqual(witness(7,rows,2,first=first),witness(7,rows,-12,first=first))

    def test_negative_absolute_start_and_epoch_translation(self):
        rows = [(15,17,16,18,0),(21,25,20,26,1)]
        r = self.compare(10,rows,tape=True,examples=True)
        self.assertEqual(r["domain"],[[-15,-5]])
        self.assertEqual(r["possible_equal"],[[-15,-6]])
        self.assertEqual(r["guaranteed_equal"],[[-10,-8]])
        self.assertIsNone(witness(10,rows,-5,conditioned=True))
        for shift in (-30, 10**17):
            shifted = [row[:4]+(row[4]+shift,) for row in rows]
            s = replay_bounds(10,shifted)
            def translate(spans):
                return [[a+10*shift,b+10*shift] for a,b in spans]
            for k in ("domain","possible_equal","guaranteed_equal"):
                self.assertEqual(s[k],translate(r[k]))
            for k in ("possible_first","guaranteed_first","forced_by"):
                self.assertEqual(s[k],{i:translate(v) for i,v in r[k].items()})

    def test_exact_offsets_reduce_to_previous_checks(self):
        left = (0,3,5,19,19,40)
        right = (0,2,7,8,31,60)
        for period in (1,2,5,7,11,25,10**9):
            for a,b in ((left,right),(right,left),(left,left)):
                pairs = list(zip(a,b,strict=True))
                intervals_in = [(x,x,y,y) for x,y in pairs]
                q = seconds(period,-2,a)
                old = clock_phases(period,pairs)
                r = clock_bounds(period,intervals_in)
                self.assertEqual(width(r["guaranteed_equal"]),old["same"])
                self.assertEqual({i:width(v) for i,v in r["possible_first"].items()},old["first"])
                recorded = replay_window(period,zip(a,b,q,strict=True))
                t = replay_bounds(period,[z+(s,) for z,s in zip(intervals_in,q,strict=True)])
                self.assertEqual(t["domain"],[list(recorded["source"])])
                self.assertEqual(t["possible_equal"],[list(recorded["shared"])] if recorded["shared"] else [])
                self.assertEqual({i:width(v) for i,v in t["possible_first"].items()},recorded["first"])
                for result in (r,t):
                    self.assertEqual(result["possible_equal"],result["guaranteed_equal"])
                    self.assertEqual(result["possible_first"],result["guaranteed_first"])

    def test_wide_ranges_and_repeated_seconds(self):
        period = 10**9
        large = period * (1 << 70)
        r = replay_bounds(period,[(0,large,0,large,0)]*53)
        self.assertEqual(r["domain"],[[-large,period]])
        self.assertEqual(r["possible_equal"],r["domain"])
        self.assertEqual(r["guaranteed_equal"],[])
        self.assertEqual(r["possible_first"][0],r["domain"])
        self.assertEqual(r["possible_first"][52],[[period-large,period]])
        self.assertIsNone(witness(period,[(0,large,0,large,0)]*53,-large,conditioned=True,first=52))
        for gap in (period,period+1,large):
            r = clock_bounds(period,[(0,1,gap+1,gap+2)])
            self.assertEqual(r["guaranteed_first"],{0:[[0,period]]})
        self.assertEqual(witness(period,[(0,4,0,4)],-large,first=None),([0],[0]))

    def test_empty_domain_and_malformed_data(self):
        self.assertEqual(self.compare(3,[],examples=True)["guaranteed_equal"],[[0,3]])
        for rows in ([(2,3,0,0),(0,1,0,0)], [(0,3,2,3),(1,2,0,1)],
                     [(0,2,0,1,1),(0,2,0,1,0)], [(0,1,0,1,0),(0,1,0,1,2)]):
            tape = len(rows[0]) == 5
            r = self.compare(3,rows,tape=tape)
            self.assertFalse(any(value for key,value in r.items() if key!="period"))
            self.assertIsNone(witness(3,rows,0,conditioned=tape))
        for t, rows in ((0,[]),(True,[]),(1.0,[]),(2,[(0,1,0)]),(2,[(0,1,-1,0)]),
                        (2,[(2,1,0,1)]),(2,[(0,1,0,1.0)])):
            with self.assertRaises(ValueError):
                clock_bounds(t,rows)
        with self.assertRaises(ValueError):
            replay_bounds(3,[])
        with self.assertRaises(ValueError):
            replay_bounds(3,[(0,0,1,1,None)])
        with self.assertRaises(ValueError):
            witness(3,[(0,1,0,2)],0,first=1)


if __name__=="__main__":
    unittest.main()
