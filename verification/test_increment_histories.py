"""Check schedule bounds by explicit read, hold, and publication transitions."""
from collections import deque
from copy import deepcopy
from itertools import product
import unittest

if __package__:
    from .increment_histories import MAX, analyze, validate
else:
    from increment_histories import MAX, analyze, validate


def oracle(workers, level, length):
    # Workers are interchangeable. Each occurrence in pending represents
    # a different worker that has read but has not published yet.
    initial = ((),0,())
    todo = deque([initial])
    distance = {initial:0}
    result = {}
    while todo:
        state = todo.popleft()
        word, value, pending = state
        cost = distance[state]
        result[word] = min(result.get(word,cost),cost)
        if len(word)==length:
            continue
        def visit(child, step):
            if child not in distance or distance[child] > cost+step:
                distance[child] = cost+step
                (todo.append if step else todo.appendleft)(child)
        if len(pending)<workers and value<level:
            visit((word,value,tuple(sorted(pending+(value,)))),0)
        for x in set(pending):
            after = list(pending)
            after.remove(x)
            visit((word,x+1,tuple(after)),1)
            visit((word+(x+1,),x+1,tuple(after)),1)
    return result


class Increments(unittest.TestCase):
    def test_exhaust(self):
        cases = {p:oracle(p,4,5) for p in range(1,6)}
        for n in range(1,6):
            for word in product(range(1,5),repeat=n):
                possible = {p:dist[word] for p,dist in cases.items() if word in dist}
                best = min(possible.values())
                peak = min(p for p,total in possible.items() if total==best)
                r = analyze(0,word)
                self.assertEqual((r["minimum_writes"],r["minimum_workers"],r["required_peak"]),
                                 (best,min(possible),peak),word)
                self.assertTrue(validate(0,word,r))
                for p in range(1,6):
                    report = analyze(0,word,workers=p)
                    self.assertEqual(report["possible"],p in possible,(p,word))
                    if report["possible"]:
                        self.assertTrue(validate(0,word,report))
                        self.assertLessEqual(report["lower_bound"],possible[p])
                        self.assertGreaterEqual(report["constructed_writes"],possible[p])

    def test_same_value_and_initial(self):
        for mode in ("reads","changes"):
            r=analyze(7,[7,8,8,8,9],mode=mode,workers=1)
            self.assertEqual(r["sample_positions"],[0,1,1,1,2])
            self.assertTrue(validate(7,[7,8,8,8,9],r))
            self.assertFalse(analyze(7,[8,7],mode=mode)["possible"])
        self.assertFalse(analyze(7,[7])["possible"])
        self.assertEqual(analyze(7,[8,8,8])["minimum_workers"],3)
        self.assertFalse(analyze(7,[8,8,8],workers=2)["possible"])

    def test_width_tradeoff(self):
        full=analyze(0,[2,2,2])
        self.assertEqual((full["minimum_writes"],full["required_peak"]),(4,3))
        limited=analyze(0,[2,2,2],workers=2)
        self.assertEqual((limited["lower_bound"],limited["constructed_writes"]),(5,5))
        self.assertTrue(validate(0,[2,2,2],limited))
        high=analyze(0,[MAX]*3,workers=2)
        self.assertEqual(high["constructed_writes"],MAX+3)
        self.assertTrue(high["exact"] and validate(0,[MAX]*3,high))
        for p in range(1,9):
            top=p*(p+1)//2
            self.assertTrue(analyze(0,[2]*top,workers=p)["possible"])
            self.assertFalse(analyze(0,[2]*(top+1),workers=p)["possible"])

    def test_initial_and_final_are_insufficient(self):
        base=16777626
        for gain in (54,55,56,57):
            last=base+gain
            self.assertEqual(analyze(base,[last])["minimum_writes"],gain)
            for mode in ("reads","changes","writes"):
                r=analyze(base,[last,last-1,last],mode=mode)
                self.assertEqual(r["minimum_writes"],gain+2)
                self.assertTrue(validate(base,[last,last-1,last],r))
                self.assertFalse(analyze(base,[last,last-1,last],mode=mode,workers=1)["possible"])

    def test_large_gaps_and_empty(self):
        for mode in ("reads","changes","writes"):
            r=analyze(MAX,[],workers=0,mode=mode)
            self.assertTrue(r["exact"] and validate(MAX,[],r))
            self.assertEqual(r["minimum_workers"],0)
            self.assertFalse(analyze(MAX,[0],mode=mode)["possible"])
        r=analyze(0,[MAX,1,MAX])
        self.assertEqual(r["minimum_writes"],MAX+2)
        self.assertEqual(len(r["schedule"]),3)
        self.assertTrue(validate(0,[MAX,1,MAX],r))
        self.assertIsNone(analyze(0,[MAX],construct=False)["schedule"])
        with self.assertRaises(ValueError):
            analyze(0,[MAX+1])
        with self.assertRaises(ValueError):
            analyze(0,[1],workers=-1)

    def test_corrupt_schedule(self):
        word=[2,1,3]
        r=analyze(0,word)
        for field,value in (("worker",42),("first",2),("end",12),("read_after",1)):
            broken=deepcopy(r)
            broken["schedule"][0][field]=value
            with self.assertRaises(ValueError):
                validate(0,word,broken)
