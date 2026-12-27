from copy import deepcopy
from unittest import TestCase

from .thread_budget import quota, summary


class CpuAccounting(TestCase):
    def setUp(self):
        self.rows = [dict(lo=t,hi=t+2,main=t,ready=4,slices=i,user=i,system=i,hz=100,phase=mode)
                     for i,(t,mode) in enumerate([(101,"start"),(201,"poll"),(301,"poll"),(401,"stop")])]
        self.polls = [dict(begin=t,end=t+1) for t in (199,297)]

    def review(self,rows):
        return summary(rows,105,399,self.polls)

    def test_scopes(self):
        counts = self.review(self.rows)
        self.assertEqual(counts["span_ns"],294)
        self.assertEqual(counts["deltas"],dict(main=300,ready=0,slices=3,user=3,system=3))
        self.assertEqual((counts["start_gap_ns"],counts["end_gap_ns"]),(4,4))
        self.assertEqual(quota(b"usage 12\nperiods 5",b"usage 30\nperiods 7"),dict(usage=18,periods=2))
        with self.assertRaises(ValueError):
            quota(b"usage 2",b"usage 1")

    def test_backwards(self):
        self.rows[2]["ready"] -= 1
        self.assertEqual(self.review(self.rows)["backwards"]["ready"],1)

    def test_bad_endpoint_or_consumer(self):
        for i,k,v in ((0,"hi",120),(-1,"lo",390),(-1,"main",100),(1,"hz",200),(2,"lo",290),
                      (1,"phase","stop"),(1,"user",-1)):
            with self.subTest(i=i,k=k),self.assertRaises(ValueError):
                changed = deepcopy(self.rows)
                changed[i][k] = v
                self.review(changed)
        with self.assertRaises(ValueError):
            self.review(self.rows[1:])
