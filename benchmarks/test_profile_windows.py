import unittest

from . import profile_windows as p


class TestProfileWindows(unittest.TestCase):
    def test_half_open_clipping_and_loss(self):
        x=p.bounds("2307.03.17",100,160_000_000_100,50,170_000_000_000)
        self.assertEqual(x["fixed"],(100,150_000_000_100))
        self.assertNotEqual(x["fixed"],x["year"])
        self.assertEqual(p.bounds("2311.01.01",100,104,90,114)["fixed"],(100,104))
        pts=[(100,12,0),(101,13,5)]
        report=p.account(pts,(100,110),(50,108))
        self.assertEqual((report["overruns"],report["unobserved_ns"],report["complete"]),(5,2,False))
        for extra in [(101,11,0),(108,12,0),(102,0,0),(103,14,-1)]:
            with self.assertRaises(ValueError):
                p.account(pts+[extra],(100,110),(50,108))

    def test_no_interpolation(self):
        polls=[dict(begin=x,end=x+1,state=dict(ai=1,workers=0,day=72,tick=t))
               for x,t in [(1,1),(4,1),(8,3),(13,2)]]
        segments=p.parts(polls,1,14)
        counts,active=p.divide([(k,1,0) for k in range(15)],segments)
        self.assertEqual(counts,dict(outside=6,same=2,advanced=3,reversed=4))
        self.assertEqual([x[0]for x in active],[5,6,7])
        with self.assertRaises(ValueError):
            p.parts(polls[::-1],1,14)

    def test_external_and_helpers_kept(self):
        c=dict(groups={"x":dict(samples=7,original_region=2,helper=5)},
               detail={"a":dict(family="x",samples=2),"b":dict(family="x",samples=5)})
        self.assertEqual(p.check_groups(12,dict(stellaris=12,other=8),c,20),
                         dict(denominator=20,in_groups=7,remaining_main=5,external=8))
        c["groups"]["x"]["helper"]=6
        with self.assertRaises(ValueError):
            p.check_groups(12,dict(stellaris=12,other=8),c,20)

    def test_boundary_polls_uninterpolated(self):
        polls=[dict(begin=i,end=i+2,state=dict(ai=1,workers=0,day=i,tick=0)) for i in (2,6,11,20)]
        q=p.boundary(polls,1,30,12)
        self.assertEqual([q[k]["index"]for k in ("before","overlap","following")],[1,2,3])
        self.assertEqual(q["before"]["day"],6)
        self.assertEqual(set(p.boundary(polls,1,30,10)),{"before","following"})
        self.assertEqual(set(p.boundary(polls,1,30,30)),{"before"})
        self.assertEqual(set(p.boundary(polls,1,30,2)),{"following"})
        del q["overlap"]
        with self.assertRaisesRegex(ValueError,"skipped"):
            p.validate_boundary(q,4,29,11)
