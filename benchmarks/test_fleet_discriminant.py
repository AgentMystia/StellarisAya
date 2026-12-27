import unittest
from .fleet_discriminant import route_events, assignments, calendar_delta
from .calendar_stream import HEADER, COUNTRY


class TestFleetDiscriminant(unittest.TestCase):
    def test_incomplete_element_width_never_yields_ids(self):
        a = dict(index=1913,point="call",fleet=352,systems=[506,46],
                 positive=False,entry_match=None,high_match=False,low=7)
        b = dict(index=1913,point="return",fleet=352,count=189,path=[911,812,721])
        r = route_events([a,b],0,3599,True,system_ids=False)
        self.assertEqual(r["pairs"][0]["length"],3)
        self.assertIsNone(r["pairs"][0]["result"])
        self.assertFalse(r["complete"])
        for rows in [[a],[b,a],[a,a,b],[a,dict(b,index=1914)],[dict(a,entry_match=True),b]]:
            with self.assertRaises(ValueError):
                route_events(rows,0,3599,True,system_ids=False)

    def test_known_signed_source_and_wrong_branch(self):
        a = dict(index=1,point="plan",fleet=352,entry=True)
        b = dict(index=1,point="call",fleet=352,systems=[506,46],positive=False,
                 entry_match=True,high_match=True,low=7)
        c = dict(index=1,point="return",fleet=352,count=189,path=[46,211,506],system_ids=True)
        got = route_events([a,b,c],0,2,True,system_ids=True)
        self.assertEqual(got["pairs"][0]["result"],[46,211,506])
        with self.assertRaises(ValueError):
            route_events([a,b,c],0,2,False,system_ids=True)
        with self.assertRaises(ValueError):
            route_events([a,b,c],0,2,True,system_ids=False)

    def test_order_slot_lifetime(self):
        a = dict(index=0,point="slot",count=11,fleet=352,order=9)
        b = dict(a,point="before",count=13)
        c = dict(b,point="after",order=10,assigned=9)
        d = dict(a,index=1,count=15,order=10)
        def check(rows):
            return assignments(rows,[11,15],352,[(1,10)])
        self.assertEqual(check([a,b,c,d])["allocation_count"],1)
        for rows in [[a,d],[a,b,c],[a,b,d],[a,b,dict(c,assigned=10),d],
                     [a,b,c,dict(d,fleet=352+2**24)],[a,b,dict(c,count=14),d]]:
            with self.assertRaises(ValueError):
                check(rows)

    def test_does_not_discard_reconverging_rng(self):
        def samples(rng):
            return b"".join(HEADER.pack(792198,i,2,n,1,0,1,0)+COUNTRY.pack(3,4,5,6,7,8,9,0)
                            for i,n in enumerate(rng))
        a,b = samples([4,5,9]),samples([4,7,9])
        d = calendar_delta(a,b)
        self.assertEqual((d["total"],d["first"],d["controller"]),(1,[1,5,7,True],0))
        with self.assertRaises(ValueError):
            calendar_delta(a,samples([4,5]))
