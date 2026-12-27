from copy import deepcopy
from unittest import TestCase

from . import call_order as order
from .cloud_history import load


def motion(i,k,t=100,offset=0):
    return dict(kind="motion",first=100,ordinal=i,tick=t,before=41,after=41,
                input={"x":k},output={"xx":k*k+offset},overlap=0)


class TestOrder(TestCase):
    def test_prefix_and_calls(self):
        a = [motion(0,1),motion(1,2),motion(2,3,101)]
        b = [motion(0,2),motion(1,1),motion(2,3,102)]
        t = order.compare([a,b],(100,140,"motion",3))
        self.assertEqual(t["complete_before"],101)
        self.assertEqual(t["nonempty_complete_ticks"],[dict(index=100,calls=[2,2],
                         same_bag=True,equal=False,unmatched=[0,0])])
        self.assertEqual(t["ordered_changes"],dict(input=2,output=2,position=1))
        self.assertEqual(t["comparisons"]["same_arguments_and_tick"],0)
        self.assertEqual(t["comparisons"]["same_arguments"],1)

    def test_observed_difference_or_missing_field(self):
        a = [motion(0,3),motion(1,1)]
        b = [motion(0,3,offset=1)]
        t = order.compare([a,b],(100,140,"motion",3))
        self.assertEqual(t["contradictory"],[[1,0]])
        self.assertEqual(t["comparisons"]["same_arguments_changed_result"],1)
        self.assertEqual(t["ordered_changes"],dict(output=1,unpaired=1))
        b[0]["uninterpreted"] = 1
        with self.assertRaises(ValueError):
            order.compare([a,b],(100,140,"motion",3))

    def test_references(self):
        inputs = load("cloud-calls")
        results = load("call-order")
        self.assertEqual(order.audit(results,inputs),12)
        k = "2320.03.25"
        first=inputs["runs"][results[k]["runs"][0]]["windows"][1]
        self.assertNotEqual(first["records"],first["ordered"])
        projected=deepcopy(results)
        projected[k]["windows"][1]["sources"][0]=first["ordered"]
        with self.assertRaisesRegex(ValueError,"inconsistent windows"):
            order.audit(projected,inputs)
        self.assertEqual(results[k]["windows"][0]["nonempty_complete_ticks"][0],
                         dict(index=31,calls=[9,9],same_bag=True,equal=False,unmatched=[0,0]))
        for mode in ("hash","order","position","count","multiset"):
            d = deepcopy(results)
            q = d[k]["windows"][0]
            if mode=="hash":
                q["sources"][0] = ""
            if mode=="order":
                d[k]["runs"].reverse()
            if mode=="position":
                q["first"].clear()
            if mode=="count":
                q["comparisons"]["same_arguments"] += 1
            if mode=="multiset":
                q["nonempty_complete_ticks"][0]["same_bag"] = False
            with self.assertRaises(ValueError):
                order.audit(d,inputs)
