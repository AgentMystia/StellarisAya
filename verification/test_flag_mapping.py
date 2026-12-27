from unittest import TestCase
from .cloud_history import load
from . import flag_mapping as m


def row(key,items,n=0):
    return dict(kind="flag",first=1,ordinal=n,tick=2,key=key,items=items,size=len(items))


def records(*samples):
    return [(1,list(samples))]


class MappingTests(TestCase):
    def test_disjoint_domains_and_prediction(self):
        group=records((row(1,[2,3,1,1]),row(7,[2,8,7,7])))
        receipt,table=m.fit(group)
        self.assertTrue(receipt["full"])
        self.assertEqual(receipt["edges"],2)
        self.assertEqual(receipt["stats"]["cells"],3)
        self.assertTrue(m.validate(group,table)["full"])
        groups=records((row(42,[3]),row(42,[8])))
        self.assertTrue(m.validate(groups,table)["full"])
        for pair in [(row(1,[3]),row(1,[8])),(row(7,[3]),row(7,[8])),
                     (row(42,[3]),row(43,[8]))]:
            self.assertFalse(m.validate(records(pair),table)["full"])

    def test_collisions_and_incomplete_observations(self):
        for raw in [records((row(1,[2]),row(3,[3]))),
                    records((row(1,[1]),row(1,[9]))),
                    records((row(65535,[]),row(1,[]))),
                    records((row(1,[1]),row(2,[2])),(row(1,[1]),row(1,[1])))]:
            info,relation=m.fit(raw)
            self.assertFalse(info["compatible"])
            self.assertIsNotNone(info["first"])
            self.assertIsNone(relation)
        for pair in [(None,row(1,[2])),(row(1,[1],1),row(1,[1])),(row(1,[1]),row(1,[1,2]))]:
            self.assertFalse(m.fit(records(pair))[0]["full"])
        with self.assertRaises(ValueError):
            m.fit(records((row(1,[65536]),row(1,[65536]))))

    def test_report(self):
        report=load("flag-mapping")
        self.assertEqual(m.proof(),report["proof"])
        actual=report["report"]
        order=load("call-order")
        self.assertEqual(set(actual),set(order))
        for date,record in actual.items():
            self.assertEqual(record["sources"],order[date]["sources"])
            self.assertEqual(record["combined"]["total"],sum(q["total"]for q in record["segments"]))
            for sample,control in zip(record["segments"],order[date]["windows"][::2],strict=True):
                self.assertEqual(sample["total"],max(control["counts"]))
                self.assertEqual(sample["stats"].get("identical",0),
                                 control["comparisons"]["same_arguments_and_tick"])
                self.assertEqual(sample["covered"],sum(sample["stats"].get(k,0) for k in ["identical","words"]))
        main=actual[m.DATE]
        self.assertEqual(main["prefix"],report["prediction"]["prefix"])
        self.assertEqual(main["segments"][0],report["prediction"]["first_only"])
        self.assertEqual(main["segments"][0]["edges"],2)
        self.assertTrue(main["segments"][0]["full"])
        self.assertFalse(main["prefix"]["full"])
        self.assertEqual(main["prefix"]["first"]["ordinal"],102)
        self.assertFalse(main["combined"]["compatible"])
        self.assertIsNone(main["test"])
        w=report["witness"]
        self.assertEqual(w["executions"],8)
        self.assertTrue(w["same_input"])
        for left,right in w["lookup"]:
            self.assertNotEqual(left,right)
