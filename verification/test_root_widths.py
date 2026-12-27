"""Lock the original historical inputs and balanced control schedule for Rd/Rt."""
from collections import Counter
import json
import unittest

from benchmarks import root_widths as test
from .root_flow import LOOPS


class WidthTests(unittest.TestCase):
    def test_historical_membership(self):
        test.trial.historical_controls()
        test.fixtures.base()
        old=json.loads(test.OLD.read_bytes())
        reference=test.prior.verify_meta(old)
        self.assertEqual(len(reference),81)
        self.assertEqual((len(test.trial.OLD_KEYS),len(test.fixtures.PREVIOUS)),(17,20))
        self.assertTrue(test.trial.OLD_KEYS | test.fixtures.PREVIOUS <= set(reference))

    def test_orders(self):
        self.assertEqual(len(test.ORDERS),8)
        for i,row in enumerate(test.ORDERS):
            self.assertCountEqual(row,test.LABELS)
            self.assertEqual(test.ORDERS[i^1],row[::-1])
        for col in range(4):
            self.assertEqual(Counter(r[col] for r in test.ORDERS),{k:2 for k in test.LABELS})
        pairs=Counter((u,v) for row in test.ORDERS for u,v in zip(row,row[1:]))
        self.assertEqual(pairs,{(u,v):2 for u in test.LABELS for v in test.LABELS if u!=v})

    def test_per_site_receipts(self):
        old=json.loads(test.OLD.read_bytes())
        groups=old["cases"]
        self.assertEqual(sum(v["size"] for v in groups.values()),6212)
        self.assertEqual(sum(v["size"]*v["repeats"] for v in groups.values()),12304384)
        self.assertEqual({k:v["excluded"] for k,v in groups.items() if v["excluded"]},{"unsigned_max":28})
        self.assertEqual(old["history"]["norm"],groups["norm"]["values"])
        self.assertEqual((groups["norm"]["size"],groups["norm"]["repeats"]),(1104,128))
        for label,path in test.PROOFS.items():
            proof=json.loads(path.read_bytes())
            self.assertEqual(proof["candidate"],test.IMAGES[label])
            self.assertEqual(proof["history"],old["history"])
            for key,row in proof["cases"].items():
                self.assertEqual(row,groups[key] | {"divisions":row["divisions"]})
            for case,want in (("threshold",[0,0]),("signed_min",[0,4224]),("unsigned_max",[0,6222]),
                              ("norm",[1247,0]),("long",[143,1486]),("mixed_bands",[104,304])):
                self.assertEqual(proof["cases"][case]["divisions"],{site:want for site in LOOPS})

    def test_full_record(self):
        data=json.loads((test.HERE/"root_widths.json").read_bytes())
        self.assertEqual(len(data["records"]),32)
        results=test.summary(data)
        for pair,fast,warnings in zip(test.PAIRS,(44,46,26,28,0),(5,0,2,0,2),strict=True):
            items=[scores[pair] for _,scores in results.values()]
            self.assertEqual(sum(v["direction"]=="faster" for v in items),fast)
            self.assertFalse(any(v["direction"]=="slower" for v in items))
            self.assertEqual(sum(sum(x>0 for x in v["changes"])>=7 for v in items),warnings)
        for role,old17,old20 in (("rd",7,8),("rt",7,10)):
            for keys,expected in ((test.trial.OLD_KEYS,old17),(test.fixtures.PREVIOUS,old20)):
                pairs=[results[k][1][role,"v9"] for k in keys]
                self.assertEqual(sum(v["direction"]=="faster" for v in pairs),expected)
                self.assertFalse(any(sum(x>0 for x in v["changes"])>=7 for v in pairs))
            for site in LOOPS:
                self.assertLess(results[site+"/norm"][1][role,"stock"]["pct"],-92)
        data["records"][1]["index"]=4
        with self.assertRaisesRegex(ValueError,"process or task order"):
            test.summary(data)


if __name__=="__main__":
    unittest.main()
