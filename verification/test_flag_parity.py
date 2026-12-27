"""The parity dispatch needs the real positive-count range, including in fault fixtures."""
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import flag_parity as runner
from . import flag_parity as proof


class ParityTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=json.loads(runner.CERT.read_bytes())

    def test_natural_range(self):
        d=self.data
        self.assertEqual((d["original"],d["parent"]),(proof.ORIGINAL,proof.PARENT))
        self.assertEqual(d["incoming"]["rel32"],0)
        self.assertEqual(len(d["inherited"]),13)
        self.assertTrue(all(r["status"]=="unsat" for r in d["inherited"].values()))
        self.assertEqual(d["faults"]["count"],10720)
        self.assertEqual(set(d["variants"]),{"P","Q"})
        self.assertNotEqual(*(v["predicate"] for v in d["variants"].values()))
        for k,v in d["variants"].items():
            self.assertEqual(v["signals"]["output"],d["faults"]["output"])
            self.assertEqual(v["events"],dict(after=130,insert=130,erase=130,normal=1203,last=66,fault=264))
            self.assertEqual(v["proof"]["paths"]["branches"],4)
            self.assertEqual({q:t["status"] for q,t in v["proof"]["queries"].items()},
                             dict(full_successors="unsat",positive="unsat",zero_even="unsat",
                                  domain_needed="sat",low_not_enough="sat"))
            edge=v["controls"]["boundary"]
            self.assertEqual(edge["before"][1],edge["p"]+1)
            self.assertEqual(edge["trial"],[hex(proof.MISS),1] if k=="P" else [hex(proof.HELPER),0])
            self.assertGreaterEqual(edge["e"],1<<32)
            for name,n,old,bad in (("low",257,hex(proof.HIT),hex(proof.MISS)),
                                    ("direction",1,hex(proof.MISS),"fault")):
                r=v["controls"][name]
                self.assertEqual((r["count"],r["stock"],r["control"],r["wrong"]["status"]),(n,old,bad,"sat"))

    def test_order(self):
        for row in runner.ORDERS:
            self.assertCountEqual(row,runner.KEYS)
        for col in zip(*runner.ORDERS,strict=True):
            self.assertEqual([col.count(k) for k in runner.KEYS],[2]*6)

    def test_short_counterexample(self):
        data=json.loads((runner.PLAN.parent/"flag-parity.json").read_bytes())
        self.assertEqual(len(data["runs"]),72)
        summary=runner.summary(data)
        table=runner.results(data)
        self.assertEqual(len(table),78)
        for k,n in (("P",18),("Q",20)):
            self.assertFalse(summary["eligible"][k])
            self.assertEqual(summary["controls"][k+"/O"],
                             dict(faster=n,slower=4,mixed=68-n,warnings=14))
            for name,row in summary["live"].items():
                self.assertEqual([row[k][r]["direction"] for r in ("O","Z8","R")],
                                 ["faster","faster","slower"],name)
                self.assertTrue(-64<row[k]["O"]["median_pct"]<-61)
            mixed=table["control/4094/7/mixed"][k]["O"]
            self.assertEqual((mixed["direction"],mixed["slow"]),("slower",12))
            self.assertGreater(mixed["median_pct"],57)
            self.assertEqual(table["control/4094/1/mixed"][k]["O"]["direction"],"mixed")
        broken=deepcopy(data)
        broken["runs"][10]["group"]+=1
        with self.assertRaisesRegex(ValueError,"incomplete group"):
            runner.results(broken)
        broken=deepcopy(data)
        broken["programs"]["Q"]["test"]=broken["programs"]["P"]["test"]
        with self.assertRaisesRegex(ValueError,"duplicate"):
            runner.results(broken)
