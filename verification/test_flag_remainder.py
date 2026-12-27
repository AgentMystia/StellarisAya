"""The two preserved POPs, the next read and short input warnings are all binding."""
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import flag_remainder as run
from . import flag_remainder as proof


class RemainingCount(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=json.loads(run.CERT.read_bytes())
        cls.costs=json.loads(run.PLAN.with_name("flag-remainder.json").read_bytes())

    def test_transitions_and_faults(self):
        d=self.report
        self.assertEqual((d["original"],d["parent"]),(proof.ORIGINAL,proof.PARENT))
        self.assertEqual(d["source"],proof.build.digest(proof.SOURCE.read_bytes()))
        self.assertEqual(len(d["inherited"]),13)
        self.assertEqual(d["faults"]["count"],10720)
        self.assertEqual(d["exits"]["cases"],20510)
        self.assertEqual(set(d["variants"]),set(proof.LIMITS))
        self.assertEqual(len({v["helper"] for v in d["variants"].values()}),1)
        self.assertEqual(len({v["predicate"] for v in d["variants"].values()}),2)
        for k,v in d["variants"].items():
            self.assertEqual(v["signals"]["output"],d["faults"]["output"])
            self.assertEqual((v["exits"]["cases"],v["exits"]["flags"]),(20510,0x44))
            self.assertEqual(v["events"],dict(normal=1299,fault=272,last=68,insert=194,erase=194,after=194))
            cuts=v["proof"]["paths"]["cuts"]
            self.assertEqual(set(cuts),{hex(x) for x in (proof.HEAD,proof.HIT,proof.POP,proof.HELPER)})
            verdict={i:x["status"] for i,x in v["proof"]["queries"].items()}
            self.assertEqual(verdict,dict(all_clear="unsat",exchange_no_auxiliary_carry="unsat",
                increasing="unsat",outside="sat",preserve_entry="unsat",visible="unsat"))
            self.assertEqual(v["connecting"]["join"]["z8_entry"]["status"],"unsat")
            self.assertEqual(len(v["connecting"]["exits"]),3)
            bad=v["controls"]
            self.assertEqual(bad["add"]["flags"],["0x10202","0x10206"])
            self.assertEqual(bad["add"]["native"],288 if k=="L8" else 456)
            self.assertEqual(bad["restore"]["diff"],{"rcx":["0xa","0x9"]})
            self.assertEqual(bad["swap"]["native"].split()[:4],["1","0","1","0"])
            self.assertTrue(all(x["witness"]["status"]=="sat" for x in bad.values()))

    def test_short_tables(self):
        d=self.costs
        self.assertEqual(len(d["runs"]),72)
        for place in zip(*run.ORDERS,strict=True):
            self.assertEqual([place.count(k) for k in run.KEYS],[2]*6)
        decision=run.summary(d)
        timing=run.results(d)
        for k,fast,slow,warnings in (("L8",12,3,25),("L16",11,0,19)):
            self.assertEqual(decision["controls"][k+"/O"],
                             dict(faster=fast,slower=slow,mixed=72-fast-slow,warnings=warnings))
            self.assertFalse(decision["eligible"][k])
            for row in decision["live"].values():
                self.assertEqual((row[k]["O"]["direction"],row[k]["O"]["slow"]),("faster",0))
                self.assertTrue(-63<row[k]["O"]["median_pct"]<-59)
                self.assertGreater(row[k]["R"]["median_pct"],80)
        group=timing["control/4094/7/mixed"]
        self.assertLess(group["L16"]["O"]["median_pct"],1)
        self.assertEqual(timing["control/4094/14/miss"]["L8"]["O"]["direction"],"slower")
        broken=deepcopy(d)
        broken["programs"]["L16"]["pieces"]["scan"]="0"*64
        with self.assertRaisesRegex(ValueError,"unverified"):
            run.results(broken)
