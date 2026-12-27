from hashlib import sha256
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import flag_signed as runner
from . import flag_signed as proof


class NaturalEntry(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=json.loads(runner.CERT.read_bytes())

    def test_all_paths(self):
        d=self.data
        self.assertEqual(d["stock"],proof.ORIGINAL)
        self.assertEqual(d["parent"],proof.PARENT)
        self.assertEqual(len(d["inherited"]),13)
        self.assertTrue(all(v["status"]=="unsat" for v in d["inherited"].values()))
        self.assertEqual(d["incoming"]["rel32"],0)
        observed=d["variants"]
        self.assertEqual(set(observed),{"J","B"})
        self.assertEqual(observed["J"]["helper"],observed["B"]["helper"])
        self.assertNotEqual(observed["J"]["predicate"],observed["B"]["predicate"])
        for k,v in observed.items():
            self.assertEqual(v["tests"],dict(normal=1203,fault=264,last=66,insert=130,erase=130,after=130))
            self.assertEqual(v["queries"],observed["J"]["queries"])
            self.assertEqual(len(v["queries"]),12)
            self.assertEqual({name for name,r in v["queries"].items() if r["status"]=="sat"},
                             {"carry_witness","byte_equal_before_end"})
            negative=v["controls"]
            self.assertEqual(negative["naive"]["flags"],["0x602","0xe83"])
            self.assertEqual(negative["flip"]["changed"],["eflags"])
            self.assertEqual(negative["small"]["failure"],["0x2d7f2f0","0x3829d57"])
            for key in ("flip","small"):
                self.assertEqual(negative[key]["wrong"]["status"],"sat")

    def test_signals(self):
        s=self.data["signals"]
        self.assertEqual(s["source"],sha256(proof.SOURCE.read_bytes()).hexdigest())
        self.assertEqual(s["cases"],10720)
        self.assertEqual(s["cases"],len(list(proof.fault_inputs())))
        for k in ("Z8","J","B"):
            self.assertEqual(s[k]["changes"],0)
            self.assertEqual(s[k]["output"],s["original"]["output"])
        self.assertEqual(s["naive"]["example"],[130,0,297,514,"0x10202","0x10a83"])
        self.assertEqual(s["naive"]["changes"],1488)

    def test_balanced_positions(self):
        for col in zip(*runner.ORDERS,strict=True):
            self.assertEqual([col.count(k) for k in runner.KEYS],[2]*6)
        self.assertEqual(len(runner.baseline()["records"]),78)

    def test_full_country_costs(self):
        data=json.loads((runner.PLAN.parent/"flag-signed.json").read_bytes())
        self.assertEqual(len(data["runs"]),72)
        summary=runner.summary(data)
        table=runner.results(data)
        self.assertEqual(len(table),78)
        for k,fast,warnings in (("J",7,21),("B",8,22)):
            self.assertFalse(summary["eligible"][k])
            self.assertEqual(summary["controls"][k+"/O"],
                             dict(faster=fast,slower=6,mixed=66-fast,warnings=warnings))
            for r in summary["live"].values():
                old=r[k]["O"]
                self.assertEqual((old["direction"],old["slow"]),("faster",0))
                self.assertTrue(-56<old["median_pct"]<-46)
            empty=table["control/0/0/first"][k]["O"]
            self.assertEqual((empty["slow"],empty["direction"]),(12,"mixed"))
            small=table["control/4094/1/mixed"][k]["O"]
            self.assertEqual((small["slow"],small["direction"]),(12,"slower"))
            self.assertGreater(small["median_pct"],20)
        bad=deepcopy(data)
        bad["runs"][2]["times"].pop()
        with self.assertRaisesRegex(ValueError,"incomplete"):
            runner.results(bad)
        bad=deepcopy(data)
        bad["programs"]["B"]["pieces"]["scan"]="0"*64
        with self.assertRaisesRegex(ValueError,"unverified"):
            runner.results(bad)
