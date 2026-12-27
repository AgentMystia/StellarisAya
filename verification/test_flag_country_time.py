"""Keep timings tied to their source histories and to the untouched source order."""
from copy import deepcopy
import json
from pathlib import Path
from unittest import TestCase

from benchmarks import flag_country as country,flag_octet as octet,flag_trace as driver
from verification import flag_octet as code


ROOT=Path(__file__).resolve().parents[1]


def recorded():
    return json.loads((ROOT/"benchmarks/flag-country.json").read_bytes())


class RealCalls(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=recorded()
        cls.summary=country.report(cls.data)

    def test_original_inputs(self):
        self.assertEqual(len(self.data["runs"]),98)
        self.assertEqual(len(self.data["records"]),78)
        self.assertEqual([r["calls"] for r in self.data["records"][:6]],[445,424,424,512,424,424])
        self.assertEqual([r["reads"] for r in self.data["records"][:6]],
                         [132009,126195,125349,151908,126195,125349])
        for r in self.data["records"][:6]:
            self.assertEqual(r["hits"],1)
            self.assertEqual(r["changes_page"],r["calls"]-1)
            self.assertEqual(r["spans"],1)
        self.assertEqual(set(self.summary["live"]),{f"live/{k}/{d}" for k in ("O","Ra")
                                                   for d in (31,1801,3451)})
        for r in self.summary["live"].values():
            for k in ("D","I","L","S"):
                self.assertEqual(r[k]["O"]["direction"],"mixed")
            for k in ("Z8","R"):
                self.assertEqual(r[k]["O"]["direction"],"faster")
                self.assertEqual(r[k]["O"]["slow"],0)
            self.assertTrue(-0.61<r["Z8"]["O"]["change"]<-0.58)
        controls=self.summary["controls"]
        self.assertEqual(controls["Z8"]["O"],dict(faster=16,slower=6,mixed=50,warnings=13))
        self.assertEqual(controls["I"]["O"],dict(faster=2,slower=0,mixed=70,warnings=0))
        self.assertEqual(controls["R"]["O"],dict(faster=15,slower=2,mixed=55,warnings=32))

    def test_controls_not_timing_only(self):
        for field in ("reads","calls","spans","hits","answer","changes_page"):
            data=deepcopy(self.data)
            data["records"][1][field]+=1
            with self.assertRaisesRegex(ValueError,"country input"):
                country.validate(data)
        data=deepcopy(self.data)
        data["runs"][0],data["runs"][2]=data["runs"][2],data["runs"][0]
        with self.assertRaises(ValueError):
            country.report(data)

    def test_cursor_and_signal(self):
        stats=json.loads((ROOT/"evidence/flag-octet.json").read_bytes())
        counter=stats["negative"]
        self.assertEqual((counter["n"],counter["readable"],counter["offset"]),(297,130,3836))
        self.assertEqual(len(counter["native_changed"]),12)
        for key in ("flags","first_native_flags"):
            a,b=[int(x,16) for x in counter[key]]
            self.assertEqual(a^b,0x881)
        self.assertEqual(stats["faults_per_program"],1232)
        self.assertEqual(len(stats["inherited"]),13)
        for name in code.KEYS:
            variant=stats["variants"][name]
            self.assertEqual(variant["cases"],dict(full=612,failed=306,changed=60))
            self.assertEqual(stats["stock_faults"]["output"],variant["signals"]["output"])
            self.assertEqual(variant["changed"]["status"],"sat")
            for q in variant["proof"]["queries"].values():
                self.assertEqual(q["status"],"unsat")
        self.assertEqual(len(octet.ORDERS),len(driver.ORDERS))
        self.assertTrue(all(list(col).count(k)==2 for col in zip(*octet.ORDERS,strict=True) for k in octet.KEYS))

    def test_delayed_dispatch_retains_all_slow_warnings(self):
        data=json.loads((ROOT/"benchmarks/flag-octet.json").read_bytes())
        self.assertEqual(len(data["runs"]),98)
        self.assertEqual(data["records"],self.data["records"])
        summary=octet.summary(data)
        self.assertEqual(summary["live"].keys(),self.summary["live"].keys())
        table=octet.results(data)
        for k,fast in (("ADD",6),("INC",6),("SUB",4)):
            self.assertEqual(summary["status"][k]["O"],
                             dict(faster=fast,slower=0,mixed=72-fast,warnings=8))
            self.assertFalse(summary["status"][k]["passed"])
            for row in summary["live"].values():
                s=row[k]["O"]
                self.assertEqual((s["direction"],s["slow"]),("faster",0))
                self.assertTrue(-0.42<s["change"]<-0.39)
            for size,slow in ((38,13),(54,14)):
                c=table[f"control/0/{size}/miss"][k]["O"]
                self.assertEqual((c["direction"],c["slow"]),("mixed",slow))
                self.assertGreater(c["change"],0.06)
        bad=deepcopy(data)
        bad["runs"][10]["times"].pop()
        with self.assertRaisesRegex(ValueError,"invalid process"):
            octet.results(bad)
        bad=deepcopy(data)
        bad["records"][5]["hits"]+=1
        with self.assertRaisesRegex(ValueError,"unknown inputs"):
            octet.results(bad)
