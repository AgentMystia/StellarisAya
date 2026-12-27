"""Preflight checks use no recorded output from an optimized ship function."""
from collections import Counter
import json
from pathlib import Path
from struct import pack
import unittest
from unittest.mock import patch

from benchmarks import year_hot_ship as bench
from patcher import year_hot_ship as patcher
from . import year_hot_ship as verify


def load(path):
    return json.loads((Path(__file__).resolve().parents[1]/path).read_bytes())


class Preflight(unittest.TestCase):
    def test_sizes_and_composition(self):
        self.assertEqual(len(bench.LENGTHS),44)
        self.assertEqual(len(bench.keys()),317)
        for n in (1,4,8,16,31,32,33,47,60,63,64,65,107,108,114,126,214,252):
            for mode in range(8):
                self.assertIn(f"paired/0/{n}/{mode}",bench.keys())
        self.assertEqual(bench.keys()&bench.previous.expected_keys(),
                         {k for k in bench.previous.expected_keys() if k.startswith("ship/")})
        src = bench.source()
        self.assertEqual(src.count("int main("),1)
        self.assertIn("34,36,443,35,41,43,444,42,51,53,445,52",src)
        self.assertNotIn("original_frame",patcher.grouped())
        self.assertNotIn("lookup_",patcher.grouped())

    def test_byte_overflow(self):
        for n in range(1,64):
            q = 0
            for i in range(n):
                self.assertEqual(q,4*i)
                q = (q+4)&255
                self.assertEqual(q==4*n,i+1==n)
        self.assertNotEqual((4*63+4)&255,4*64)

    def test_relocated_data(self):
        raw = bytes.fromhex("48 8b 05 20 00 00 00")
        moved = patcher.relocate(raw,0,len(raw))
        self.assertEqual(moved,raw[:3]+pack("<i",32-patcher.DELTA))
        def op(data,pc):
            item, = verify.rm.DIS.disasm(data,pc)
            return item
        verify.translated(op(raw,0),op(moved,patcher.DELTA))
        for damaged in (raw,bytes([moved[0]^1])+moved[1:]):
            with self.assertRaises(ValueError):
                verify.translated(op(raw,0),op(damaged,patcher.DELTA))
        for data in ("ff d0","eb 03"):
            blob = bytes.fromhex(data)
            with self.assertRaises(ValueError):
                patcher.relocate(blob,0,len(blob))

    def test_signal_matrix(self):
        counts = Counter(k for k,*_ in bench.cases())
        self.assertEqual(set(counts),{"first","second","mask","relation","first_row",
                                     "second_row","count"})
        for n in (32,33,63,64,65,107,108,114,1025,0x7fffffff):
            for group in ("first","second"):
                positions = Counter(q for k,m,q,_ in bench.cases() if k==group and m==n)
                self.assertTrue(all(count==4 for count in positions.values()))
                self.assertEqual(min(positions),int(group=="second"))
                self.assertEqual(max(positions),min(n-1,1025))

    def test_exact_signal_except_selected_pc(self):
        R = bench.base.native.RECORD
        site = patcher.HEAD
        row = [0]*22
        row[15],row[18] = site,14
        row[20:] = [bench.base.native.END,2]
        old = R.pack(*row)
        pc = site+patcher.DELTA
        row[15] = pc
        aliases = {"L63":{"long_faults":{hex(site):hex(pc)}}}
        def check(record,n=64):
            with patch.object(bench,"cases",lambda:iter([("first",n,0,site)])),\
                    patch.object(bench.subprocess,"check_output",lambda *a,**kw:R.pack(*record)):
                return bench.signals(Path("L63/parent"),{"O":old},aliases,{})
        self.assertEqual(check(row),old)
        with self.assertRaises(ValueError):
            check(row,63)
        for idx in range(len(row)):
            wrong = row.copy()
            wrong[idx] ^= 1
            with self.assertRaises(ValueError):
                check(wrong)


class Records(unittest.TestCase):
    def test_checked_entrances(self):
        evidence = [load(f"evidence/year-hot-{k}.json") for k in patcher.VERSIONS]
        for k,receipt in zip(patcher.VERSIONS,evidence,strict=True):
            self.assertEqual(receipt["original"],bench.ORIGINAL)
            self.assertEqual(receipt["base"],bench.angle_product.PRODUCT)
            self.assertEqual(receipt["kind"],k)
            self.assertEqual(receipt["complete"],dict(calls=792,paired_data_events=78366))
            self.assertEqual(receipt["publication"],dict(calls=160,changes_per_call=3,paired_data_events=10832))
            self.assertEqual(receipt["incoming"]["new"]["guarded_bytes"],1217)
            self.assertEqual(receipt["negatives"]["gate"],"0x1ca2af7")
            for name,record in receipt["entry"].items():
                self.assertEqual(record["status"],"sat" if name=="too_large" else "unsat")
            self.assertEqual(receipt["pages"],verify.pages.pages(8))
            self.assertEqual(set(receipt["scans"]),set(patcher.GROUPS))
            for name,site in receipt["scans"].items():
                checks = site["trial"]["answers"]
                self.assertEqual(set(checks),{*map(str,range(8)),"head","tail","post"})
                self.assertTrue(all(r["status"]=="unsat" for r in checks.values()))
                self.assertEqual(site["layout"]["short_matches"],8)
                self.assertEqual(receipt["negatives"][name]["mutated"],site["layout"]["beginning"])
                self.assertEqual(len(site["trial"]["locations"]),10)
        self.assertEqual(evidence[0]["short_faults"],{})
        self.assertEqual(evidence[1]["short_faults"],{"0x1ca2b00":"0x1ca2b02"})
        self.assertEqual(evidence[0]["long_faults"],evidence[1]["long_faults"])
        self.assertEqual(len(evidence[0]["long_faults"]),15)
        self.assertEqual(set(evidence[1]["entry"]),{"positive","empty","byte_cursor","too_large"})

    def test_signal_correspondence(self):
        receipts = load("evidence/year-hot-ship-signals.json")
        expected = Counter(("long" if 63<n<=0x7fffffff else "short")+"/"+mode
                           for mode,n,_,_ in bench.cases())
        self.assertEqual(expected.total(),17899)
        self.assertEqual(set(receipts),{"O","M","L63","T63"})
        for k,total in (("O",0),("M",0),("L63",13205),("T63",15537)):
            receipt = receipts[k]
            self.assertEqual(receipt["reference"],receipts["O"]["raw"])
            self.assertEqual(receipt["raw"]==receipt["reference"],total==0)
            self.assertEqual(sum(receipt["changed"].values()),total)
            self.assertEqual(receipt["counts"],expected)
            aliases = load(f"evidence/year-hot-{k}.json") if total else {}
            for section,pairs in receipt["locations"].items():
                original,changed = pairs[0]
                self.assertEqual(len(pairs),1)
                table = aliases.get(section.split("/")[0]+"_faults",{})
                self.assertEqual(changed,table.get(original,original))
                self.assertEqual(receipt["changed"][section],expected[section]*int(original!=changed))

    def test_timing_pairs(self):
        result = load("benchmarks/year-hot-ship.json")
        roles = result["roles"]
        self.assertEqual(set(roles),set(bench.ROLES))
        self.assertEqual((result["work"],result["cpu"]),(131072,31))
        self.assertEqual(set(result["summary"]),bench.keys())
        for k,record in load("evidence/year-hot-ship-signals.json").items():
            self.assertEqual(roles[k]["program"],record["program"])
            self.assertEqual(roles[k]["signals"],record["reference"])
        self.assertEqual(roles["R"]["image"],bench.RELEASE)
        for k in patcher.VERSIONS:
            self.assertEqual(roles[k]["image"],load(f"evidence/year-hot-{k}.json")["candidate"])
        self.assertEqual({r["outputs"] for r in roles.values()},{roles["O"]["outputs"]})
        orders = []
        for i in range(4):
            forward = list(bench.ROLES[i:]+bench.ROLES[:i])
            orders.extend((forward,forward[::-1]))
        for r,order in zip(result["records"],orders,strict=True):
            self.assertEqual(r["order"],order)
            self.assertEqual(set(r["ns"]),set(order))
            for v in r["ns"].values():
                self.assertEqual(set(v),bench.keys())
        for key,scores in result["summary"].items():
            values = {k:[r["ns"][k][key] for r in result["records"]] for k in bench.ROLES}
            for k in patcher.VERSIONS:
                for origin in bench.ROLES[:3]:
                    self.assertEqual(scores[k][origin],bench.base.paired(values[k],values[origin]))


if __name__=="__main__":
    unittest.main()
