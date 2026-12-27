"""Cross-check E1 against the stock observations and all recorded process pairs."""
from collections import Counter
from pathlib import Path
import unittest
from unittest.mock import patch

from benchmarks import year_hot_after as bench
from patcher import year_hot_after as builder
from .year_hot_ship_test import load


class DelayedDispatch(unittest.TestCase):
    def test_result_paths(self):
        result = load("evidence/year-hot-E1.json")
        self.assertEqual(result["original"],bench.ORIGINAL)
        self.assertEqual(result["base"],bench.angle_product.PRODUCT)
        self.assertEqual(result["kind"],"E1")
        conditions = {k:r["status"] for k,r in result["entry"]["conditions"].items()}
        self.assertEqual(conditions,dict(empty="unsat",after_first="unsat",bad_1="sat",bad_64="sat"))
        self.assertEqual(result["entry"]["scalar"]["answers"]["tail"]["status"],"unsat")
        self.assertEqual(result["entry"]["scalar"]["top"],hex(builder.REST))
        self.assertEqual(result["paths"],dict(unchanged_search=52,short=40,long=40))
        self.assertEqual(result["short_faults"],{"0x1ca2b00":hex(builder.REST)})
        old = load("evidence/year-hot-L63.json")
        for field in ("long_faults","pages","scans","complete","publication"):
            self.assertEqual(result[field],old[field])

    def test_mapping_has_separate_paths(self):
        self.assertEqual(bench.scope("first",107,0),"original")
        self.assertEqual(bench.scope("first",107,1),"long")
        self.assertEqual(bench.scope("first",63,1),"short")
        self.assertEqual(bench.scope("first",64,1),"long")
        self.assertEqual(bench.scope("second",108,90),"original")
        self.assertEqual(bench.scope("second_after_miss",108,90),"long")
        self.assertEqual(bench.scope("second_after_miss",32,31),"short")
        self.assertEqual(bench.scope("mask",0xffffffff,0),"original")
        self.assertEqual(bench.scope("relation",1,0),"original")

    def test_raw_signal_checks(self):
        record = bench.base.native.RECORD
        head = builder.prior.HEAD
        row = [0]*22
        row[0],row[15],row[18] = 4,head,14
        row[20:] = [bench.base.native.END,2]
        reference = {"O":record.pack(*row)}
        proof = {"E1":load("evidence/year-hot-E1.json")}
        def check(data,n):
            with patch.object(bench,"cases",lambda:iter([("first",n,1,head)])),\
                    patch.object(bench.subprocess,"check_output",lambda *a,**kw:record.pack(*data)):
                return bench.signals(Path("E1/parent"),reference,proof,{})
        row[15] = builder.REST
        self.assertEqual(check(row,63),reference["O"])
        with self.assertRaises(ValueError):
            check(row,64)
        for i in range(22):
            bad = row.copy()
            bad[i] ^= 1
            with self.assertRaises(ValueError):
                check(bad,63)

    def test_signal_groups(self):
        result = load("evidence/year-hot-E1.json")
        records = load("evidence/year-hot-after-signals.json")
        counts = Counter(bench.scope(mode,n,q)+"/"+mode for mode,n,q,_ in bench.cases())
        self.assertEqual(counts.total(),26475)
        self.assertEqual(counts["original/second"],8760)
        self.assertEqual(counts["long/second_after_miss"],6424)
        self.assertEqual(counts["short/second_after_miss"],2152)
        self.assertEqual(set(records),{"O","M","E1"})
        for k,row in records.items():
            self.assertEqual(row["counts"],counts)
            self.assertEqual(row["reference"],records["O"]["raw"])
            self.assertEqual(row["reference"]==row["raw"],k!="E1")
            self.assertEqual(sum(row["changed"].values()),15230 if k=="E1" else 0)
            for mode,pairs in row["locations"].items():
                self.assertEqual(len(pairs),1)
                old,new = pairs[0]
                key = mode.split("/")[0]+"_faults"
                actual = result.get(key,{}).get(old,old) if k=="E1" else old
                self.assertEqual(new,actual)
                self.assertEqual(row["changed"][mode],counts[mode]*int(old!=new))

    def test_timing(self):
        source = load("benchmarks/year-hot-ship.json")
        result = load("benchmarks/year-hot-after.json")
        roles = result["roles"]
        self.assertEqual(set(roles),set(bench.ROLES))
        self.assertEqual(set(source["summary"]),set(result["summary"]))
        self.assertEqual((result["work"],result["cpu"]),(131072,31))
        self.assertEqual(roles["E1"]["image"],load("evidence/year-hot-E1.json")["candidate"])
        for k,row in roles.items():
            self.assertEqual(row["outputs"],source["roles"]["O"]["outputs"])
            if k!="E1":
                self.assertEqual(row["regions"],source["roles"][k]["regions"])
        for k,r in load("evidence/year-hot-after-signals.json").items():
            self.assertEqual(r["program"],roles[k]["program"])
            self.assertEqual(r["reference"],roles[k]["signals"])
        orders = []
        for i in range(4):
            seq = list(bench.ROLES[i:]+bench.ROLES[:i])
            orders.extend((seq,seq[::-1]))
        for pair,order in zip(result["records"],orders,strict=True):
            self.assertEqual(pair["order"],order)
            self.assertEqual(set(pair["ns"]),set(order))
            for v in pair["ns"].values():
                self.assertEqual(set(v),bench.prior.keys())
        for key,row in result["summary"].items():
            nums = {k:[r["ns"][k][key] for r in result["records"]] for k in bench.ROLES}
            for orig in bench.ROLES[:3]:
                self.assertEqual(row["E1"][orig],bench.base.paired(nums["E1"],nums[orig]))


if __name__=="__main__":
    unittest.main()
