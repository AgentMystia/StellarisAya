"""Independent integer checks of the count precondition, page cut and grouped transitions."""
from collections import Counter
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import economy_dual as bench
from verification import economy_dual_paths as proof


def signed(x, bits):
    return (x+(1 << (bits-1))) % (1 << bits) - (1 << (bits-1))


def compare(x, y, width):
    mask = (1 << width)-1
    a,b = x & mask,y & mask
    val = (a-b) & mask
    return (a < b, (a & 15) < (b & 15), (val & 255).bit_count() % 2 == 0, not val,
            signed(val,width)<0, signed(x,width)-signed(y,width)!=signed(val,width))


class Checks(TestCase):
    def test_initial_compare(self):
        for base in (0,64,128,320,1<<30,(1<<31)-64):
            for n in range(max(1,base),base+64):
                e=4*n
                p=4
                while signed(e,8)>signed(p,8):
                    self.assertEqual(compare(e,p,8), compare(e,p,64))
                    self.assertLess(p,124)
                    p+=4
                if n<32:
                    self.assertEqual(p,e)
                if n in (337,211,212,213):
                    self.assertEqual((e-p)%256,0)
        self.assertNotEqual(compare(276,132,8),compare(276,132,64))
        self.assertTrue(signed(276,8)>signed(132,8))

    def test_resume(self):
        for x in range(4096):
            cap = (-(x+1)) & 4092
            self.assertTrue(4092 <= x+cap <= 4095)
            for d in (1,4,15,16,64,128,1348,4092,4096,(1<<64)-4):
                g = min(cap,d) & -4
                self.assertEqual(g,min(4095-x,d)//4*4)
                if not d%4 and d>g:
                    self.assertTrue(0 <= (x+g+4)%4096 <= 3)
        for end in range(0,256,4):
            for start in range(0,256,4):
                delta=((end-start-4)&252)+4
                self.assertTrue(4<=delta<=256)
                self.assertEqual((start+delta)%256,end)

    def test_proof_and_negative(self):
        results=proof.arithmetic()
        self.assertEqual([k for k,v in results.items() if v["status"]=="sat"],
                         ["direct_flags_counterexample"])

    def test_protocol(self):
        self.assertEqual(len(bench.CASES),416)
        self.assertEqual(len(bench.ORDERS),8)
        for column in zip(*bench.ORDERS,strict=True):
            self.assertEqual(Counter(column),dict.fromkeys(bench.KEYS,2))
        pairs=Counter((a,b) for row in bench.ORDERS for a,b in zip(row,row[1:]))
        self.assertEqual(pairs,{(a,b):2 for a in bench.KEYS for b in bench.KEYS if a!=b})

    def test_recorded_controls(self):
        path=bench.PLAN.with_name("economy-dual.json")
        self.assertEqual(bench.build.digest(path.read_bytes()),
                         "5500fcff9253a59a85215c17e44778b16903b1c6e9fb4ac0d965a5d7a676fd8a")
        data=json.loads(path.read_bytes())
        receipt=bench.PLAN.parents[1]/"evidence/economy-dual.json"
        self.assertEqual(bench.build.digest(receipt.read_bytes()),data["plan"]["proof"])
        cert=json.loads(receipt.read_bytes())
        for key,width in bench.d.WIDTHS.items():
            for name,site in cert["programs"][key]["entries"].items():
                self.assertEqual(len(site["proof"]["status"]), width+8)
                self.assertTrue(all(r["status"]=="unsat" for r in site["proof"]["status"].values()))
                self.assertEqual(site["tests"]["direct"]["different"],["eflags"])
                self.assertEqual(site["tests"]["totals"],
                                 dict(ordinary=1312,fault=784,late_hit=784,publication=807))
                self.assertEqual(site["controls"]["guard"]["registers"],["eflags"])
                self.assertIn("rip",site["controls"]["page"]["registers"])
                for trials in cert["signals"].values():
                    self.assertEqual(trials[key]["output"],trials["O"]["output"])
                    self.assertEqual(trials[key]["count"][name],1728)
        results=bench.summarize(data)
        self.assertEqual(len(results),416)
        for candidate,totals in (("B8",(4,3)),("B16",(4,2))):
            for label,failures in zip(("category","resource"),totals,strict=True):
                selected={name:row["pairs"][candidate+"/O"] for name,row in results.items()
                          if name.startswith(label+"/")}
                failed=[name for name,r in selected.items() if r["direction"]=="slower"]
                self.assertTrue(all(n.endswith("/0") for n in failed))
                self.assertEqual(len(failed),failures)
                self.assertEqual(sum(r["direction"]=="faster" for r in selected.values()),60)
                for distribution in ("miss","mixed","last"):
                    self.assertEqual(selected[f"{label}/{distribution}/337"]["direction"],"faster")
        changed=deepcopy(data)
        changed["runs"][3]["ns"][0]=0
        with self.assertRaisesRegex(ValueError,"wrong timing row"):
            bench.summarize(changed)
        data["runs"].pop()
        with self.assertRaisesRegex(ValueError,"missing process"):
            bench.summarize(data)
