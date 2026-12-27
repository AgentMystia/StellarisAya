"""Jcb retains exact C, shortens tiny B and rejects the extra positive jump."""
import json
import unittest

from benchmarks import root_dispatch_c as parent, root_dispatch_cb as test
from . import root_dispatch_cb as proof
from .root_flow import LOOPS


class WholeWordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jc = json.loads(parent.PROOF.read_bytes())
        cls.new = json.loads(test.PROOF.read_bytes())

    def test_machine_controls(self):
        self.assertEqual(self.new["candidate"],test.IMAGES["dispatch"])
        self.assertEqual(self.new["parent"],self.jc["candidate"])
        for key in ("controls","faults","frames","cases","signed","references","dispatch"):
            self.assertEqual(self.new[key],self.jc[key])
        self.assertEqual(self.new["proof"]["guarded"],self.jc["proof"])
        self.assertEqual(self.new["layout"]["roots"],self.jc["layout"]["roots"])
        self.assertEqual(self.new["faults"]["records_per_image"],342)
        for site in LOOPS:
            v = self.new["vectors"][site]
            self.assertEqual((v["inputs"],v["exceptions"]),(3215,57))
            for role,count in (("stock",4),("final",9)):
                checks = self.new["registers"][role][site]["checks"]
                self.assertEqual((len(checks),{r["status"] for r in checks.values()}),(count,{"unsat"}))
                if site!="root_b":
                    self.assertEqual(checks,self.jc["registers"][role][site]["checks"])
            self.assertEqual(self.new["registers"]["negative"][site]["status"],"sat")
        self.assertEqual(self.new["edges"]["0x1c2bb6b"],"0x1c2bb7d")

    def test_tiny_terminal_registers_and_flags(self):
        # Ordered as RSI, RAX, RDX, status flags. At n=3 the comparison
        # is strict. Otherwise it sets ZF and PF.
        cases = [[1,3,1,68],[1,4,2,0],[2,4,2,68],[2,4,2,68],[2,5,2,68],[2,5,2,68]]
        for n,expected in enumerate(cases,2):
            row = self.new["entry"][str(n)]
            self.assertEqual(row["terminal"],expected)
            self.assertEqual(row["instructions"],18)
        for n,counts in self.new["traces"].items():
            self.assertEqual([b-a for a,b in zip(counts,self.jc["traces"][n],strict=True)],
                             [0,int(2<=int(n)<8),0])

    def test_initial_shifts(self):
        sign = 1<<63
        entries = self.new["entry"]
        for n in (8,1<<31,(1<<32)-1,1<<32,(1<<40)-1,1<<40,sign-1):
            item = entries[str(n)]
            self.assertEqual(item["upper_word"],n>>32)
            self.assertNotIn("signed_divisor",item)
        for n in (sign,sign+1,sign+3,2*sign-2,2*sign-1):
            item = entries[str(n)]
            self.assertEqual(item["signed_divisor"],n>>1)
            self.assertNotIn("upper_word",item)
        self.assertEqual(entries[str(sign)]["cmp2"] & 0x880,0x800)
        self.assertEqual(entries[str(sign+3)]["cmp2"] & 0x880,0x80)
        mutants = self.new["mutations"]
        self.assertEqual(len(mutants),6)
        self.assertEqual(mutants["old upper shift"]["wrong_rsi"],1)
        self.assertEqual(mutants["signed SAR"]["wrong_rsi"],0xc000000000000000)
        self.assertEqual(mutants["small bias"]["wrong_rsi"],1)

    def test_rejected_jump(self):
        data = json.loads(test.PROOF.with_name("dispatch_cb_witness.json").read_bytes())
        self.assertEqual([data["images"][k] for k in ("stock","v9","jc","jcb")],list(test.IMAGES.values()))
        witness = data["rows"][str(proof.WITNESS)]["instructions"]
        self.assertEqual(witness,dict(stock=366,v9=34,jc=34,jcb=34,rejected=35))
        for k in range(36,61,2):
            n = (1<<k)-1
            observed = data["rows"][str(n)]["instructions"]
            self.assertEqual((observed["v9"],observed["jcb"],observed["rejected"]),(34,34,35))

    def test_warning_criteria(self):
        data = json.loads(test.PREVIOUS.read_bytes())
        previous = parent.cells(data)
        self.assertEqual(set(test.warnings(previous,"dispatch")),set(test.COUNTERS))
        self.assertEqual(test.warnings(previous,"dispatch"),parent.warnings(previous))
        with self.assertRaisesRegex(ValueError,"control image"):
            test.fixed_controls(data)

    def test_new_processes(self):
        data = json.loads((test.HERE/"root_dispatch_cb.json").read_bytes())
        rows = test.cells(data)
        for role,count in (("guarded",7),("dispatch",12)):
            self.assertEqual(len(test.warnings(rows,role)),count)
            for lead in test.LEADS:
                for names in (test.PRIMARY,test.SECONDARY):
                    for site in "abc":
                        self.assertFalse(any(w["slow"] for w in test.window(rows,role,lead,site,names)))
        for role,expected in (("guarded",[9,11,11,12,12,12]),("dispatch",[7,11,11,0,0,0])):
            counts = [sum(x>0 for x in test.comparisons(rows,lead,role,ref)[case]["changes"])
                      for lead,ref,case in test.COUNTERS]
            self.assertEqual(counts,expected)
        warnings = test.warnings(rows,"dispatch")
        for lead,count in zip(test.LEADS,(12,11,11),strict=True):
            for target in ("stock","v9"):
                self.assertEqual(warnings[lead,target,"b/negative_min"][0],count)
        data["groups"]["positive"]["images"]["guarded_abc"]["executable"] = "changed"
        with self.assertRaisesRegex(ValueError,"different control"):
            test.fixed_controls(data)


if __name__=="__main__":
    unittest.main()
