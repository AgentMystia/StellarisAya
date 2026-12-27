"""Rd's signed boundaries, zero extension, minimum division count and controls."""
import json
import unittest

from benchmarks import direct_root as test
from . import direct_root as proof
from .root_flow import LOOPS


class DirectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rd=json.loads(test.PROOF.read_bytes())
        cls.rb=json.loads(test.parent.PROOF.read_bytes())

    def test_bytes_and_paths(self):
        data=self.rd
        self.assertEqual((data["candidate"],data["parent"]),
                         (test.IMAGES["dispatch"],test.IMAGES["guarded"]))
        for key in ("cases","controls","damage","dispatch","faults","forced_native","frames",
                    "vectors","references","boundaries","history","signed"):
            self.assertEqual(data[key],self.rb[key])
        self.assertEqual(data["layout"]["roots"],self.rb["layout"]["roots"])
        self.assertEqual(data["proof"]["parent"],self.rb["proof"])
        self.assertEqual(data["projection"]["0x1c2bb75"],"0x1c2bb7d")
        self.assertEqual(data["projection"]["0x1c2bb7a"],"0x1c2bbab")
        for site in LOOPS:
            for role,count in (("stock",4),("final",11 if site=="root_b" else 9)):
                checks=data["registers"][role][site]["checks"]
                self.assertEqual((len(checks),{r["status"] for r in checks.values()}),(count,{"unsat"}))
                if site!="root_b":
                    self.assertEqual(checks,self.rb["registers"][role][site]["checks"])
            self.assertEqual(data["registers"]["negative"][site]["status"],"sat")
        for key,now in data["traces"].items():
            n=int(key)
            delta=0 if n<8 else -2 if n<1<<63 else 2
            self.assertEqual([a-b for a,b in zip(now,self.rb["traces"][key],strict=True)],[0,delta,0])

    def test_first_flags_and_ranges(self):
        for key,row in self.rd["entry"].items():
            n=int(key)
            if n<2:
                self.assertNotIn("cmp8",row)
                self.assertEqual((row["after"],row["before"]),(4,4))
                continue
            flags=row["cmp8"]
            self.assertEqual(bool(flags&1),n<8)
            self.assertEqual(bool(flags&128)==bool(flags&2048),8<=n<1<<63)
            if n<8:
                self.assertEqual(row["zero_extended"],n+4)
                self.assertEqual(row["after"],18)
            elif n<1<<63:
                self.assertEqual(row["upper"],n>>32)
                self.assertEqual(row["after"],row["before"]-2)
            else:
                self.assertEqual(row["first_divisor"],n>>1)
                self.assertGreaterEqual(row["divisions"],33)
                self.assertEqual(row["after"],row["before"]+2)
        for v,bits in ((7,0x800),(8,0x80)):
            self.assertEqual(self.rd["entry"][str((1<<63)+v)]["cmp8"]&0x880,bits)
        mutations=self.rd["mutations"]
        self.assertEqual(len(mutations),10)
        self.assertEqual(mutations["narrow CMP"]["rsi"],6)
        self.assertEqual(mutations["truncated negative"]["rsi"],4)
        self.assertEqual(mutations["small into signed"]["destination"],"0x1c2bb85")

    def test_earliest_exception(self):
        minimum=proof.earliest()
        self.assertEqual(minimum,self.rd["proof"]["minimum"])
        self.assertEqual(minimum["minimum_saved"],118)
        chain=minimum["chain"]
        self.assertEqual(len(chain),33)
        for before,after in zip(chain,chain[1:]):
            self.assertGreater(before,0)
            s=before-(1<<63)//before
            self.assertEqual(after,s//2 if s>=0 else -((-s)//2))
        record=self.rd["entry"][str(minimum["first_fault"])]
        self.assertTrue(record["fault"])
        self.assertEqual((record["divisions"],record["after"]),(33,277))
        self.assertEqual(self.rd["retry"]["classes"],self.rb["retry"]["classes"])
        self.assertEqual(self.rd["retry"]["faults"],57)
        for case in self.rd["retry"]["cases"].values():
            self.assertEqual(case["current"]-case["previous"],2)

    def test_prior_warnings_and_identical_counts(self):
        old=test.parent.cells(json.loads(test.PREVIOUS.read_bytes()))
        self.assertEqual(set(test.warnings(old,"dispatch")),set(test.FOCUS))
        self.assertTrue(set(test.FOCUS)<set(test.old_warnings()))
        self.assertEqual(len(test.old_warnings()),18)
        for lead in test.LEADS:
            self.assertEqual(test.SPEC.cases(lead),test.parent.SPEC.cases(lead))

    def test_direct_timings(self):
        data=json.loads((test.HERE/"direct_root.json").read_bytes())
        rows=test.cells(data)
        alerts=test.warnings(rows,"dispatch")
        self.assertEqual({k:v[0] for k,v in alerts.items()},{("low","stock","b/retrain"):11})
        for role,totals in (("stock",(171,0)),("v9",(97,0)),("guarded",(20,6))):
            directions=[p["direction"] for lead in test.LEADS for p in
                        test.comparisons(rows,lead,"dispatch",role).values()]
            self.assertEqual((directions.count("faster"),directions.count("slower")),totals)
        counts=[]
        for lead,ref,case in test.FOCUS:
            item=test.comparisons(rows,lead,"dispatch",ref)[case]
            counts.append(sum(d>0 for d in item["changes"]))
        self.assertEqual(counts,[10,10,7,7,7,5])
        for lead in test.LEADS:
            for names in (test.PRIMARY,test.SECONDARY):
                for site in "abc":
                    self.assertFalse(any(x["slow"] for x in test.window(rows,"dispatch",lead,site,names)))
        data["groups"]["low"]["images"]["guarded_abc"]["executable"]="changed"
        with self.assertRaisesRegex(ValueError,"different executable"):
            test.fixed_controls(data)


if __name__=="__main__":
    unittest.main()
