"""Check Rb's complete branch, signed arithmetic, failure and coverage receipts."""
import json
import unittest

from benchmarks import signed_retry as test
from . import signed_retry as proof
from .root_flow import LOOPS


class SignedRetryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rb=json.loads(test.PROOF.read_bytes())
        cls.q=json.loads(test.parent.PROOF.read_bytes())

    def test_projection_and_frames(self):
        data=self.rb
        self.assertEqual(data["candidate"],test.IMAGES["dispatch"])
        self.assertEqual(data["parent"],self.q["candidate"])
        self.assertEqual(data["proof"]["parent"],self.q["proof"])
        for key in ("history","vectors","faults","dispatch","mutations","references","boundaries","cases"):
            self.assertEqual(data[key],self.q[key])
        self.assertEqual(data["frames"],dict(gaps=141628,index_entries=147534,
                                             root_ranges=3,signal_positions=972))
        self.assertEqual(data["layout"]["size"],987)
        proj=data["projection"]
        self.assertEqual((proj["cfa"],proj["length"],proj["divider"]),(128,27,"0x3829a48"))
        self.assertEqual(proj["jumps"],{"0x1c2bb97":"0x38298e2","0x1c2bba6":"0x3829a40",
                                       "0x3829a54":"0x3829a40","0x3829a56":"0x38298e2"})
        for site in LOOPS:
            item=data["layout"]["roots"][site]
            old=self.q["layout"]["roots"][site]
            self.assertEqual(item["start"],old["start"])
            self.assertEqual(item["size"]-old["size"],27*int(site=="root_c"))
            if site!="root_b":
                self.assertEqual(data["signed"][site],self.q["signed"][site])
            for key,count in (("stock",4),("final",11 if site=="root_b" else 9)):
                checks=data["registers"][key][site]["checks"]
                self.assertEqual((len(checks),{v["status"] for v in checks.values()}),(count,{"unsat"}))
            self.assertEqual(data["registers"]["negative"][site]["status"],"sat")
        signed=data["registers"]["final"]["root_b"]["checks"]
        self.assertTrue({"strict_descent","positive_retry"}<=set(signed))

    def test_natural_descent(self):
        checks=self.rb["retry"]
        self.assertEqual((checks["inputs"],checks["faults"]),(595,57))
        self.assertEqual(set(checks["classes"]),{"one","zero","positive","negative odd","negative even"})
        for item in checks["cases"].values():
            steps=item["divisions"]
            self.assertGreaterEqual(steps,4)
            self.assertEqual(item["private"],steps-2)
            self.assertEqual(item["previous"]-item["current"],4*(steps-3))
        for n,new,old in ((1<<63,285,405),((1<<64)-1,523,767),((1<<64)-1001,499,727)):
            c=checks["cases"][str(n)]
            self.assertEqual((c["current"],c["previous"]),(new,old))
        for key,counts in self.rb["traces"].items():
            delta=4*(proof.bench.calculate(int(key),"stock")[1]-3) if int(key)>=1<<63 else 0
            self.assertEqual([v-u for u,v in zip(counts,self.q["traces"][key],strict=True)],[0,delta,0])

    def test_forced_cuts(self):
        checks={(c["n"],c["y"]):c for c in self.rb["retry"]["forced"]}
        self.assertEqual(set(checks),set(proof.FORCED))
        for n,s,z in ((-1,2,1),(-3,1,0),(-4,0,0),(-6,-1,0),(-8,-2,-1),(-10,-3,-1)):
            item=checks[n,2]
            self.assertEqual((item["first_sum"],item["first_next"]),(s,z))
        for y,h,trap in ((3037000497,-2,None),(3037000498,-1,"overflow"),
                         (3037000499,0,"zero"),(3037000500,0,"zero")):
            item=checks[-(1<<63),y]
            self.assertEqual((item["first_next"],item["trap"]),(h,trap))
        self.assertEqual(checks[-(1<<63),1]["first_sum"],1-(1<<63))
        fields=self.rb["forced_native"]
        self.assertEqual((fields["overflow"],fields["zero"],fields["pc"]),(2,4,"0x1c2bb85"))
        self.assertEqual(fields["divisors"],[3037000498,3037000499,3037000500])

    def test_mutants(self):
        self.assertEqual(self.rb["controls"]["root_b/zero retry"]["spurious_fault"],"0x3829a48")
        bad=self.rb["damage"]
        self.assertEqual(bad["narrow divisor"]["observed"],0)
        self.assertEqual(bad["skip carry"]["observed"],(1<<64)-1)
        self.assertEqual(bad["logical half"]["observed"],1<<62)
        self.assertEqual(bad["JG ignores sign"]["observed"],(1<<64)-1)

    def test_benchmark(self):
        self.assertEqual(len(test.old_warnings()),18)
        for lead in test.LEADS:
            cases=test.SPEC.cases(lead)[1]
            for item in cases.values():
                self.assertEqual(item["divisions"]["guarded"],item["divisions"]["dispatch"])
            for name,steps in zip(test.SIGNED,(33,60),strict=True):
                self.assertEqual(cases[name]["divisions"]["dispatch"],[0,208*steps])
            for name in test.PRIMARY+test.SECONDARY:
                self.assertEqual(cases[name]["divisions"]["dispatch"],[0,0])

    def test_all_records(self):
        data=json.loads((test.HERE/"signed_retry.json").read_bytes())
        rows=test.cells(data)
        expected={(lead,"v9","b/"+name) for lead in ("low","positive")
                  for name in ("eleven","twentysix","thirteen")}
        self.assertEqual(set(test.warnings(rows,"dispatch")),expected)
        for other,totals in (("stock",(174,0)),("v9",(52,6)),("guarded",(8,0))):
            counts=[]
            for lead in test.LEADS:
                pairs=test.comparisons(rows,lead,"dispatch",other)
                counts.extend(p["direction"] for p in pairs.values())
                for case in test.SIGNED:
                    self.assertEqual(pairs["b/"+case]["direction"],"faster")
            self.assertEqual((counts.count("faster"),counts.count("slower")),totals)
        for t in range(len(test.ORDERS)):
            self.assertLess(rows["dispatch",t,"b","negative_min"],70)
            self.assertGreater(rows["guarded",t,"b","negative_min"],70)
        data["groups"]["negative"]["images"]["guarded_bac"]["executable"]="other"
        with self.assertRaisesRegex(ValueError,"different executable"):
            test.fixed_controls(data)


if __name__=="__main__":
    unittest.main()
