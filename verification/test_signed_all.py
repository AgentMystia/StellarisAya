"""Prove the two new entries, terminal controls and unchanged Rd work."""
import json
import unittest

from benchmarks import signed_all as test
from . import signed_all as proof
from .root_flow import LOOPS


class SignedAllTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.current=json.loads(test.PROOF.read_bytes())
        cls.before=json.loads(test.parent.PROOF.read_bytes())

    def test_projection_and_frames(self):
        data=self.current
        self.assertEqual(data["candidate"],test.IMAGES["dispatch"])
        self.assertEqual(data["parent"],test.IMAGES["guarded"])
        self.assertEqual(data["proof"]["parent"],self.before["proof"])
        for key in ("cases","faults","vectors","references","mutations","boundaries","history"):
            self.assertEqual(data[key],self.before[key])
        self.assertEqual(data["layout"]["size"],1051)
        self.assertEqual(data["frames"],dict(gaps=141628,index_entries=147534,
                                              root_ranges=3,signal_positions=1036))
        projection=data["projection"]
        self.assertEqual((projection["size"],projection["cfa"]),(64,128))
        self.assertEqual(len(projection["jumps"]),12)
        for site in LOOPS:
            row=data["layout"]["roots"][site]
            old=self.before["layout"]["roots"][site]
            retry=proof.RETRY[site]
            self.assertEqual(row["start"],old["start"])
            self.assertEqual(row["size"]-old["size"],64*int(site=="root_c"))
            self.assertEqual(row["signed_retry"],retry)
            self.assertEqual(projection["jumps"][hex(retry+20)],hex(retry))
            self.assertEqual(projection["jumps"][hex(retry+22)],hex(proof.COLD[site]))
            for role,count in (("stock",4),("final",11)):
                checks=data["registers"][role][site]["checks"]
                self.assertEqual((len(checks),{r["status"] for r in checks.values()}),(count,{"unsat"}))
            self.assertEqual(data["registers"]["negative"][site]["status"],"sat")
        self.assertEqual(data["registers"]["final"]["root_b"],self.before["registers"]["final"]["root_b"])

    def test_signed_quotients_and_faults(self):
        self.assertEqual(self.current["proof"]["at_least"],dict(root_a=89,root_b=0,root_c=120))
        for site in LOOPS:
            info=self.current["retry"][site]
            self.assertEqual((info["inputs"],info["faults"]),(595,57))
            self.assertEqual(info["classes"],self.before["retry"]["classes"])
            self.assertEqual(len(info["forced"]),13)
            for item in info["cases"].values():
                d=item["divisions"]
                saved={"root_a":3*(d-3)-1,"root_b":0,"root_c":4*(d-3)}[site]
                self.assertEqual(item["previous"]-item["current"],saved)
            forced=self.current["forced_native"][site]
            self.assertEqual((forced["zero"],forced["overflow"]),(4,2))
            self.assertEqual(forced["pc"],hex(LOOPS[site][3]+5))
            self.assertEqual(self.current["controls"][site+"/zero retry"]["spurious_fault"],
                             hex(proof.RETRY[site]+8))
            self.assertEqual(len(self.current["damage"][site]),4)
        self.assertEqual(self.current["forced_native"]["root_b"],self.before["forced_native"])
        self.assertEqual(len({v["sha256"] for v in self.current["forced_native"].values()}),3)

    def test_counts_and_controls(self):
        for n,new in self.current["traces"].items():
            change=[a-b for a,b in zip(self.before["traces"][n],new,strict=True)]
            if int(n)<1<<63:
                self.assertEqual(change,[0,0,0])
            else:
                d=proof.bench.calculate(int(n),"stock")[1]
                self.assertEqual(change,[3*(d-3)-1,0,4*(d-3)])
        self.assertEqual(len(test.old_warnings()),23)
        for lead in test.LEADS:
            self.assertEqual(test.SPEC.cases(lead),test.parent.SPEC.cases(lead))
        self.assertEqual(test.WIDTH_LABELS,("stock","v9","rd","ra"))
        self.assertEqual(len(test.WIDTH_ORDERS),8)
        for k,row in enumerate(test.WIDTH_ORDERS):
            self.assertEqual(test.WIDTH_ORDERS[k^1],row[::-1])

    def test_preceding_sequences(self):
        data=json.loads((test.HERE/"signed_all_leads.json").read_bytes())
        rows=test.cells(data)
        self.assertEqual(test.warnings(rows,"dispatch"),{})
        self.assertEqual(set(test.warnings(rows,"guarded")),
                         {("low","stock","b/retrain"),("positive","stock","b/retrain"),
                          ("low","stock","b/injection2")})
        for ref,fast in (("stock",189),("v9",62),("guarded",2)):
            items=[]
            for lead in test.LEADS:
                pairs=test.comparisons(rows,lead,"dispatch",ref)
                items.extend(p["direction"] for p in pairs.values())
                if ref!="guarded":
                    for site in "abc":
                        for case in test.SIGNED:
                            self.assertEqual(pairs[site+"/"+case]["direction"],"faster")
            self.assertEqual((items.count("faster"),items.count("slower")),(fast,0))
        for i in range(36):
            for site in "abc":
                self.assertLess(rows["dispatch",i,site,"negative_min"],70)
        data["records"][0]["lead"]="other"
        with self.assertRaisesRegex(ValueError,"order or times"):
            test.cells(data)

    def test_width_records(self):
        data=json.loads((test.HERE/"signed_all_widths.json").read_bytes())
        cases=test.width_summary(data)
        for pair,n in zip(test.WIDTH_PAIRS,(56,60,52,52,2),strict=True):
            d=[p[pair]["direction"] for _,p in cases.values()]
            self.assertEqual((d.count("faster"),d.count("slower")),(n,0))
        for ref,expected in (("stock",set()),("v9",{"root_c/fixed_0"}),
                             ("rd",{"root_b/fixed_7","root_a/gate32","root_b/small_mixed"})):
            warnings={k for k,(_,p) in cases.items() if sum(c>0 for c in p["ra",ref]["changes"])>=7}
            self.assertEqual(warnings,expected)
        for site in LOOPS:
            for ref in ("stock","v9"):
                self.assertEqual(cases[site+"/norm"][1]["ra",ref]["direction"],"faster")
        data["images"]["rd"]["image"]="mutated"
        with self.assertRaisesRegex(ValueError,"width control"):
            test.width_summary(data)


if __name__=="__main__":
    unittest.main()
