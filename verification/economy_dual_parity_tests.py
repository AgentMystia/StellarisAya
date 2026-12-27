"""The full comparison fixes the v1 forced-entry flag witness but not costs."""
from collections import Counter
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import economy_dual_parity as bench


class Parity(TestCase):
    def test_thue_morse_gate(self):
        observed=bench.proof.parity()["local_before_transfer"]
        for n in range(1,8193):
            k=0
            while n>k and ((4*(n-k))&255).bit_count()&1:
                k+=1
            self.assertEqual(k,observed[n%64])
            self.assertLessEqual(k,2)

    def test_receipts(self):
        trace=bench.PLAN.with_name("economy-dual-parity.json").read_bytes()
        self.assertEqual(bench.build.digest(trace),
                         "5b8e3d8b91befdbc4de4cd5fc01e3c505d10f1332ec94e3dd48ac795e310af5d")
        data=json.loads(trace)
        proof=(bench.PLAN.parents[1]/"evidence/economy-dual-parity.json").read_bytes()
        self.assertEqual(bench.build.digest(proof),data["plan"]["proof"])
        cert=json.loads(proof)
        self.assertEqual(cert["parity"],bench.proof.parity())
        for key in ("F","T"):
            self.assertEqual(cert["entries"][key]["empty"],{"0xde0aff":6,"0xde0da2":1})
            for site,row in cert["entries"][key]["checks"].items():
                self.assertEqual(row["scans"]["totals"],
                                 dict(ordinary=1312,publication=807,late_hit=784,fault=784,
                                      old_witness=1,all_residues=195))
                for mode in ("None","0","11"):
                    group=cert["signals"][mode]
                    self.assertEqual(group[key]["signals"],group["O"]["signals"])
                    if mode!="None":
                        self.assertEqual(group[key]["counts"][site],1728)
        self.assertEqual(cert["entries"]["F"]["checks"]["econ_category"],
                         cert["entries"]["T"]["checks"]["econ_category"])
        rows=bench.summarize(data)
        for mode,site,role,wins,losses in (
            ("ordinary","category","F",71,29), ("ordinary","category","T",66,23),
            ("ordinary","resource","F",0,56), ("ordinary","resource","T",0,16),
            ("amounts","category","F",65,47), ("amounts","category","T",85,45),
            ("amounts","resource","F",32,77), ("amounts","resource","T",48,32),
        ):
            pairs=[r["pairs"][role+"/O"] for k,r in rows[mode].items() if k.startswith(site+"/")]
            self.assertEqual(Counter(x["direction"] for x in pairs),
                             Counter(faster=wins,slower=losses,mixed=len(pairs)-wins-losses))
        changed=deepcopy(data)
        changed["runs"][2]["key"]="T"
        with self.assertRaisesRegex(ValueError,"changed work order"):
            bench.summarize(changed)
