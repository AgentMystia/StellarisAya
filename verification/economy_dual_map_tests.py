"""Small scalar transitions, full-width counterexamples and protocol controls."""
from collections import Counter
import json
from unittest import TestCase

from benchmarks import economy_dual_map as b
from . import economy_dual_map as m,economy_dual_map_native as native
from .economy_dual_tests import compare


class Prefix(TestCase):
    def test_archived_map(self):
        trace=b.PLAN.with_name("economy-dual-map.json").read_bytes()
        self.assertEqual(b.build.digest(trace),"56d12a87de1de063d795a692df8a93c7de2bdeb48c80df493d6f4f88e0625f78")
        data=json.loads(trace)
        proof=(b.PLAN.parents[1]/"evidence/economy-dual-map.json").read_bytes()
        self.assertEqual(b.build.digest(proof),data["plan"]["proof"])
        signals=json.loads(proof)["signals"]
        for k in m.LIMITS:
            self.assertNotEqual(signals[k]["raw"],signals["O"]["raw"])
            self.assertEqual(signals[k]["mapped"],signals["O"]["raw"])
        result=b.summarize(data)
        for mode,site,key,wins,losses in (
            ("ordinary","category","M",57,1),("ordinary","category","L",42,0),
            ("ordinary","resource","M",0,24),("ordinary","resource","L",1,2),
            ("amounts","category","M",77,4),("amounts","category","L",32,6),
            ("amounts","resource","M",0,0),("amounts","resource","L",1,0)):
            values=[r["pairs"][key+"/O"]["direction"] for n,r in result[mode].items() if n.startswith(site+"/")]
            self.assertEqual((values.count("faster"),values.count("slower")),(wins,losses))

    def test_short_domain(self):
        for limit in m.LIMITS.values():
            proofs=m.arithmetic(limit)
            self.assertEqual([k for k,v in proofs.items() if v["status"]=="sat"],["wide_counterexample"])
            for n in range(1,limit+1):
                for p in range(4,4*n+1,4):
                    self.assertEqual(compare(4*n,p,32),compare(4*n,p,64))
        self.assertNotEqual(compare(0x100000004,4,32),compare(0x100000004,4,64))

    def test_inputs_cover_both_arms(self):
        rows=list(native.workload())
        self.assertEqual(len(set(rows)),len(rows))
        for name in m.d.SITES:
            for threshold in m.LIMITS.values():
                cases={(avail==0,n>threshold) for site,avail,n,*_ in rows if site==name}
                self.assertEqual(len(cases),4)
        self.assertTrue(all(0<=available<n<=0x7fffffff for _,available,n,*_ in rows))
        self.assertEqual(b.ORDER,("ORML","RLOM","LMRO","MOLR","RLOM","ORML","MOLR","LMRO"))
        for col in zip(*b.ORDER,strict=True):
            self.assertEqual(Counter(col),dict.fromkeys(b.KEYS,2))
