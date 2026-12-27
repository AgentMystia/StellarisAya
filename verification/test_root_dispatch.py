"""J's control split, mapped preambles and process crossing."""
from collections import Counter
from itertools import product
import json
import unittest

from benchmarks import root_dispatch as test
from .root_flow import LOOPS


class DispatchTests(unittest.TestCase):
    def test_boundaries_and_faults(self):
        g = json.loads(test.G.read_bytes())
        j = json.loads(test.PROOF.read_bytes())
        self.assertEqual(j["parent"],g["candidate"])
        self.assertEqual(j["candidate"],test.IMAGES["dispatch"])
        for key in ("proof","controls","cases","frames","signed"):
            self.assertEqual(j[key],g[key])
        self.assertEqual(j["layout"]["roots"],g["layout"]["roots"])
        self.assertEqual(j["faults"]["native"],g["faults"]["native"])
        self.assertEqual(j["faults"]["records_per_image"],342)
        for site in LOOPS:
            self.assertEqual(j["vectors"][site]["inputs"],3214)
            self.assertEqual(j["vectors"][site]["exceptions"],57)
            for role,count in (("stock",4),("final",9)):
                queries = j["registers"][role][site]["checks"]
                self.assertEqual((len(queries),{v["status"] for v in queries.values()}),(count,{"unsat"}))
            self.assertEqual(j["registers"]["negative"][site]["status"],"sat")
        for n,values in j["traces"].items():
            extra = int(int(n)>=1<<63)*2
            self.assertEqual([v-u for v,u in zip(values,g["traces"][n],strict=True)],[0,extra,extra])
        for site in ("root_b","root_c"):
            proof = j["dispatch"][site]
            self.assertEqual(int(proof["wrong_unsigned"],16),LOOPS[site][3]+5)
            self.assertEqual(int(proof["wrong_signed"],16),j["layout"]["roots"][site]["start"])

    def test_preambles(self):
        sheets = {k:test.cases(k)[1] for k in test.LEADS}
        for key in ("v9","guarded","dispatch"):
            self.assertEqual([work["injection"]["divisions"][key][1] for work in sheets.values()],
                             [0,528,528])
            self.assertEqual([work["injection2"]["divisions"][key][1] for work in sheets.values()],
                             [0,429,39])
        for name in sheets["low"]:
            if name not in ("injection","injection2"):
                self.assertEqual(sheets["low"][name],sheets["negative"][name])
                self.assertEqual(sheets["low"][name],sheets["positive"][name])

    def test_crossing(self):
        roles = test.ROLES
        for i,(m,lead,order) in enumerate(test.ORDERS):
            self.assertEqual(test.ORDERS[-1-i],(m,lead,order[::-1]))
            self.assertCountEqual(order,roles)
        for i in range(4):
            self.assertEqual(Counter(row[i] for _,_,row in test.ORDERS),{r:9 for r in roles})
        pairs = Counter((x,y) for _,_,row in test.ORDERS for x,y in zip(row,row[1:]))
        self.assertEqual(pairs,{(x,y):9 for x in roles for y in roles if x!=y})
        for site in "abc":
            cells = {(lead,m.index(site),m[m.index(site)-1]) for m,lead,_ in test.FIRST}
            self.assertEqual(cells,set(product(test.LEADS,range(3),set("abc")-{site})))

    def test_results(self):
        data = json.loads((test.HERE/"root_dispatch.json").read_bytes())
        rows = test.cells(data)
        for group in (test.PRIMARY,test.SECONDARY):
            for lead,count in zip(test.LEADS,(40,0,44),strict=True):
                for site in "abc":
                    after = test.window(rows,"dispatch",lead,site,group)
                    self.assertFalse(any(row["slow"] for row in after))
                before = test.window(rows,"guarded",lead,"c",group)
                self.assertEqual(sum(row["slow"] for row in before),count)
        for lead,ref,expected in (("low","v9",{"b/fourteen","b/alternating2"}),
                                  ("positive","stock",{"b/negative"}),("positive","v9",{"b/negative"})):
            comparisons = test.comparisons(rows,lead,"dispatch",ref)
            self.assertEqual({k for k,v in comparisons.items() if v["direction"]=="slower"},expected)
        data["records"][0]["lead"]="negative"
        with self.assertRaisesRegex(ValueError,"order or times"):
            test.validate(data)
