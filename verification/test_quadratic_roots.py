"""Independent r, s, z, flags, rejection and work checks for Q."""
import json
from math import isqrt
import unittest

from benchmarks import quadratic_roots as q
from . import quadratic_roots as proof
from .root_flow import LOOPS


class QuadraticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evidence=json.loads(q.PROOF.read_bytes())
        cls.parent=json.loads(q.parent.PROOF.read_bytes())

    def test_thresholds(self):
        table=self.evidence["proof"]
        self.assertEqual(proof.identity(),table["identity"])
        self.assertEqual([table["identity"][k]["status"] for k in ("below","middle","last","one too far")],
                         ["unsat","unsat","unsat","sat"])
        self.assertEqual(table["coefficients"],[[785,831],[836,840]])
        for r in (1,2,3,4,5,65535,100000,3037000499):
            for k in (0,r-1,r,2*r-1,2*r):
                n=r*r+k
                self.assertEqual(r+n//r,isqrt(4*(n+1)))
        for n in range(8,32):
            r=isqrt(n)
            s=r+n//r
            self.assertEqual(table["table"][str(n)],[n*(96-n),r,s,s>>1])
            expected=[r,s,s>>1,0x44 if s>>1==r else 0]
            for site in LOOPS:
                direct=self.evidence["direct"][site]
                self.assertEqual(direct["states"][str(n)],expected)
                self.assertEqual(direct["flags_per_input"],2)
                self.assertEqual(direct["instructions"],26+int(site=="root_c"))
                self.assertEqual(proof.Arithmetic.divisions(site,n),(0,0))
        # The polynomial must stay behind the upper bound.
        self.assertNotEqual((35*(96-35)+836)>>8,isqrt(4*36))

    def test_image_registers_and_faults(self):
        data=self.evidence
        self.assertEqual(data["candidate"],q.IMAGES["dispatch"])
        self.assertEqual(data["parent"],q.IMAGES["guarded"])
        self.assertEqual(data["proof"]["parent"],self.parent["proof"])
        for key in ("signed","dispatch","faults","mutations","references"):
            self.assertEqual(data[key],self.parent[key])
        self.assertEqual(data["frames"],dict(gaps=141628,index_entries=147534,
                         root_ranges=3,signal_positions=945))
        for site in LOOPS:
            row=data["layout"]["roots"][site]
            old=self.parent["layout"]["roots"][site]
            self.assertEqual(row["start"],old["start"])
            self.assertEqual(row["size"],old["size"]+5)
            self.assertEqual(row["positions"]["cold"],old["positions"]["cold"]+5)
            self.assertEqual(data["projected"][site]["size"],30)
            self.assertEqual(int(data["projected"][site]["first_divide"],16),LOOPS[site][3]+5)
            self.assertEqual(data["vectors"][site]["inputs"],3215)
            self.assertEqual(data["vectors"][site]["exceptions"],57)
            for key,count in (("stock",4),("final",9)):
                queries=data["registers"][key][site]["checks"]
                self.assertEqual((len(queries),{v["status"] for v in queries.values()}),(count,{"unsat"}))
            self.assertEqual(data["registers"]["negative"][site]["status"],"sat")
            self.assertEqual(data["controls"][site+"/polynomial"]["changed"],["rax","rdx","eflags"])
            self.assertNotEqual(data["boundaries"][site]["correct"],data["boundaries"][site]["wrong"])
        for key,counts in data["traces"].items():
            self.assertEqual([v-u for u,v in zip(counts,self.parent["traces"][key],strict=True)],
                             [3*int(8<=int(key)<32)]*3)

    def test_work_and_coverage(self):
        self.assertEqual(len(q.old_warnings()),16)
        for lead in q.LEADS:
            rows=q.cases(lead)[1]
            short=weighted=0
            for name,item in rows.items():
                a,b=(item["divisions"][k] for k in ("guarded","dispatch"))
                self.assertEqual(a[1],b[1])
                self.assertGreaterEqual(a[0],b[0])
                short+=a[0]-b[0]
                weighted+=(a[0]-b[0])*item["repeats"]
                if name in q.PRIMARY+q.SECONDARY:
                    self.assertEqual(b,[0,0])
            self.assertEqual((short,weighted),(2088,1531392))

    def test_registered_outcome(self):
        data=json.loads((q.HERE/"quadratic_roots.json").read_bytes())
        rows=q.cells(data)
        for lead in q.LEADS:
            paired=q.comparisons(rows,lead,"dispatch","guarded")
            self.assertEqual({item["direction"] for item in paired.values()},{"mixed"})
            for site in "abc":
                for names in (q.PRIMARY,q.SECONDARY):
                    for role in ("guarded","dispatch"):
                        self.assertFalse(any(w["slow"] for w in q.window(rows,role,lead,site,names)))
        current=q.parent.warnings(rows,"dispatch")
        self.assertEqual(len(current),14)
        self.assertEqual(set(current)-set(q.old_warnings()),
                         {("negative","stock","c/retrain"),("negative","v9","b/eleven")})
        for lead,count in zip(q.LEADS,(11,12,12),strict=True):
            self.assertEqual(current[lead,"stock","b/negative_min"][0],count)
            self.assertEqual(current[lead,"v9","b/negative_min"][0],count)
        data["groups"]["low"]["cases"]["eleven"]["divisions"]["dispatch"][0]=240
        with self.assertRaisesRegex(ValueError,"work or divisions"):
            q.fixed_controls(data)


if __name__=="__main__":
    unittest.main()
