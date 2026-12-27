"""Check when a signed decision suffices to recover the complete historical distance."""
from copy import deepcopy
from fractions import Fraction
from itertools import product
import json
from unittest import TestCase

from benchmarks import late_origin as late


class Distances(TestCase):
    def test_cross_cohort(self):
        history=late.inputs()
        archive=json.loads((late.ROOT/"late-origin.json").read_bytes())
        result=late.audit(archive,history)
        self.assertEqual(result["counts"],{"AA/same":36,"AA/other":9,"AM/same":38,
                                           "AM/other":22,"MM/same":7,"MM/other":8})
        self.assertEqual(result["same_observed_support"],dict(eq11r=True,eq25r=False,pooled=True))
        for name,fraction in (("eq11r",[1,12]),("eq25r",[1,3]),("pooled",[7,30])):
            self.assertEqual(result["distances"][name],dict(sign=fraction,joint=fraction,extra=[0,1]))
        self.assertEqual({r["controllers"] for r in archive["labels"].values()},{248560})
        missing=deepcopy(archive)
        missing["pairs"].pop()
        with self.assertRaisesRegex(ValueError,"missing comparison"):
            late.audit(missing,history)
        duplicate=deepcopy(archive)
        duplicate["pairs"][-1]=duplicate["pairs"][0]
        with self.assertRaisesRegex(ValueError,"repeated pair"):
            late.audit(duplicate,history)
        changed=deepcopy(archive)
        changed["labels"]["eq25rM6"]["positive"]=False
        with self.assertRaisesRegex(ValueError,"wrong label"):
            late.audit(changed,history)

    def test_all_small_laws(self):
        keys=list(product((False,True),range(2)))
        laws=[dict(zip(keys,counts,strict=True)) for counts in product(range(3),repeat=4) if sum(counts)]
        for u in laws:
            for v in laws:
                p,q=sum(u.values()),sum(v.values())
                joint=sum(abs(u[k]*q-v[k]*p) for k in keys)
                sign=abs(sum(u[k]*q-v[k]*p for k in keys if k[0]))
                actual=late.exact(u,v)
                self.assertEqual(Fraction(*actual["joint"]),Fraction(joint,2*p*q))
                self.assertEqual(Fraction(*actual["sign"]),Fraction(sign,p*q))
                self.assertEqual(Fraction(*actual["extra"]),Fraction(joint-2*sign,2*p*q))

    def test_interleaved_signs(self):
        a={(False,0):Fraction(1,2),(True,1):Fraction(1,2)}
        b={(False,0):9,(True,1):1}
        self.assertEqual(late.exact(a,b),dict(sign=[2,5],joint=[2,5],extra=[0,1]))
        c={(False,3):3,(True,4):3}
        self.assertEqual(late.exact(a,c),dict(sign=[0,1],joint=[1,1],extra=[1,1]))
        for law in ({},{(False,3):-1},{(True,1):0},{(True,2):0.125}):
            with self.assertRaises(ValueError):
                late.exact(a,law)
