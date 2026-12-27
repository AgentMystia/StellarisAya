"""Cross-check two completed products, including the negative-control outcomes."""
import json
from pathlib import Path
from unittest import TestCase

from patcher import ORIGINAL,V26B,band_roots,signed_all
from . import band_math


DIR=Path(__file__).resolve().parents[1]/"evidence"


class Machine(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parent=json.loads((DIR/"band-roots.json").read_bytes())
        cls.compact=json.loads((DIR/"proof-v26b.json").read_bytes())

    def test_provenance(self):
        p,q=self.parent,self.compact
        self.assertEqual((p["original"],p["parent"],p["candidate"]),(ORIGINAL,signed_all.EXPECTED,band_roots.EXPECTED))
        self.assertEqual((q["original"],q["parent"],q["candidate"]),(ORIGINAL,band_roots.EXPECTED,V26B))
        self.assertEqual(q["arithmetic"],band_math.certificate())
        for field in ("roots","paths","arithmetic","faults","forced_native"):
            self.assertEqual(p[field],q[field])
        self.assertEqual(q["mutations"],p["controls"])
        self.assertEqual(q["native"]["signal_positions"],1323)
        self.assertEqual(p["frames"]["signal_positions"],1308)
        self.assertEqual(q["reader"]["rows_including_inherited"],1271416)
        self.assertEqual(q["metadata"]["overlaps"],0)
        self.assertEqual(q["layout"]["size"],75410520)

    def test_native_domains(self):
        x,y=[obj["exhaustive"] for obj in (self.parent,self.compact)]
        self.assertEqual(x["source"],y["source"])
        self.assertEqual(x["stock"],y["stock"])
        self.assertEqual(x["trial"]|dict(source=V26B),y["trial"])
        for group in (x,y):
            self.assertEqual(group["calls"],721800000)
            self.assertEqual(group["flags_mask"],0x8d5)
            for version in ("stock","trial"):
                self.assertEqual(group[version]["exit"],0)
                self.assertEqual([r["inputs"] for r in group[version]["sites"].values()],[120300000]*3)
        self.assertEqual(self.parent["faults"]["records_per_image"],342)
        for force in self.parent["forced_native"].values():
            self.assertEqual((force["overflow"],force["zero"]),(2,4))

    def test_linked_and_mutant_paths(self):
        p=self.parent
        for site in ("root_a","root_b","root_c"):
            paths=p["paths"][site]["queries"]
            self.assertEqual(set(paths),{"high_word","guard_seed_fallback","square_word","terminal"})
            self.assertEqual({q["status"] for q in paths.values()},{"unsat"})
            variants=p["controls"][site]
            self.assertEqual(len(variants),9)
            for key,item in variants.items():
                self.assertEqual(item["test"]["status"],"sat")
                if key in ("lower","upper","fallback"):
                    self.assertNotEqual(*item["divisors"])
                else:
                    self.assertTrue(item["changed"])
            self.assertEqual(p["boundaries"][site]["routes"],dict(direct=6125,fallback=264,unchanged=129))
            self.assertEqual(p["inputs"][site]["exceptions"],57)
            self.assertEqual(self.compact["vectors"][site]["inputs"],7587)
        self.assertEqual(p["traces"]["10000000000"],[41,38,41])
