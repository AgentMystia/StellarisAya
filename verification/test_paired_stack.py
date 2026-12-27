"""Check independent copy origins, overwritten slots and the full native timings."""
from copy import deepcopy
import json
from pathlib import Path
from unittest import TestCase

from benchmarks import paired_stack as timing
from verification import paired_stack as sites


ROOT=Path(__file__).resolve().parents[1]


class PairedStack(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=json.loads((ROOT/"benchmarks/paired-stack.json").read_bytes())
        cls.table,cls.summary=timing.summary(cls.data)
        cls.proof=json.loads(timing.PROOF.read_bytes())

    def test_origins(self):
        r=self.proof["inputs"]
        self.assertEqual((r["key_calls"],r["copy_calls"],r["merge_calls"]),(20,2,16))
        self.assertEqual(r["cfa"],{"0xa2b3b0":8,"0xa2b3b5":32,"0xa2b3ba":56})
        self.assertEqual(len(r["relations"]),18)
        for after,before in sites.CALLERS.items():
            d=r["relations"][hex(after)]
            self.assertEqual(d["from"],[hex(before)])
            self.assertEqual(d["parent"],hex(timing.base.START))
            for k in ("extra_stores","saved_changes","unaccounted","unknown_jump"):
                self.assertEqual(d[k],[])
        self.assertEqual({n:v["saved_changes"] for n,v in r["relations"].items() if v["saved_changes"]},
                         {"0x22335a3":["rbx"],"0xa380e2":["r15"],"0xf5b56b":["rbp"]})

    def test_six_slots(self):
        self.assertEqual(self.proof["proof"],sites.check_shape())
        self.assertEqual(len({v["signature"] for v in self.proof["variants"].values()}),1)
        for name,r in self.proof["variants"].items():
            c=r["counts"]
            self.assertEqual([c[k] for k in ("restored","events","callbacks","faults")],[2736,23256,608,76])
            self.assertEqual(c["popped_slot"],38)
            self.assertEqual(len(r["overwrites"]),12)
            for mode in ("copy","scaled"):
                for i,reg in enumerate(sites.REGS):
                    self.assertEqual(r["overwrites"][mode+"/"+reg],
                                     dict(slot=16+8*i,changed=[] if name=="G" else [reg]))

    def test_all_rounds(self):
        self.assertEqual(len(self.table),204)
        self.assertEqual(len(self.data["runs"]),72)
        self.assertEqual(len({r["ordered"] for r in self.data["inputs"]["programs"].values()}),1)
        self.assertEqual(self.data["inputs"]["wide_checks"],30)
        for k in "LSG":
            candidate=self.summary[k]
            self.assertFalse(candidate["performance"])
            self.assertEqual(candidate["controlled_interventions"],k=="G")
            for b in "OM":
                counts=candidate["summary"][b]["counts"]
                self.assertEqual(sum(counts.values()),204)
                self.assertEqual(counts.get("slower",0),0 if k=="S" else 4)
                self.assertGreater(self.table["100000/mixed/203"]["compare"][k+"/"+b]["median_pct"],7)
        for changed in ("identity","input","dropped"):
            bad=deepcopy(self.data)
            if changed=="identity":
                bad["provenance"]["images"]["S"]="0"*64
            elif changed=="input":
                bad["runs"][0]["rows"][1][5]^=1
            else:
                bad["runs"].pop()
            with self.assertRaises(ValueError):
                timing.summary(bad)
