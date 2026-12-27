"""Replay status, extent, publication and mutation claims without private saves."""
import json
from pathlib import Path
from unittest import TestCase

from patcher import ORIGINAL,V25RA,build,flag_page
from . import flag_page_layout as layout,flag_page_native as native
from .flag_page_cases import hooks


HOME=Path(__file__).resolve().parents[1]


def report():
    return json.loads((HOME/"evidence/flag-page.json").read_bytes())


class Product(TestCase):
    def test_word_offsets(self):
        for key in flag_page.VARIANTS:
            width=2*int(key[1:])
            for offset in range(4096):
                for base in (0,(1<<64)-4096):
                    start=base+offset
                    last=(start+width)%(1<<64)
                    self.assertEqual(bool(last&(4096-width)),start>>12==last>>12)
        self.assertEqual([i[1] for i in hooks(4093,3)],[4093,4095,4094,4096,4097])

    def test_saved_and_signals(self):
        proof=report()
        self.assertEqual((proof["original"],proof["parent"]),(ORIGINAL,V25RA))
        self.assertEqual(proof["inherited"],build.digest((HOME/"evidence/proof-v25ra.json").read_bytes()))
        reference=proof["reference"]
        self.assertEqual((reference["keys"],reference["total"]),(93,1116))
        self.assertEqual([s["length"] for s in reference["saves"]],[14,38,54,60,60,60])
        self.assertEqual(len(reference["updates"]),6)
        for name,signals in reference["updates"].items():
            self.assertEqual(len(signals),10)
            self.assertEqual(set(signals),{1} if name.endswith("/move_only") else {0,1})
        for k,(size,digest) in layout.TARGETS.items():
            entry=proof["products"][k]
            self.assertEqual(entry["target"]["image"],digest)
            self.assertEqual(entry["target"]["width"],size)
            self.assertEqual(entry["signals"],dict(positions=5+size,gaps=141628,entries=147533,ranges=2))
            self.assertEqual(entry["parent_calls"],reference)
            self.assertEqual(entry["frames"]["counts"]["extended"],1)
            self.assertEqual(entry["frames"]["counts"]["moved"],164)
            self.assertEqual(entry["independent"]["rows"],1271416)
            self.assertEqual(entry["metadata"]["overlaps"],0)
            self.assertEqual(entry["edges"]["inputs"],proof["edges"]["inputs"])
            self.assertEqual(len(entry["controls"]),7)
            self.assertEqual(entry["data"]["actual_rip_operands"],0)

    def test_origins_and_controls(self):
        proof=report()
        self.assertEqual(set(proof["products"]),set(flag_page.VARIANTS))
        for k,r in proof["products"].items():
            paths=r["path"]
            lanes=int(k[1:])
            self.assertEqual(paths["instructions"],paths["reached"])
            self.assertEqual(int(paths["locations"][0],16),layout.HEAD)
            self.assertEqual(len(paths["locations"]),lanes+2)
            self.assertEqual(len(paths["queries"]),lanes+5)
            self.assertEqual({x["status"] for x in paths["queries"].values()},{"unsat"})
            self.assertEqual(r["observations"],dict(after=519,remove=519,publish=519,
                                                   normal=2853,fault=592,last=584))
            bad=r["negative"]
            self.assertEqual(set(bad),{"early","address","page","flags","cursor","count"})
            self.assertEqual({x["check"]["status"] for x in bad.values()},{"sat"})
            self.assertEqual(bad["flags"]["registers"],["eflags"])
            self.assertIn("rip",bad["page"]["registers"])
            self.assertFalse(bad["page"]["stop"] or bad["page"]["reads"])

    def test_native(self):
        data=report()["faults"]
        self.assertEqual(data["sources"],[build.digest(p.read_bytes()) for p in
                                          (native.BASE_SOURCE,native.SOURCE)])
        self.assertEqual(len(list(native.expected())),data["per_image"])
        self.assertEqual(data["per_image"],1232)
        self.assertEqual(data["lengths"],list(native.SIZES))
        rows=data["records"]
        self.assertEqual({k:z["product"] for k,z in rows.items()},
                         dict(original=ORIGINAL,**{k:t[1] for k,t in layout.TARGETS.items()}))
        self.assertEqual(len({z["runner"] for z in rows.values()}),4)
        self.assertEqual(len({z["output"] for z in rows.values()}),1)
