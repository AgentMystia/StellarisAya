"""Keep the accessible-page premise and first-read controls executable."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from unittest import TestCase

from benchmarks import page_scan as bench
from patcher import ORIGINAL,page_scan
from . import page_scan_native,page_scan_paths


HOME=Path(__file__).resolve().parents[1]


def report(key):
    return json.loads((HOME/"evidence"/f"page-scan-{key}.json").read_bytes())


class Pages(TestCase):
    def test_page_offsets_including_wrap(self):
        for width in (4,8,16):
            b=4*width
            for o in range(4096):
                for base in (0,(1<<64)-4096):
                    last=base+o
                    final=(last+b)%(1<<64)
                    guarded=bool(final&(4096-b))
                    self.assertEqual(guarded,final>>12==last>>12)
            self.assertEqual(report("W"+str(width))["pages"],page_scan_paths.pages(width))

    def test_links(self):
        for key in page_scan.VARIANTS:
            d=report(key)
            width=int(key[1:])
            self.assertEqual(d["original"],ORIGINAL)
            self.assertEqual(d["guarded"],key!="F16")
            self.assertEqual(d["boundaries"]["normal"],1173)
            self.assertEqual(d["boundaries"]["faults"],102)
            self.assertFalse(d["boundaries"]["first_fault_context"])
            for site,entry in d["sites"].items():
                original=page_scan.SITES[site][1]
                self.assertEqual(int(entry["patched"],16),original+page_scan.OFFSETS[site])
                self.assertEqual(int(entry["candidate"]["locations"][0],16),original)
                checks=entry["candidate"]["answers"]
                self.assertEqual(len(checks),width+3)
                self.assertEqual({q["status"] for q in checks.values()},{"unsat"})
                changed=d["controls"][site]
                self.assertEqual("page" in changed,key!="F16")
                self.assertEqual({r["condition"]["status"] for r in changed.values()},{"sat"})
                self.assertEqual(d["publications"][site],dict.fromkeys(("left","right","none"),2*width+1))
                case=d["faults"][site]
                self.assertEqual(case["totals"].get("different",0),852 if key=="F16" else 0)
                self.assertIn("rip",case["without_prior_read"]["different"])
                if key!="F16":
                    self.assertFalse(changed["page"]["reads_changed"])
                    self.assertFalse(changed["page"]["exit_changed"])
                    self.assertNotEqual(*changed["page"]["positions"])

    def test_native(self):
        d=report("native")
        self.assertEqual(d["source"],sha256(page_scan_native.SOURCE.read_bytes()).hexdigest())
        self.assertEqual(d["cases"],len(list(page_scan_native.cases())))
        rows=d["records"]
        self.assertEqual(len({v["program"] for v in rows.values()}),5)
        self.assertEqual(rows["stock"]["image"],ORIGINAL)
        for key in page_scan.VARIANTS:
            row=rows[key]
            self.assertEqual(row["image"],report(key)["candidate"])
            if key=="F16":
                self.assertNotEqual(row["output"],rows["stock"]["output"])
                self.assertEqual(row["changes"]["15"],5112)
                self.assertEqual(row["changes"]["16"],5112)
            else:
                self.assertEqual(row["output"],rows["stock"]["output"])
                self.assertEqual(row["changes"],{})
                self.assertEqual(sum(row["equal"].values()),5184)

    def test_old_anchors_and_slow_tail(self):
        raw=json.loads((HOME/"benchmarks/page-scan.json").read_bytes())
        rows=bench.summarize(raw)
        self.assertEqual((len(raw["runs"]),len(rows)),(162,312))
        for key in page_scan.VARIANTS:
            self.assertEqual(raw["programs"][key]["image"],report(key)["candidate"])
            slow=[k for k,v in rows.items() if v[key]["O"]["direction"]=="slower"]
            self.assertTrue(slow)
            self.assertTrue(all("/first/" not in k and int(k.split("/")[-1])<108 for k in slow))
        modified=deepcopy(raw)
        modified["runs"][1]["key"]=modified["runs"][0]["key"]
        with self.assertRaisesRegex(ValueError,"invalid order"):
            bench.summarize(modified)
