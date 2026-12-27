"""Verify public joint receipts against independently exercised components."""
import json
from pathlib import Path
from unittest import TestCase

from patcher import ORIGINAL,angle_product,build,fourth_cost,year_hot
from . import economy_dual


HERE=Path(__file__).resolve().parents[1]/"evidence"


class Combination(TestCase):
    def test_layout(self):
        files=[]
        for width in (8,16):
            record=json.loads((HERE/f"joint-scan-{width}.json").read_bytes())
            files.append(record)
            timing=json.loads((HERE.parent/"benchmarks/year-hot.json").read_bytes())
            stock=json.loads((HERE/"economy-dual.json").read_bytes())
            separate=json.loads((HERE/f"year-hot-Y{width}.json").read_bytes())
            self.assertEqual(record["modifier"],separate["candidate"])
            self.assertEqual(record["modifier"],timing["roles"][f"Y{width}"]["image"])
            self.assertEqual(record["economy"],stock["programs"][f"B{width}"]["pieces"])
            self.assertEqual((record["original"],record["motion"],record["width"]),
                             (ORIGINAL,angle_product.PRODUCT,width))
            self.assertEqual(record["frames"]["original"],147531)
            extra=record["frames"]["added"]
            self.assertEqual({int(k,16) for k in extra},{
                build.CODE,*year_hot.TARGETS.values(),*economy_dual.AT.values()})
            self.assertEqual(extra[hex(build.CODE)],{"bytes":fourth_cost.PLAN.width,"cfa":128})
            last=0
            for a in sorted(int(k,16) for k in extra):
                self.assertGreaterEqual(a,last)
                last=a+extra[hex(a)]["bytes"]
            self.assertEqual(sum(r["bytes"] for r in extra.values()),record["frames"]["positions"])
            self.assertEqual(record["edges"]["guarded_bytes"]+fourth_cost.PLAN.width,
                             record["frames"]["positions"])
            self.assertGreaterEqual(record["edges"]["edges"],6)
            self.assertEqual(len(record["rejected"]),5)
            self.assertEqual(len(record["code"]["regions"]),8)
            self.assertEqual(set(record["economy"]),set(economy_dual.SITES))
            for name,v in record["economy"].items():
                self.assertEqual(v["start"],hex(economy_dual.AT[name]))
                self.assertEqual(v["size"],extra[v["start"]]["bytes"])
                self.assertEqual(v["width"],width)
                for pc,h in v["changes"].items():
                    self.assertEqual(record["code"]["regions"][pc]["identity"],h)
        self.assertEqual(len({ORIGINAL,angle_product.PRODUCT,
            *(r["modifier"] for r in files),*(r["product"] for r in files)}),6)
        self.assertNotEqual(files[0]["code"]["fast"],files[1]["code"]["fast"])
