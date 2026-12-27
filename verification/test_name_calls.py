"""Recorded stack-top attribution is distinct from an estimate of invocation counts."""
import json
from pathlib import Path
from unittest import TestCase

from patcher import ORIGINAL,angle_product


BASE=Path(__file__).resolve().parents[1]


class LoadedNames(TestCase):
    def test_selection_and_binding(self):
        r=json.loads((BASE/"evidence/name-calls.json").read_bytes())
        previous=json.loads((BASE/"benchmarks/name_exact_proof.json").read_bytes())
        actual=json.loads((BASE/"benchmarks/v25g-u.json").read_bytes())
        self.assertEqual(r["library"],previous["bodies"]["system_copy"])
        self.assertEqual(r["selected"],actual["selection"])
        self.assertEqual(r["save"],actual["save"])
        self.assertEqual([s["image"] for s in r["runs"]],[ORIGINAL,angle_product.PRODUCT])
        self.assertEqual([s["tag"] for s in r["runs"]],["eq27bA","eq27bM"])
        self.assertEqual(len({v["trace"] for v in r["runs"]}),2)
        for v,w in zip(r["runs"],((19858,6054,5720,5637,5469,2684),(19855,6081,5761,5689,5521,2847)),
                       strict=True):
            s=v["samples"]
            self.assertTrue(v["resolved"])
            self.assertEqual(len(v["observations"]),3)
            for o in v["observations"]:
                self.assertTrue(o["matches"])
                self.assertEqual(o["entry"],r["library"]["entry"])
                self.assertEqual(o["build"],r["library"]["build_id"])
                self.assertEqual(o["body"],r["library"]["body"])
                self.assertEqual(o["call"],"7d191732166b35bdb7177641baabc0631bad779362b0f52c520f7b7a1f8ab504")
            self.assertEqual((s["total"],s["modules"]["libc"],s["short_positions"],s["attributed"],
                              s["unequal"],s["second_reads"]),w)
            self.assertEqual(s["total"],sum(s["modules"].values()))
            self.assertEqual(s["attributed"],s["source"]["name"])
            self.assertEqual(s["short_positions"],sum(s["source"].values()))
            self.assertEqual((s["period_ns"],s["missing"],s["lost"]),(503000,0,0))
            self.assertEqual(s["compared"]["equal"],168)
            for key in ("offsets","compared","by_key","by_length"):
                self.assertEqual(sum(s[key].values()),s["attributed"])
            self.assertEqual(s["second_reads"],s["offsets"]["0x33"]+s["offsets"]["0x37"])
            self.assertEqual(set(s["by_key"]),{"25","27","32"})
