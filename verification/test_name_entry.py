"""Verify both table thresholds and retain the explicit first, last and large-table controls."""
from copy import deepcopy
import json
from unittest import TestCase

from benchmarks import name_entry as times
from . import name_entry_path as paths


class Placement(TestCase):
    def test_steps(self):
        query=paths.symbolic()
        self.assertEqual(len(query),7)
        self.assertEqual(len([v for v in query.values() if v=="unsat"]),5)
        self.assertEqual(query["negative_low"],"sat")
        self.assertEqual(query["negative_unsigned"],"sat")

    def test_placement(self):
        m=times.manifest()
        self.assertEqual(m["programs"]["J"],m["programs"]["O"]|dict(image=m["parent"]))
        for key,entry in m["variants"].items():
            plan=entry["manifest"]
            self.assertEqual(plan["symbols"]["low"],0x10761f7)
            self.assertEqual(plan["symbols"]["clamp"],0x10761d8 if key=="H" else 0x10761d0)
            self.assertEqual(entry["instructions"]["induction"]["sizes"],paths.symbolic())
            self.assertEqual(len(entry["instructions"]["negative"]),7)
            self.assertEqual(entry["access"]["counts"]["different_code"],496)
            self.assertEqual(entry["access"]["counts"]["other"],65)
            self.assertEqual(entry["access"]["counts"]["length"],300 if key=="H" else 960)
            self.assertEqual(entry["access"]["clamp"],84)
            self.assertEqual(entry["native"]["events"]["counts"],dict(normal=18080,failed=2112,
                changed=2112,published=1056,next_fault=96,stack_diff=0,flags=0))
            self.assertEqual(entry["earlier"]["motion"]["calls"],1806)
            self.assertEqual(entry["earlier"]["country"]["queries"],76381)
            self.assertEqual(entry["references"]["metadata"]["overlaps"],0)
            self.assertEqual(entry["frames"]["info"]["entries"],147533)
            self.assertEqual(entry["readelf"]["common"],147532)
            self.assertEqual(entry["readelf"]["extra"],4)
            self.assertEqual(entry["frames"]["native"]["signal_positions"],
                             plan["stop"]-paths.gate.country.HELPER+paths.HIT-paths.route.SITE)

    def test_distinct_programs(self):
        p=times.manifest()["programs"]
        self.assertEqual(len({r["executable"] for r in p.values()}),3)
        self.assertEqual(len({r["input"] for r in p.values()}),1)
        self.assertEqual(times.RESULTS[-7:],((4,4),)*5+((0,1),(4,4)))

    def test_nineteen_workloads(self):
        source=json.loads(times.FILE.read_bytes())
        data,comparison,choice=times.review(source)
        self.assertEqual(len(source["runs"]),32)
        self.assertEqual(len(data),19)
        self.assertIsNone(choice)
        for k in "HD":
            self.assertFalse(comparison[k]["main"])
            self.assertEqual(comparison[k]["losses"],{"O":[],"J":[]})
            self.assertIn("sixteen",comparison[k]["warnings"]["J"])
            for name in ("none","scattered"):
                for base in "OJ":
                    row=data[name][base+k]
                    self.assertEqual((row["slower"],row["direction"]),(0,"mixed"))
                    self.assertGreater(data[name][base]["spread"],abs(row["median"]))
        for mode in ("identity","drop","work","label"):
            altered=deepcopy(source)
            if mode=="identity":
                altered["programs"]["D"]["image"]="0"*64
            elif mode=="drop":
                altered["runs"][0]["tasks"].pop()
            elif mode=="work":
                altered["runs"][2]["tasks"][0][1]-=1
            else:
                altered["runs"][1]["tag"]="H"
            with self.assertRaises(ValueError,msg=mode):
                times.review(altered)
