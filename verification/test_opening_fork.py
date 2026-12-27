import json
from pathlib import Path
from unittest import TestCase

from .route_frontier import semantics
from .fleet_sequence import at, formula


def load(name):
    return json.loads((Path(__file__).resolve().parents[1]/"evidence"/(name+".json")).read_bytes())


class TestOpeningFork(TestCase):
    def test_four_launches_and_six_pairs(self):
        data=load("opening-fork")
        self.assertEqual(len(set(data["order"])),4)
        rows = data["observations"]
        self.assertEqual([r["negative"] for r in rows],[True,False,False,True])
        self.assertEqual(len(data["pairs"]),6)
        for i,r in enumerate(rows):
            n = int(r["negative"])
            self.assertEqual(r["count"],5593631-2*n)
            self.assertEqual(r["orders"],[8,19-n,19-n])
            for j,s in enumerate(rows[i+1:],i+1):
                same = r["negative"]==s["negative"]
                comparison = data["pairs"][f"{i}{j}"]
                self.assertEqual(comparison["same_layout_sign"],same)
                self.assertEqual(r["sha256"]==s["sha256"],same)
                self.assertEqual(comparison["sync"]["controller"],0)
                self.assertEqual(comparison["sync"]["total"],int(not same))
                self.assertEqual(len(comparison["edits"]),2*int(not same))
                if not same:
                    self.assertEqual(comparison["sync"]["first"],[1984,r["count"],s["count"],True])
                    for edit in comparison["edits"].values():
                        self.assertEqual(edit,dict(field="order_id",fleet=352,offset=12377875,
                                                   size=18315633,values=[r["orders"][2],s["orders"][2]]))

    def test_path_inputs_precede_draws(self):
        data=load("opening-fork")
        for row in data["observations"][2:]:
            neg = int(row["negative"])
            self.assertEqual(row["observed_shared"],54)
            track = row["assignments"]
            self.assertEqual((track["first"],track["records"],track["final"]),(1400,3600,19-neg))
            self.assertEqual(len(track["assignments"]),19-neg)
            for i,item in enumerate(track["assignments"]):
                b,a = item["before"],item["after"]
                self.assertEqual((b["order"],a["assigned"],a["order"]),(i,*at(i,0)))
                self.assertEqual((b["index"],b["count"]),(a["index"],a["count"]))
            hit, = row["routes"]["pairs"]
            self.assertFalse(row["routes"]["complete"])
            self.assertIsNone(hit["result"])
            self.assertEqual(hit["length"],0 if neg else 3)
            self.assertEqual(hit["call"]["positive"],not neg)
            self.assertFalse(hit["call"]["high_match"])
            self.assertEqual(hit["call"]["index"],1913)
            self.assertEqual(hit["call"]["count"],hit["after"])
            self.assertEqual(any(x["before"]["index"]==1913 for x in track["assignments"]),not neg)

    def test_recompute_route_and_order_formulas(self):
        report=load("route-frontier")
        self.assertEqual(report["route"],semantics())
        self.assertEqual(report["assignment"],formula())
        self.assertEqual(report["each"]["calls"],3*report["tested_inputs"])
