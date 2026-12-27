"""Retain rejected predictions and the within-stock whole-save counterexample."""
from pathlib import Path
import json
from unittest import TestCase

from patcher import ORIGINAL,V25RA


EVIDENCE=Path(__file__).resolve().parents[1]/"evidence"


def load(name):
    return json.loads((EVIDENCE/(name+".json")).read_bytes())


class NaturalHistories(TestCase):
    def test_predeclared(self):
        data=load("route2311")
        self.assertFalse(data["endpoints"] or data["groups"]["predictions_hold"])
        self.assertEqual(data["prior"]["first"],[831995,4,24315964,24315962])
        self.assertEqual([item["tag"] for item in data["rows"]],
                         ["eq17O1","eq17RA1","eq17RA2","eq17O2"])
        for i,r in enumerate(data["rows"]):
            self.assertEqual(r["product"],ORIGINAL if i in (0,3) else V25RA)
            self.assertEqual(r["ticks"],3598)
            self.assertFalse(r["as_predicted"])
            self.assertEqual(r["counts"],[35865320,50390925] if i==2 else [35856466,50475419])
            self.assertEqual(r["near"][2],[831995,4,24315964])
            self.assertEqual(r["route"]["targets_recorded"],i>=2)
            self.assertEqual(r["route"]["queries"],120)
            self.assertEqual(r["route"]["predicted"],112)
            auto=r["calendar"]["autosave_2311.07.01"]
            self.assertEqual([p["tick"] for p in auto["positions"]],[4,2])
            self.assertEqual([p["gap_in_observed_stream"] for p in auto["positions"]],[11,0])
            self.assertEqual(auto["gamestate"]["first_byte"],800)
            self.assertTrue(auto["meta"]["equal"])
            self.assertEqual(r["different"],["end","autosaves"] if i==3 else ["autosaves"])

    def test_query_order(self):
        rows={tuple(row["tags"]):row for row in load("route2311")["pairs"]}
        complete=rows["RA2","O2"]
        p=complete["fields"]
        self.assertEqual((p["paired"],p["unpaired"],p["endpoints"]),(120,0,120))
        self.assertEqual(p["changes"],dict(positive=120,systems=74))
        self.assertEqual(p["paths"][0],dict(index=2,step=42,first=12,lengths=[30,31],keys=[58,305]))
        for v in complete["routes"]["result"]["details"]:
            q=v["query"]
            self.assertEqual((q["source"],q["target"],q["fleet"],q["count"]),(83,478,50332335,21894859))
        step=complete["steps"]
        self.assertEqual(step["first"],dict(day=832020,tick=5,index=603,counts=[26287619,26287618],
                                            same_controllers=True))
        self.assertEqual(step["first_controller"]["lag"],295)
        self.assertEqual(rows["O1","O2"]["fields"]["first"],{"positive":49})
        self.assertEqual(rows["O1","O2"]["fields"]["endpoints"],0)
        self.assertEqual(rows["O1","RA1"]["fields"]["changes"],{})
        self.assertIsNone(rows["O1","O2"]["steps"]["first"])

    def test_repeated_original(self):
        a,ra,b,c=load("route2311")["rows"]
        self.assertEqual(a["history"],ra["history"])
        self.assertNotEqual(a["history"],c["history"])
        self.assertEqual(len({r["history"] for r in (a,ra,b,c)}),3)
        evidence=load("fleet-inputs")
        self.assertEqual([a["history"],c["history"]],evidence["histories"])
        all_saves=evidence["archives"]
        self.assertEqual(all_saves["2311.01.01"]["different"],[])
        july=all_saves["autosave_2311.07.01"]
        jan=all_saves["2312.01.01"]
        self.assertEqual(jan["members"],all_saves["autosave_2312.01.01"]["members"])
        self.assertEqual(jan["different"],all_saves["autosave_2312.01.01"]["different"])
        self.assertEqual([p["offset"] for p in july["different"]],[49691138,49691784])
        self.assertEqual([p["offset"] for p in jan["different"]],[49445331,49445977,49773102])
        self.assertEqual([p["values"] for p in jan["different"]],[[5,6],[4,5],[3,5]])
        self.assertEqual([p["handle"] for p in jan["different"]],[268436558]*2+[117441763])
        for record in (july,jan):
            for side,slots in enumerate(record["handles"]):
                current={slot["handle"]:slot for slot in slots}
                for delta in record["different"]:
                    fields=current[delta["handle"]]["fields"]
                    field,=[item for item in fields if item["offset"]==delta["offset"]]
                    self.assertEqual((field["depth"],field["length"],field["value"]),
                                     (delta["depth"],1,delta["values"][side]))
