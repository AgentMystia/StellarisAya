"""Cross-check default concurrent annual runs without repairing their pairing."""
from pathlib import Path
from unittest import TestCase
import json

from benchmarks.guarded_years import ORDER,PRODUCTS,VISIBLE,summarize
from .test_guarded_history_groups import digest


BASE=Path(__file__).resolve().parents[1]


def recorded(year):
    name="v25g-m"+str(year)
    raw=json.loads((BASE/"benchmarks"/(name+".json")).read_bytes())
    branches=json.loads((BASE/"evidence"/(name+"-forks.json")).read_bytes())
    return raw,branches


class Concurrent(TestCase):
    def group(self,year):
        raw,detail=recorded(year)
        self.assertEqual(raw["summary"],summarize(raw))
        self.assertEqual(raw["mode"],"sim")
        self.assertEqual(raw["products"],PRODUCTS)
        self.assertEqual(digest(raw),detail["screen"])
        self.assertEqual(tuple(detail["order"]),ORDER)
        groups={}
        for row in raw["runs"]:
            key=row["label"]
            groups.setdefault(digest({k:row[k] for k in VISIBLE}),[]).append(key)
            saved=detail["archives"][row["end"]["date"]]
            self.assertEqual(saved["position"][key]["count"],row["end"]["count"])
            self.assertEqual(saved["entries"][key],{k:v["sha256"] for k,v in row["end"]["archive"].items()})
        self.assertEqual(groups,detail["groups"])
        self.assertEqual(sorted(v for tags in detail["groups"].values() for v in tags),sorted(ORDER))
        self.assertEqual(len(detail["separation"]["by_pair"]),15)
        self.assertEqual(len(detail["archives"]),3)
        self.assertEqual(len(raw["content"]["enabled"]),29)
        self.assertEqual(raw["content"]["disabled"],[])
        self.assertEqual(len(raw["content"]["unknown"]),4)
        return raw,detail

    def test_opening(self):
        raw,detail=self.group(2200)
        self.assertEqual([r["seconds"] for r in raw["runs"]],[5.059,4.948,5.230,5.082,4.949,5.015])
        self.assertEqual(len(detail["groups"]),6)
        counts=detail["checkpoint"]
        self.assertEqual([counts[k]["count"] for k in ORDER],
                         [8534385,8534335,8534477,8534550,8534390,8534517])
        self.assertEqual([counts[k]["different"] for k in ORDER],[0,2,2,3,2,1])
        self.assertEqual({counts[k]["controllers"] for k in ORDER},{61})
        self.assertEqual(detail["separation"]["insufficient"],[])
        self.assertIsNone(detail["separation"]["first"])
        self.assertTrue(all(g is None for g in detail["separation"]["by_pair"].values()))
        mid=detail["archives"]["autosave_2200.07.01"]
        self.assertEqual(mid["position"]["A1"],mid["position"]["R2"])
        self.assertEqual(mid["position"]["A1"]["count"],5270828)
        self.assertEqual(mid["against_first"]["R2"]["gamestate"]["changed"],["pop_groups"])
        self.assertTrue(mid["against_first"]["R2"]["meta"]["equal"])
        for k,trend in (("A","mixed"),("R","slower")):
            s=raw["summary"][k]["seconds"]
            self.assertEqual((s["matched"],s["direction"]),(0,trend))
            self.assertIsNone(s["matched_gain_pct"])

    def test_2274(self):
        raw,detail=self.group(2274)
        self.assertEqual(len(detail["groups"]),6)
        self.assertEqual([r["seconds"] for r in raw["runs"]],[32.232,28.047,31.791,44.431,29.351,30.576])
        self.assertEqual([r["inputs"] for r in raw["runs"]],[3,1,3,2,2,2])
        counts=detail["checkpoint"]
        self.assertEqual([counts[k]["count"] for k in ORDER],
                 [1069337796,1069386705,1069324864,1069322913,1069389178,1069309172])
        self.assertEqual([counts[k]["controllers"] for k in ORDER],[60,61,60,60,61,60])
        self.assertEqual([counts[k]["different"] for k in ORDER],[0,28,22,22,26,23])
        for base in ("A","R"):
            stats=raw["summary"][base]["seconds"]
            self.assertEqual((stats["matched"],stats["direction"]),(0,"mixed"))
            self.assertIsNone(stats["matched_change_pct"])
        d=detail["separation"]
        self.assertEqual(d["by_pair"]["R1/A2"],dict(day=818861,gap=21))
        self.assertEqual(d["by_pair"]["A1/A2"],dict(day=818919,gap=7310))
        self.assertEqual((d["largest"]["day"],d["largest"]["gap"]),(819065,57693))
        self.assertEqual(len(d["first"]["connected"]),1)
        self.assertEqual([set(g["tags"]) for g in d["largest"]["connected"]],
                         [{"A1","A2","G1","G2"},{"R1","R2"}])
        summer=detail["archives"]["autosave_2274.07.01"]
        self.assertEqual([summer["position"][k]["tick"] for k in ORDER],[4,4,4,2,4,4])
        self.assertEqual(summer["against_first"]["G2"]["gamestate"]["first_labels"],["tick","tick"])
        for group in detail["archives"]["2275.03.07"]["against_first"].values():
            self.assertEqual(group["gamestate"]["first_labels"],["species_db"]*2)

    def test_2310(self):
        raw,detail=self.group(2310)
        self.assertEqual(len(detail["groups"]),6)
        self.assertEqual([r["seconds"] for r in raw["runs"]],[62.438,55.087,59.315,60.1,54.008,60.594])
        self.assertEqual([r["selections"] for r in raw["runs"]],[2,2,1,1,1,1])
        counts=detail["checkpoint"]
        self.assertEqual([counts[k]["count"] for k in ORDER],
                         [670745121,670692244,670570004,670775655,670692026,670712428])
        self.assertEqual([counts[k]["controllers"] for k in ORDER],[70,70,70,69,69,69])
        self.assertEqual([counts[k]["different"] for k in ORDER],[0,24,30,27,25,26])
        for base,trend in (("A","mixed"),("R","slower")):
            time=raw["summary"][base]["seconds"]
            self.assertEqual((time["matched"],time["direction"]),(0,trend))
            self.assertIsNone(time["matched_change_pct"])
        sep=detail["separation"]
        self.assertEqual(sep["by_pair"]["A1/G2"],dict(day=831871,gap=11451))
        self.assertEqual(sep["by_pair"]["A1/A2"],dict(day=831878,gap=1391))
        self.assertIsNone(sep["by_pair"]["R2/A2"])
        self.assertEqual((sep["largest"]["day"],sep["largest"]["gap"]),(831921,300570))
        self.assertEqual([set(x["tags"]) for x in sep["largest"]["connected"]],
                         [{"A1","R1"},{"G1"},{"G2","R2","A2"}])
        summer=detail["archives"]["autosave_2310.07.01"]
        self.assertEqual({r["tick"] for r in summer["position"].values()},{4})
        for group in summer["against_first"].values():
            self.assertEqual(group["gamestate"]["first_labels"],["species_db"]*2)
        winter=detail["archives"]["autosave_2311.01.01"]
        self.assertEqual([winter["position"][k]["tick"] for k in ORDER],[2,4,2,4,2,4])
        self.assertEqual(winter["against_first"]["A2"]["gamestate"]["first_byte"],800)

    def test_2320(self):
        raw,detail=self.group(2320)
        self.assertEqual(len(detail["groups"]),6)
        self.assertEqual([r["seconds"] for r in raw["runs"]],[66.337,57.326,65.41,66.42,57.766,66.344])
        self.assertEqual({(r["inputs"],r["selections"]) for r in raw["runs"]},{(0,0)})
        counts=detail["checkpoint"]
        self.assertEqual([counts[k]["count"] for k in ORDER],
                         [971534133,971523882,971630692,971794908,971172972,971487085])
        self.assertEqual([counts[k]["controllers"] for k in ORDER],[68,68,69,69,68,68])
        self.assertEqual([counts[k]["different"] for k in ORDER],[0,21,29,28,22,19])
        for base,trend in (("A","mixed"),("R","slower")):
            stats=raw["summary"][base]["seconds"]
            self.assertEqual((stats["matched"],stats["direction"]),(0,trend))
            self.assertIsNone(stats["matched_change_pct"])
        sep=detail["separation"]
        self.assertEqual(sep["by_pair"]["A1/A2"],dict(day=835421,gap=9221))
        self.assertTrue(all(s for s in sep["by_pair"].values()))
        self.assertEqual((sep["first"]["day"],sep["first"]["gap"]),(835305,145491))
        self.assertEqual((sep["largest"]["day"],sep["largest"]["gap"]),(835643,586632))
        self.assertEqual([set(x["tags"]) for x in sep["largest"]["connected"]],
                         [{"R2"},{"R1","A1","A2"},{"G1"},{"G2"}])
        winter=detail["archives"]["autosave_2321.01.01"]
        self.assertEqual([winter["position"][k]["tick"] for k in ORDER],[4,2,4,2,2,4])
