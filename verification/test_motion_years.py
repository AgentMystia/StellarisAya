"""Preserve actual sequence, exact identity and stopped or unmatched M timings."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from unittest import TestCase

from benchmarks import guarded_years as models


ROOT=Path(__file__).resolve().parents[1]


def read(code,folder="benchmarks"):
    return json.loads((ROOT/folder/f"v28m-{code}.json").read_bytes())


def fingerprint(value):
    return sha256(json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()


class MotionYears(TestCase):
    def test_selection(self):
        screen=read("u")
        control=read("control","evidence")
        self.assertEqual(screen["summary"],models.summarize(screen,cohort=models.M))
        self.assertEqual(screen["products"],models.M.products)
        self.assertEqual(screen["save"],control["M"]["2310.03.25"]["save"])
        self.assertEqual(screen["paused"],control["dlc"]["paused"])
        self.assertEqual(screen["content"],control["dlc"]["host"])
        self.assertEqual(screen["objects"],65)
        old=json.loads((ROOT/"benchmarks/v25g-u.json").read_bytes())
        self.assertEqual(screen["selection"],old["selection"])
        self.assertEqual([v["frames"] for v in screen["runs"]],[83,343,84,84,343,84])
        self.assertEqual([v["drag_ms"] for v in screen["runs"]],[471,162,468,461,157,460])
        for k in models.UI:
            a,r=[screen["summary"][ref][k] for ref in "AR"]
            self.assertEqual((a["matched"],r["matched"]),(2,2))
            self.assertEqual(a["direction"],"mixed")
            self.assertEqual(r["direction"],"mixed" if k=="idle_ms" else "slower")
        self.assertAlmostEqual(screen["summary"]["R"]["frame_ms"]["median_change_pct"],298.351,3)
        bad=deepcopy(screen)
        bad["runs"][2],bad["runs"][3]=bad["runs"][3],bad["runs"][2]
        with self.assertRaisesRegex(ValueError,"changed order"):
            models.summarize(bad,cohort=models.M)
    def compare(self,code):
        raw,detail=read(code),read(code+"-forks","evidence")
        self.assertEqual(raw["mode"],"sim" if code[0]=="m" else "serialtime")
        self.assertEqual(raw["products"],models.M.products)
        self.assertEqual(raw["summary"],models.summarize(raw,cohort=models.M))
        self.assertEqual(raw["content"],read("u")["content"])
        self.assertEqual(fingerprint(raw),detail["screen"])
        self.assertEqual(tuple(detail["order"]),models.M.order)
        groups={}
        for run in raw["runs"]:
            key=run["label"]
            groups.setdefault(fingerprint({k:run[k] for k in models.VISIBLE}),[]).append(key)
            final=detail["archives"][run["end"]["date"]]
            self.assertEqual(final["entries"][key],{k:v["sha256"] for k,v in run["end"]["archive"].items()})
            self.assertEqual(final["position"][key]["count"],run["end"]["count"])
            representative=groups[fingerprint({k:run[k] for k in models.VISIBLE})][0]
            self.assertEqual(detail["checkpoint"][representative]["count"],run["end"]["count"])
        self.assertEqual(groups,detail["groups"])
        self.assertEqual(len(detail["separation"]["by_pair"]),15)
        for category in ("A","R"):
            metric=raw["summary"][category]["seconds"]
            strict=[p for p in metric["pairs"] if p["both_match_original"]]
            self.assertEqual(metric["matched"],len(strict))
            if not strict:
                self.assertIsNone(metric["matched_gain_pct"])
            if len(strict)<2:
                self.assertIsNone(metric["matched_direction"])
        return raw,detail

    def test_2307(self):
        trial,history=self.compare("y2307")
        self.assertEqual(list(history["groups"].values()),[list(models.M.order)])
        self.assertEqual(history["separation"]["insufficient"],[])
        self.assertIsNone(history["separation"]["first"])
        self.assertTrue(all(x is None for x in history["separation"]["by_pair"].values()))
        self.assertEqual([r["seconds"] for r in trial["runs"]],[137.287,123.274,134.703,135.416,122.735,135.264])
        self.assertEqual({(r["inputs"],r["selections"]) for r in trial["runs"]},{(7,7)})
        self.assertEqual(history["checkpoint"]["A1"]["controllers"],56)
        for date,total in (("autosave_2307.07.01",140174271),("autosave_2308.01.01",150776114),
                           ("2308.03.17",155193703)):
            snap=history["archives"][date]
            self.assertEqual({r["count"] for r in snap["position"].values()},{total})
            self.assertEqual(len(set(map(fingerprint,snap["entries"].values()))),1)
        for base,description in (("A","mixed"),("R","slower")):
            row=trial["summary"][base]["seconds"]
            self.assertEqual((row["matched"],row["matched_direction"]),(2,description))
            self.assertEqual(row["matched_change_pct"],row["median_change_pct"])
    def test_serial_routes(self):
        current,detail=self.compare("y2311")
        older=json.loads((ROOT/"benchmarks/v25g-y2311.json").read_bytes())
        source=read("serial-route","evidence")
        self.assertEqual(source["sources"],dict(v25g=fingerprint(older),v28m=fingerprint(current)))
        self.assertEqual(current["save"],older["save"])
        rows={row["tag"]:row for group in (older,current) for row in group["runs"]}
        self.assertEqual(set(source["rows"]),set(rows))
        for tag,d in source["rows"].items():
            high=d["positive"]
            self.assertIs(type(high),bool)
            self.assertEqual(d["reference"],"eq11y2311A1" if high else "eq11y2311A2")
            expected=[35871873,50475419] if high else [35881574,50390925]
            self.assertEqual(d["expected"],expected)
            self.assertEqual((d["july"]["tick"],d["end"]["tick"]),(4,0))
            self.assertEqual([d["july"]["count"],d["end"]["count"]],expected)
            old=rows[d["reference"]]
            now=rows[tag]
            self.assertEqual(now["end"]["count"],expected[1])
            self.assertEqual(d["different"],models.difference(now,old))
            self.assertEqual(d["identity"],fingerprint({k:now[k] for k in models.VISIBLE}))
            self.assertEqual(set(d["archives"]),set(detail["archives"]))
            for k,entry in d["archives"][now["end"]["date"]].items():
                self.assertEqual(entry["equal"],old["end"]["archive"][k]==now["end"]["archive"][k])
        self.assertEqual(source["distinct"],len({d["identity"] for d in source["rows"].values()}))
        self.assertFalse(source["rows"]["eq25y2311M2"]["positive"])
        self.assertEqual([s["seconds"] for s in current["runs"][:5]],
                         [188.975,159.892,190.693,190.939,160.943])
        self.assertFalse(current["summary"]["A"]["seconds"]["pairs"][0]["both_match_original"])
        self.assertEqual(source["distinct"],3)
        self.assertEqual({k for k,v in source["rows"].items() if v["different"]},{"eq25y2311A1"})
        self.assertEqual({tuple(v) for v in detail["groups"].values()},
                         {("A1",),("R1",),("M1","M2","R2","A2")})
        for b in "AR":
            row=current["summary"][b]["seconds"]
            self.assertEqual(row["matched"],1)
            self.assertEqual(row["matched_change_pct"],row["pairs"][1]["change_pct"])
        for day,archive in source["rows"]["eq25y2311A1"]["archives"].items():
            self.assertTrue(archive["meta"]["equal"])
            digits=archive["gamestate"]["order_digits"]
            expected=[(268436558,2,[5,6]),(268436558,4,[4,5]),(117441763,2,[3,5])]
            self.assertEqual([(p["handle"],p["depth"],p["values"]) for p in digits],
                             expected[:2] if "07.01" in day else expected)
    def test_default_2200(self):
        report,detail=self.compare("m2200")
        self.assertEqual(len(detail["groups"]),6)
        self.assertEqual([r["seconds"] for r in report["runs"]],[4.955,5.154,5.007,4.914,4.903,5.034])
        end=detail["checkpoint"]
        self.assertEqual([end[k]["count"] for k in models.M.order],
                         [8534684,8534398,8534388,8534364,8535059,8534735])
        self.assertEqual({v["controllers"] for v in end.values()},{61})
        self.assertEqual([end[k]["different"] for k in models.M.order],[0,2,2,2,2,2])
        for ref in "AR":
            state=report["summary"][ref]["seconds"]
            self.assertEqual((state["matched"],state["direction"]),(0,"mixed"))
        self.assertEqual(detail["separation"]["insufficient"],[])
        self.assertIsNone(detail["separation"]["first"])
        july=detail["archives"]["autosave_2200.07.01"]
        self.assertEqual(july["position"]["A1"]["count"],july["position"]["A2"]["count"])
        self.assertEqual(july["against_first"]["A2"]["gamestate"]["changed"],["country"])
        self.assertEqual(july["against_first"]["A2"]["gamestate"]["first_keys"],["random_count"]*2)
        annual=detail["archives"]["2201.01.01"]
        self.assertEqual({u["gamestate"]["first_labels"][0] for u in annual["against_first"].values()},
                         {"focus_cards"})
    def test_default_2274(self):
        report,detail=self.compare("m2274")
        self.assertEqual(len(detail["groups"]),6)
        self.assertEqual([r["seconds"] for r in report["runs"]],[28.926,30.278,31.958,29.682,27.381,30.789])
        self.assertEqual([r["inputs"] for r in report["runs"]],[1,3,2,1,1,2])
        self.assertEqual([detail["checkpoint"][n]["different"] for n in models.M.order],[0,13,9,13,10,12])
        for k in "AR":
            s=report["summary"][k]["seconds"]
            self.assertEqual((s["matched"],s["direction"]),(0,"mixed"))
        for name,date,amount in (("first",818922,4934),("largest",818948,89529)):
            first=detail["separation"][name]
            self.assertEqual((first["day"],first["gap"]),(date,amount))
            self.assertEqual(first["connected"][-1]["tags"],["M2"])
        self.assertEqual(detail["separation"]["by_pair"]["A1/A2"],dict(day=819027,gap=3085))
        for p in detail["archives"]["2275.03.07"]["against_first"].values():
            self.assertEqual(p["gamestate"]["first_labels"],["species_db"]*2)
            self.assertEqual(p["gamestate"]["first_keys"],["name_list"]*2)

    def test_relic_2274(self):
        report=read("m2274")
        d=read("relic","evidence")
        self.assertEqual(tuple(d["order"][:6]),models.M.order)
        self.assertEqual(d["verified"]["controls"]["counts"],dict(existing=96,next=32,opposite=194))
        self.assertEqual(len(d["verified"]["states"]),7)
        for p in report["runs"]:
            label=p["label"]
            m=d["runs"][label]
            self.assertEqual(m["inputs"],p["inputs"])
            self.assertEqual(m["tag"],p["tag"])
            self.assertEqual(m["points"][-1]["archive"],p["end"]["archive"]["gamestate"]["sha256"])
            self.assertEqual(m["conflict"],int(label=="A1"))
            self.assertEqual(m["result"]["issues"],{"R1":["roster"],"R2":["position"]}.get(label,[]))
            end=m["points"][-1]
            self.assertEqual(end["target"],[3] if label=="R2" else [])
            self.assertEqual(end["days"],3552 if label in ("A1","R2") else None)
            self.assertEqual(m["result"]["status"],{"A1":"refusal","R2":"granted"}.get(label,"inactive"))
        self.assertEqual([r["scientists"] for r in d["runs"]["R1"]["points"]],[4,4,3,4])
        for label in ("fixed_a","fixed_m"):
            self.assertEqual(d["runs"][label]["points"][-1]["target"],[1])
        self.assertEqual(d["runs"]["fixed_a"]["points"],d["runs"]["fixed_m"]["points"])

    def test_default_2310(self):
        report,detail=self.compare("m2310")
        self.assertEqual(len(detail["groups"]),6)
        self.assertEqual([r["seconds"] for r in report["runs"]],[58.467,52.958,58.276,59.666,53.695,59.473])
        self.assertEqual({(r["inputs"],r["selections"]) for r in report["runs"]},{(1,1)})
        states=[detail["checkpoint"][n] for n in models.M.order]
        self.assertEqual([r["different"] for r in states],[0,26,26,27,28,27])
        self.assertEqual([r["controllers"] for r in states],[68,68,68,68,69,68])
        for k,direction in zip("AR",("mixed","slower")):
            s=report["summary"][k]["seconds"]
            self.assertEqual((s["matched"],s["direction"]),(0,direction))
        for name,date,amount in (("first",831901,175906),("largest",831919,207399)):
            span=detail["separation"][name]
            self.assertEqual((span["day"],span["gap"]),(date,amount))
            self.assertEqual(span["connected"][-1]["tags"],["R2"])
        self.assertEqual(detail["separation"]["by_pair"]["A1/A2"],dict(day=831925,gap=643))
        for e in detail["archives"]["2311.03.25"]["against_first"].values():
            self.assertEqual(e["gamestate"]["first_labels"],["species_db"]*2)
            self.assertEqual(e["gamestate"]["first_keys"],["base_ref"]*2)
        self.assertEqual({k for k,e in detail["archives"]["autosave_2311.01.01"]["against_first"].items()
                          if e["gamestate"]["first_keys"]==["tick"]*2},{"R1","M1","R2"})

    def test_default_2320(self):
        report,detail=self.compare("m2320")
        self.assertEqual(len(detail["groups"]),6)
        self.assertEqual([r["seconds"] for r in report["runs"]],[67.304,58.55,68.585,66.174,58.214,66.816])
        self.assertEqual({(r["inputs"],r["selections"]) for r in report["runs"]},{(0,0)})
        slots=[detail["checkpoint"][tag] for tag in models.M.order]
        self.assertEqual([r["controllers"] for r in slots],[68,69,69,69,68,69])
        self.assertEqual([r["different"] for r in slots],[0,28,28,29,19,28])
        self.assertEqual([r["count"] for r in slots],[971196133,971236331,972326766,
                                                   971735686,971647626,971474848])
        for k,direction in zip("AR",("mixed","slower")):
            item=report["summary"][k]["seconds"]
            self.assertEqual((item["matched"],item["direction"]),(0,direction))
        s=detail["separation"]
        self.assertEqual(s["by_pair"]["A1/A2"],dict(day=835305,gap=153923))
        self.assertEqual([set(v["tags"]) for v in s["first"]["connected"]],
                         [{"A1","M1","R1"},{"M2","A2","R2"}])
        self.assertEqual((s["largest"]["day"],s["largest"]["gap"]),(835589,1097849))
        self.assertEqual(s["largest"]["connected"][-1]["tags"],["M1"])
        for r in detail["archives"]["2321.03.25"]["against_first"].values():
            self.assertEqual(r["gamestate"]["first_labels"],["species_db"]*2)
            self.assertEqual(r["gamestate"]["first_byte"],511230)
