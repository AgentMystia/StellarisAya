"""Check the final image, the exact constituent sets, and proof reuse."""
import json
from pathlib import Path
import re
from statistics import median
from tempfile import TemporaryDirectory
import unittest

import aya
from patcher import ORIGINAL, RELEASE, V21B, composed, inplace, refined
from patcher.release import PRODUCT as DEFAULT_PRODUCT
from . import linear_roots, distance, name_walk

HERE=Path(__file__).resolve().parents[1]


def read(label):
    return json.loads((HERE/f"evidence/proof-{label}.json").read_bytes())


class Composed(unittest.TestCase):
    def test_controlled_years(self):
        matrix=json.loads((HERE/"evidence/v23-control.json").read_bytes())
        self.assertEqual(matrix["dlc"]["host"],matrix["dlc"]["local"])
        self.assertEqual((len(matrix["dlc"]["host"]["enabled"]),matrix["dlc"]["controllers"]),(29,68))
        origin=json.loads((HERE/"evidence/v21b-dlc-local.json").read_bytes())
        self.assertEqual(matrix["dlc"]["host"],origin["host"])
        self.assertEqual(matrix["dlc"]["paused"],origin["paused"])
        self.assertEqual({i["image"] for i in matrix["dlc"]["images"]},
                         {ORIGINAL,*[composed.IMAGES["v23"+k] for k in "dws"]})
        reference=json.loads((HERE/"evidence/v22-fixed.json").read_bytes())["P"]
        for role in ("D","S"):
            yearly=matrix[role]
            self.assertEqual(set(yearly),set(reference))
            total=records=0
            for date,sample in yearly.items():
                self.assertTrue(sample["same_history"])
                self.assertEqual(sample["images"],{ORIGINAL:"B",composed.IMAGES["v23"+role.lower()]:"C"})
                self.assertEqual(sample["runs"][0],reference[date]["runs"][0])
                r,c=sample["runs"]
                self.assertEqual(c["tag"],f"eq05s{date[:4]}{role}")
                self.assertEqual({k:v for k,v in r.items() if k not in ("role","tag")},
                                 {k:v for k,v in c.items() if k not in ("role","tag")})
                p,=sample["pairs"]
                self.assertTrue(p["observations_equal"])
                self.assertIsNone(p["synchronous"]["first"])
                total+=p["synchronous"]["ticks"]
                records+=r["controller_records"]
                if date.startswith("2310"):
                    self.assertEqual(sample["trade_input"],reference[date]["trade_input"])
            self.assertEqual((total,records),(14382,932070))

    def check_timing(self, mode, order, pairs, metrics):
        data=json.loads((HERE/f"benchmarks/v23-{mode}.json").read_bytes())
        prefix="eq05"+mode[0]
        lookup=dict(A=ORIGINAL,R=RELEASE,C=V21B,D=composed.IMAGES["v23d"],
                    S=composed.IMAGES["v23s"],W=composed.IMAGES["v23w"])
        self.assertEqual([r["label"] for r in data["runs"]],order.split())
        rows={r["tag"]:r for r in data["runs"]}
        self.assertEqual(len(rows),len(order.split()))
        for tag,r in rows.items():
            self.assertEqual((tag,r["image"]),(prefix+r["label"],lookup[r["label"][0]]))
        self.assertEqual(set(data["comparisons"]),set(pairs.split()))
        for name,table in data["comparisons"].items():
            trial,control=name.split("/")
            self.assertEqual(set(table),set(metrics.split()))
            for metric,summary in table.items():
                self.assertEqual(len(summary["pairs"]),2)
                changes=[]
                matches=[]
                for i,pair in enumerate(summary["pairs"],1):
                    tags=[prefix+v+str(i) for v in (control,trial)]
                    self.assertEqual([pair["baseline"],pair["trial"]],tags)
                    a,b=(rows[t] for t in tags)
                    x,y=a[metric],b[metric]
                    self.assertGreater(min(x,y),0)
                    self.assertEqual(pair["times"],[x,y])
                    changes.append(100*(y/x-1))
                    self.assertAlmostEqual(pair["change_pct"],changes[-1])
                    if mode=="year":
                        keys=("end","actions","decisions","effects","autosaves","game_log","errors")
                        diff=[k for k in keys if a[k]!=b[k]]
                        self.assertEqual(pair["different"],diff)
                        self.assertEqual(set(pair["end_differences"]),
                                         {k for k in a["end"] if a["end"][k]!=b["end"][k]})
                        if not diff:
                            matches.append(changes[-1])
                if mode=="year":
                    self.assertEqual(summary["matched_pairs"],len(matches))
                    self.assertEqual(summary["matched_median_pct"],median(matches) if len(matches)>1 else None)
                spread=[]
                for k in (control,trial):
                    times=[rows[prefix+k+i][metric] for i in ("1","2")]
                    spread.append(100*abs(times[0]-times[1])/median(times))
                    self.assertEqual(summary["slower_tail"][k],max(times))
                    self.assertAlmostEqual(summary["spread_pct"][k],spread[-1])
                self.assertAlmostEqual(summary["median_change_pct"],median(changes))
                self.assertEqual(summary["exceeds_spread"],abs(median(changes))>max(spread))
                self.assertEqual(summary["same_direction"],min(changes)>0 or max(changes)<0)
        return data

    def test_ui_screen(self):
        data=self.check_timing("ui","A1 R1 C1 W1 S1 S2 W2 C2 R2 A2","W/A S/A S/R S/C S/W",
                               "frame_ms frame_p95 drag_ms drag_worst_ms idle_ms")
        old=json.loads((HERE/"benchmarks/v21b-screen.json").read_bytes())
        for k in ("objects","selection","paused","save"):
            self.assertEqual(data[k],old[k])
        self.assertEqual(data["objects"],65)
        for key,direction in (("S/A",-1),("S/R",1),("S/C",-1)):
            self.assertTrue(all(direction*p["change_pct"]>0
                                for p in data["comparisons"][key]["frame_ms"]["pairs"]))

    def test_annual_screen(self):
        data=self.check_timing("year","A1 R1 D1 S1 S2 D2 R2 A2","D/A S/A S/R S/D D/R","seconds")
        old=json.loads((HERE/"benchmarks/v21b-year.json").read_bytes())
        for key in ("save","start","settings"):
            self.assertEqual(data[key],old[key])
        for sample in data["runs"]:
            self.assertEqual((sample["inputs"],sample["selections"]),(7,7))
            self.assertEqual((sample["end"]["count"],sample["end"]["ai_count"]),(155193703,56))
        for key,fields in data["comparisons"].items():
            stats=fields["seconds"]
            self.assertEqual(stats["matched_pairs"],2)
            self.assertTrue(stats["same_direction"] and stats["exceeds_spread"])
            self.assertEqual(stats["median_change_pct"]>0,key.endswith("/R"))

    def test_isolated_only(self):
        self.assertEqual(aya._variant(False,False)[1],DEFAULT_PRODUCT)
        self.assertEqual(set(composed.IMAGES),set(composed.VERSIONS))
        with TemporaryDirectory() as d:
            for version in composed.IMAGES:
                with self.assertRaisesRegex(ValueError,"isolated"):
                    aya.switch("install",Path(d)/"absent",v11=version)
                with self.assertRaisesRegex(ValueError,"new directory"):
                    aya.research(Path(d)/"absent",version,Path(d))
            with self.assertRaisesRegex(ValueError,"two implementations"):
                inplace.compile_blocks(Path(d),["linear","roots"],definitions=composed.DEFS)

    def test_intervals(self):
        previous={}
        proof=linear_roots.proof()
        for version,n,changed in (("v23l",8,225),("v23d",11,236),("v23w",12,332),("v23s",12,332)):
            data=read(version)
            self.assertEqual(data["candidate"],composed.IMAGES[version])
            self.assertEqual((data["build"],data["original"],data["version"]),(27144646,ORIGINAL,version))
            meta=data["inventory"]
            fixed=meta["fixed_intervals"]
            self.assertEqual(set(fixed),set(composed.sites(version)))
            self.assertEqual((len(fixed),meta["fixed_changed_bytes"]),(n,changed))
            self.assertEqual(sum(row["changed"] for row in fixed.values()),changed)
            self.assertEqual({k:fixed[k] for k in previous},previous)
            previous=fixed
            for part in ("context","insert"):
                self.assertEqual(data[part]["candidate"],data["candidate"])
            self.assertEqual(data["linear"]["proof"],proof)
            self.assertEqual(len(data["linear"]["negative"]),9)
            self.assertEqual(set(data["linear"]["counts"]),set(inplace.ROOTS))
            if "grid" in composed.VERSIONS[version]:
                self.assertEqual(data["grid"]["variants"]["Z"]["image"],data["candidate"])
                self.assertEqual(data["grid"]["keys"],distance.classification())
                self.assertEqual(len(data["grid"]["negative"]),3)
            if "names" in composed.VERSIONS[version]:
                self.assertEqual(data["names"]["candidate"],data["candidate"])
                self.assertEqual(data["names"]["obligations"],name_walk.induction())
            if version!="v23s":
                self.assertEqual(meta["parent"],ORIGINAL)
                self.assertEqual(meta["size"],75410520)
                self.assertEqual(data["layout"]["final"]["frames"],147531)
                self.assertNotIn("scans",data)

    def test_extensions(self):
        s=read("v23s")
        base=s["inventory"]["parent_layout"]
        self.assertEqual(s["inventory"]["parent"],composed.ORDERED_BASE)
        self.assertEqual(base["edits"],38)
        self.assertEqual(s["layout"]["final"]["frames"],147531+38)
        self.assertEqual(set(base["frames"]),set(refined.selection(composed.BASE_GROUPS)[0]))
        self.assertEqual(set(s["scans"]["arbitrary_cursor"]),set(refined.GROUPS["scans"]))
        self.assertEqual(sum(len(v) for v in s["scans"]["mutations"].values()),144)
        self.assertEqual(s["dispatch"]["structure"]["visibility"],"exact")
        signals=[tuple(map(int,m.groups())) for row in s["unwind"] if
                 (m:=re.fullmatch(r"signal samples (\d+) in (\d+) ranges",row))]
        self.assertEqual(tuple(map(sum,zip(*signals,strict=True))),(5755,38))
        self.assertEqual(sum(v["bytes"] for v in base["frames"].values()),5755)
