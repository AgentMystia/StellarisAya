from copy import deepcopy
from hashlib import sha256
from unittest import TestCase
from benchmarks.controlled_history import day_number
from benchmarks import profile_opportunity as opportunities,profile_system as external
from . import cloud_profile as p


def file_hash(path):
    return sha256(path.read_bytes()).hexdigest()


class TestProfile(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result=p.load("cloud-profile")
        cls.sides={date:{role:a["profile"]for role,a in zip(p.ARMS,pair["arms"],strict=True)}
                   for date,pair in cls.result["pairs"].items()}

    def test_all_records(self):
        review=p.audit(self.result)
        self.assertEqual(review,self.result["review"])
        self.assertEqual(review["reference"]["shortfall_ms"],[12546,12011])
        for name in ("profile_shapes.py","profile_windows.py","thread_budget.py"):
            self.assertEqual(self.result["files"][name],file_hash(p.EVIDENCE.parent/"benchmarks"/name))
        for row in self.result["pairs"].values():
            for a in row["arms"]:
                d=a["profile"]
                self.assertEqual(len(d["windows"]["year"]["regions"]["detail"]),
                                 28 if a["variant"]=="stock" else 62)
                self.assertEqual(d["cpu"]["records"],d["polls"]+2)
                for w,v in d["windows"].items():
                    self.assertEqual(v["coverage"]["denominator"],v["total"])
                    self.assertEqual(sum(v["modules"].values()),v["total"])
                    self.assertEqual(len(v["scans"]),16)
                    self.assertEqual(sum(v["phases"].values()),v["total"])

    def test_mutations(self):
        for kind in ("identity","scheduled","coverage","period","overrun","unobserved","gaps","probe","replicate",
                     "tests","missing","relabel","unclassified","shape"):
            data=deepcopy(self.result)
            pair=data["pairs"][p.ORDER[0]]
            a,b=pair["arms"]
            profile=b["profile"]
            cut=profile["windows"]["fixed"]
            region=profile["windows"]["year"]
            if kind=="identity": b["image"]=a["image"]
            if kind=="scheduled": b["galaxy"]=False
            if kind=="coverage": region["modules"]["stellaris"]-=1
            if kind=="period": profile["period"]+=1
            if kind=="overrun": cut["overruns"]=-1
            if kind=="unobserved": cut["unobserved_ns"]+=1
            if kind=="gaps": profile["fixed_progress"]["before"]["hi"]=cut["span_ns"]+1
            if kind=="probe": profile["cpu"]["records"]-=1
            if kind=="replicate": b["id"]=a["id"]
            if kind=="tests": data["tests"]["results"][1]["word"]=0
            if kind=="missing": pair["same"].pop("saves")
            if kind=="relabel": cut["regions"]["groups"]["flag"]["samples"]+=1
            if kind=="unclassified": region["coverage"]["remaining_main"]-=1
            if kind=="shape": region["scans"]["ship_b"]["points"]+=1
            with self.subTest(kind=kind),self.assertRaises(ValueError):
                p.audit(data)

    def test_system(self):
        v=p.load("profile-system")
        self.assertEqual(v["bindings"]["cloud-profile.json"],file_hash(p.EVIDENCE/"cloud-profile.json"))
        self.assertEqual(v["bindings"]["profile_system.py"],file_hash(p.EVIDENCE.parent/"benchmarks/profile_system.py"))
        actors={a["id"]:a["profile"]for row in self.result["pairs"].values()for a in row["arms"]}
        self.assertEqual(set(actors),set(v["reports"]))
        for name,row in v["reports"].items():
            profile=actors[name]
            self.assertEqual(row["file"],profile["file"])
            self.assertEqual(row["library"],profile["loaded"]["libc.so.6"])
            self.assertEqual(set(row["windows"]),set(opportunities.VIEWS))
            for label,view in opportunities.views(profile).items():
                summary=row["windows"][label]
                self.assertLessEqual(external.audit(summary),summary["total"])
                self.assertEqual(summary["total"],view["modules"]["libc.so.6"])

    def test_whole_exposure(self):
        t=p.load("profile-opportunity")
        summary=t["opportunity"]
        self.assertEqual(t["files"]["cloud-profile.json"],file_hash(p.EVIDENCE/"cloud-profile.json"))
        for rel in ("profile_opportunity.py","profile-opportunity-plan.zh-CN.md"):
            self.assertEqual(t["files"][rel],file_hash(p.EVIDENCE.parent/"benchmarks"/rel))
        self.assertEqual({k:v for k,v in summary.items() if k not in ("historical","other")},
                         opportunities.named(self.sides))
        self.assertEqual(summary["historical"],opportunities.old_clocks(p.reference()))
        remainder=summary["other"]
        self.assertEqual(len({row["key"] for row in remainder}),24)
        self.assertEqual([row["minimum_ms"] for row in remainder],
                         sorted((row["minimum_ms"] for row in remainder),reverse=True))
        for row in remainder:
            pc=row["key"]
            self.assertEqual(*(t["identities"][r][pc] for r in p.ARMS))
            for d,pair in self.sides.items():
                for side,prof in pair.items():
                    for label,view in opportunities.views(prof).items():
                        item=row["samples"][d][side][label]
                        self.assertEqual(item,opportunities.cell(item["sample"],view["coverage"]["denominator"],
                                                                 view.get("observed_ns")))
                        self.assertNotIn(pc,view["regions"]["detail"])
                        tops=dict(view["top_frames"])
                        if pc in tops:
                            self.assertEqual(item["sample"],tops[pc])
                        else:
                            self.assertLessEqual(item["sample"],list(tops.values())[-1])

    def test_same_stock_across_modes(self):
        records=p.load("profile-controls")
        for name in ("cloud-profile.json","cloud-v29cb.json"):
            self.assertEqual(records["sources"][name],file_hash(p.EVIDENCE/name))
        sync={v["label"]:v for v in p.load("cloud-v29cb")["pairs"]}
        self.assertEqual(records["dates"].keys(),self.sides.keys())
        for date,case in records["dates"].items():
            self.assertEqual(case["additional_profile_input"],self.result["component"])
            all_arms=sync["verified-"+date[:4]]["arms"]+self.result["pairs"][date]["arms"]
            arms=dict(zip(("A","J","Ap","R"),all_arms,strict=True))
            self.assertEqual(case["rows"].keys(),arms.keys())
            for role,arm in arms.items():
                values=case["rows"][role]
                self.assertEqual(values["ledger"],arm["raw"]["root"])
                self.assertEqual(values["controls"],arm["operations"]["input_sha256"])
                self.assertEqual(values["negative"],arm["negative"])
                self.assertEqual(values["image"],arm["image"])
                points=values["snapshots"]
                for key,save in (("before","ayastart"),("after","ayaend")):
                    current=arm["saves"][save]
                    state=points[key]["state"]
                    self.assertEqual(state["day"],day_number(current["date"]))
                    for prop in ("count","tick","seed"):
                        self.assertEqual(state[prop],current[prop])
                for i,(day,tick,key) in enumerate(arm["operations"]["inputs"]):
                    q=points["prompt-"+str(i+1)]
                    self.assertEqual([q["state"]["day"],q["state"]["tick"],q["key"]],[day,tick,key])
                    if role in ("A","J"):
                        self.assertEqual(q["all"],arm["join"]["responses"][i]["when_paused"])
            self.assertEqual(len(case["joins"]),6)
            for identifiers,pair in case["joins"].items():
                i,j=identifiers.split("_")
                x,y=arms[i],arms[j]
                self.assertEqual(pair["inputs"],x["operations"]["inputs"]==y["operations"]["inputs"])
                for key,item in pair["saves"].items():
                    a,b=x["saves"][key],y["saves"][key]
                    self.assertEqual(item["meta"],a["meta"]==b["meta"])
                    self.assertEqual(item["game"],a["gamestate"]==b["gamestate"])
                    self.assertEqual(item["count"],[a["count"],b["count"]])
                for entry in pair["anchors"]:
                    k=entry["point"]
                    a,b=(case["rows"][r]["snapshots"][k] for r in (i,j))
                    aligned=a["key"]==b["key"] and all(a["state"][t]==b["state"][t] for t in ("day","tick"))
                    self.assertEqual(entry,dict(point=k,aligned=aligned,equal=a["all"]==b["all"] if aligned else None))
            basis=case["joins"]["A_Ap"]
            fleets=case["cross_mode_fleets"]
            if date==p.ORDER[0]:
                self.assertEqual(fleets,{})
                self.assertEqual(len(case["camera"]),4)
                for k,delta in case["camera"].items():
                    self.assertTrue(delta["only_camera"] and delta["unique"])
                    self.assertEqual(delta["bytes"][0]-delta["bytes"][1],len(b"camera_focus=0\n"))
                    self.assertFalse(basis["saves"][k]["game"])
            else:
                self.assertEqual(fleets.keys(),case["joins"]["A_R"]["saves"].keys())
                for name,report in fleets.items():
                    pair=[arms[r]["saves"][name]["gamestate"] for r in ("A","R")]
                    self.assertEqual([v["gamestate"] for v in report["archives"]],pair)
                    self.assertEqual(len({v["order"] for v in report["archives"]}),1)
                    changed=name in ("autosave_2312.01.01","ayaend")
                    self.assertEqual(pair[0]!=pair[1],changed)
                    self.assertEqual(report["differences"]["counts"].get("live_bytes",0),int(changed))
                    self.assertEqual(report["changes"],[dict(ident=654313263,slot=1839,only=True,
                                                             old=[7,51382875],new=[11,51382875])] if changed else [])
                self.assertTrue(basis["saves"]["ayastart"]["game"])
                self.assertFalse(basis["saves"]["ayaend"]["game"])
                self.assertEqual([v["equal"] for v in basis["anchors"]],[True,False,False])
