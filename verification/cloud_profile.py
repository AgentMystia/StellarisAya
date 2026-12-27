"""Audit annual PC residence and estimate only an opportunity for further testing."""
from collections import Counter
from fractions import Fraction
import json
from pathlib import Path

from patcher import ORIGINAL,RELEASE
from .cloud_history import load,legacy,EVIDENCE,require
from .year_hot_v9 import FAMILIES,NEIGHBORS
from benchmarks import profile_windows as windows,profile_shapes as shapes
from benchmarks.carry_game import fingerprint

ORDER = ("2307.03.17","2311.01.01")
ARMS = ("A","R")
PRINCIPALS = {"A":ORIGINAL,"R":RELEASE}


def reference():
    # Historical clocks are a separate scale. Never treat sampled residence as
    # time taken by an unsampled player or mix two machines into a pair.
    screen = load("v29cb-screen")
    baseline = json.loads((EVIDENCE.parent/"benchmarks/v29cb-y2307.json").read_bytes())
    require(fingerprint(baseline)==screen["receipts"]["year"],"wrong historical workload")
    runs = {r["label"]:round(1000*r["seconds"]) for r in baseline["runs"]}
    require(list(runs)==screen["groups"][0] and len(runs)==6,"incomplete endpoint clocks")
    return dict(ms=runs,shortfall_ms=[runs["J"+i]-runs["R"+i] for i in "12"],
                stock_to_v9_ms=[runs["A"+i]-runs["R"+i] for i in "12"])


def check_groups(d,total,arm):
    module = d["modules"]
    regions = d["regions"]
    main = module["stellaris"]
    require(d["coverage"]==windows.check_groups(main,module,regions,total),"bad partition")
    groups = regions["groups"]
    require(set(groups)==set(FAMILIES)|set(NEIGHBORS),"missing workload")
    values = {}
    for lo,p in regions["detail"].items():
        require(0<=p["call_samples"]<=p["samples"] and
                int(lo,16)<int(p["stop"],16),"bad instruction counts")
        require(p["kind"]=="parent" or arm=="R","unknown stock helper")
        values.setdefault(p["family"],Counter()).update({k:p[k]for k in
            ["call_samples","direct_sites","indirect_sites","samples","helper","original_region"] if k in p})
    require({k:dict(v) for k,v in values.items()}==groups,"changed aggregate counts")
    tops = d["top_frames"]
    require(len(tops)==len(set(p[0] for p in tops)) and len(tops)<=64 and
            tops==sorted(tops,key=lambda r:(-r[1],int(r[0],16))) and
            sum(x[1] for x in tops)+d["missing_frames"]<=main,"double frame count")
    return sum(p["samples"] for p in groups.values())


def check_window(d,role,p,label,date,spec):
    total=d["total"]
    seen=d["observed_ns"]
    recorded=d["span_ns"]
    require(0<total<=p["observed"] and 0<seen<=recorded and
            d["nominal"]==seen//windows.PERIOD and seen==min(recorded,p["stop_relative"]) and
            0<=d["first_ns"]<=d["last_ns"]<seen and d["complete"]==(seen==recorded) and
            0<=d["overruns"] and d["unobserved_ns"]==recorded-seen and
            0<=d["longest_gap_ns"]<=seen,"invalid period")
    require(sum(d["phases"].values())==total and set(d["phases"])<={"advanced","same","reversed","outside"},
            "unassigned phase")
    maximum = p["windows"]["year"]["span_ns"]
    if label=="fixed":
        require(recorded==min(maximum,windows.DESIGN[date]*10**9),"wrong clip")
    else:
        require(0<d["phases"]["advanced"]<=total,"no progress")
        check_groups(d["advancing"],d["phases"]["advanced"],role)
    count=check_groups(d,total,role)
    require(shapes.audit(d["scans"])<=count,"overlapping scans")
    by_family=Counter()
    for name,s in d["scans"].items():
        row=spec[name]
        by_family[row["family"]]+=s["points"]
        require(set(s["sources"])<=({"stock"} if role=="A" else {"dispatch","helper"}),"unexpected code")
        if role=="R":
            detail=d["regions"]["detail"][hex(row["helper"][0])]
            require(detail["kind"]==name and detail["samples"]==s["sources"].get("helper",0),
                    "unattributed scan helper")
    require(all(v<=d["regions"]["groups"][k]["samples"] for k,v in by_family.items()),"scan outside caller")


def check_arm(date,role,a,spec,env,component):
    require(a["version"]=="4.6.2 (9281)" and a["input"]==legacy(date)["save"] and
            a["variant"]=={"A":"stock","R":"v9"}[role] and a["image"]==PRINCIPALS[role],"unexpected image")
    require(a["api"]==env["probe"] and a["sdk"]==[[1,0]] and a["exit"]==a["crashes"]==0 and
            a["task_panel"]["annual-command"]["status"]=="closed" and
            a["graphics"]["skipped"]>0 and a["graphics"]["readbacks"]==[0,0] and
            all(a["dlc"].values()) and a["galaxy"]==(date==ORDER[0]),"unverified profile")
    start,end=[a["saves"][k]for k in ["ayastart","ayaend"]]
    s=legacy(date)["start"]
    require(all(start[k]==s[k] for k in ("date","tick","seed","count")) and end["tick"]==0 and
            end["date"]==str(int(date[:4])+1)+date[4:] and end["seed"]==start["seed"],"wrong endpoints")
    p=a["profile"]
    require(p["period"]==windows.PERIOD and p["start_relative"]<=0 and p["signal"]>0 and
            set(p["windows"])=={"year","fixed"} and p["cpu"]["records"]==p["polls"]+2 and
            p["cpu"]["span_ns"]==p["windows"]["year"]["span_ns"] and
            p["loaded"]["stellaris"]["sha256"]==a["image"] and
            p["loaded"]["libaya_shapes.so"]["sha256"]==component,"wrong sampler")
    for key,v in p["windows"].items():
        check_window(v,role,p,key,date,spec)
    f,y=p["windows"]["fixed"],p["windows"]["year"]
    windows.validate_boundary(p["fixed_progress"],p["polls"],y["span_ns"],f["span_ns"])
    require(f["total"]<=y["total"] and all(n<=y["modules"][k] for k,n in f["modules"].items()) and
            all(g["samples"]<=y["regions"]["groups"][k]["samples"] for k,g in f["regions"]["groups"].items())
            and all(v["points"]<=y["scans"][k]["points"] for k,v in f["scans"].items()),
            "wrong clipped subsample")
    return p


def opportunities(profiles):
    """Use exact counts. Flags about coverage never change the denominator."""
    overview={}
    for label in ("fixed","year"):
        matrix={}
        for date,sides in profiles.items():
            for role,p in sides.items():
                d=p["windows"][label]
                values={"group/"+k:v["samples"] for k,v in d["regions"]["groups"].items()}
                values.update({"scan/"+k:v["points"] for k,v in d["scans"].items()})
                values["all_scans"]=sum(v["points"] for v in d["scans"].values())
                for name,count in values.items():
                    cell=matrix.setdefault(name,{}).setdefault(date,{})
                    cell[role]=dict(samples=count,denominator=d["total"],
                                    occupancy_ms=round(Fraction(count*d["observed_ns"],d["total"]*10**6)),
                                    fraction_ppm=round(Fraction(count*10**6,d["total"])))
                for key in ("in_groups","remaining_main","external"):
                    matrix.setdefault("partition/"+key,{}).setdefault(date,{})[role]=d["coverage"][key]
        overview[label]=matrix
    return overview


def audit(data):
    env=load("cloud-v29cb")["environment"]
    require(data["common"]==env and tuple(data["pairs"])==ORDER,"external conditions")
    controls=data["tests"]
    require(controls["component"]==data["component"] and
            [(e["arm"],e["extent"],e["cursor"]) for e in controls["results"]]==
            [(0,1348,20),(1,844,284),(0,8589934592,4),(1,1024,1032)],
            "different sample controls")
    for e in controls["results"]:
        require(e["word"]==shapes.mark(e["extent"],e["cursor"],4) and
                20<e["selected"]<=e["total"] and e["over"]>=0, "inconsistent sample controls")
    spec=data["shape_spec"]
    require(shapes.digest(shapes.canonical(spec))==data["shape_sha256"] and
            shapes.digest(shapes.header(spec))==data["header_sha256"],"stale operands")
    profiles={}
    summary={}
    roster=set()
    drivers=set()
    for date,pair in data["pairs"].items():
        a,b=pair["arms"]
        require(pair["label"]=="profile-"+date[:4] and pair["strict_equal"] is (not pair["differences"]),
                "invalid pair decision")
        profiles[date]={}
        for role,arm in zip(ARMS,[a,b],strict=True):
            require(arm["id"] not in roster and arm["id"].startswith("offline-"+arm["variant"]+"."),
                    "reused profile")
            roster.add(arm["id"])
            drivers.add(arm["driver"])
            profiles[date][role]=check_arm(date,role,arm,spec,env,data["component"])
        keys=("input","version","driver","api","api_providers","resources","saves",
              "operations","logs","annual_logs","controlled_events")
        verdict={k:a[k]==b[k] for k in keys}
        require(verdict==pair["same"] and all(verdict[k]for k in ("input","version","driver","resources","api")),
                "incompatible profile arms")
        summary[date]=dict(matched=verdict,inputs=a["operations"]["inputs"]==b["operations"]["inputs"],
            decisions=a["operations"]["decisions"]==b["operations"]["decisions"],
            effects=a["operations"]["effect_sha256"]==b["operations"]["effect_sha256"],
            ordered=a["operations"]["ordered"]==b["operations"]["ordered"],
            counter=[arm["saves"]["ayaend"]["count"] for arm in (a,b)])
    require(len(roster)==4 and len(drivers)==1,"different controller")
    return dict(coverage=opportunities(profiles),control=summary,reference=reference())


if __name__=="__main__":
    result=load("cloud-profile")
    outcome=audit(result)
    require(outcome==result["review"],"changed opportunity report")
    print(json.dumps(outcome["control"],indent=1,sort_keys=True))
