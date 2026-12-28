"""Report every predeclared original, v9 and experimental process exactly once."""
from dataclasses import dataclass
from statistics import median

from patcher import ORIGINAL,RELEASE,V25G
from patcher.angle_product import PRODUCT as V28M
from patcher.motion_local import PRODUCT as V30D


@dataclass(frozen=True)
class Cohort:
    version:str
    role:str
    prefix:str
    identity:str

    @property
    def order(self):
        return ("A1","R1",self.role+"1",self.role+"2","R2","A2")

    @property
    def products(self):
        return {"A":ORIGINAL,"R":RELEASE,self.role:self.identity}


G=Cohort("v25g","G","eq11",V25G)
M=Cohort("v28m","M","eq25",V28M)
J=Cohort("v29cb","J","eq30","e66f201625692109bdfc388f864927c4ea5d2853f1474b8aa0958ac4900fe0e2")
L=Cohort("v30d","L","eq33",V30D)
COHORTS={t.version:t for t in (G,M,J,L)}
ORDER=G.order
PRODUCTS=G.products
VISIBLE=("end","actions","decisions","effects","autosaves","game_log","errors")
UI=("frame_ms","frame_p95","drag_ms","drag_worst_ms","idle_ms")


def check(value,why):
    if not value:
        raise ValueError(why)


def difference(x,y):
    return [k for k in VISIBLE if x[k]!=y[k]]


def compare(rows,key,base,trial="G"):
    times={k:[rows[k+i][key] for i in ("1","2")] for k in (base,trial)}
    spread={k:100*(max(t)-min(t))/median(t) for k,t in times.items()}
    pairs=[]
    for i in ("1","2"):
        a,b=rows[base+i],rows[trial+i]
        reference=rows["A"+i]
        strict=key=="seconds"
        u,v=a[key],b[key]
        pairs.append(dict(tags=[a["tag"],b["tag"]],values=[u,v],change_pct=100*(v/u-1),gain_pct=100*(u/v-1),
                          differences=difference(a,b) if strict else [],
                          both_match_original=not strict or
                          (not difference(a,reference) and not difference(b,reference))))
    filtered=[p for p in pairs if p["both_match_original"]]
    change=median(p["change_pct"] for p in pairs)
    gain=median(p["gain_pct"] for p in pairs)
    clear=abs(change)>max(spread.values())
    direction="mixed"
    if clear and all(p["change_pct"]<0 for p in pairs):
        direction="faster"
    if clear and all(p["change_pct"]>0 for p in pairs):
        direction="slower"
    return dict(pairs=pairs,matched=len(filtered),median_change_pct=change,median_gain_pct=gain,
                matched_gain_pct=median(p["gain_pct"] for p in filtered) if filtered else None,
                matched_change_pct=median(p["change_pct"] for p in filtered) if filtered else None,
                medians={k:median(t) for k,t in times.items()},maxima={k:max(t) for k,t in times.items()},
                spread_pct=spread,direction=direction,all_faster=all(p["gain_pct"]>0 for p in pairs),
                matched_direction=direction if len(filtered)==len(pairs) else None,
                worst_pair_change_pct=max(p["change_pct"] for p in pairs),
                worst_run_change_pct=100*(max(times[trial])/max(times[base])-1))


def summarize(data,*,cohort=G):
    check(COHORTS.get(cohort.version)==cohort,"unregistered cohort")
    trial=cohort.role
    mode=data["mode"]
    check(mode in ("sim","serialtime","ui"),"unexpected mode")
    prefix=cohort.prefix+dict(ui="u",sim="m",serialtime="y")[mode]
    if mode!="ui":
        prefix+=data["date"][:4]
    else:
        check(data["date"]=="2310.03.25" and data["objects"]==65,"unexpected selection")
    metrics=UI if mode=="ui" else ("seconds",)
    check(tuple(r["label"] for r in data["runs"])==cohort.order,"changed order or missing process")
    rows={r["label"]:r for r in data["runs"]}
    for label,row in rows.items():
        check(row["tag"]==prefix+label and row["image"]==cohort.products[label[0]],"wrong process")
        check(all(type(row[m]) in (float,int) and 0<row[m]<float("inf") for m in metrics),"invalid measurement")
    results={base:{key:compare(rows,key,base,trial) for key in metrics} for base in ("A","R")}
    if mode!="ui":
        with_original={k:[difference(rows["A"+i],rows[k+i]) for i in ("1","2")] for k in (trial,"R")}
        within={k:difference(rows[k+"1"],rows[k+"2"]) for k in cohort.products}
        baseline=results["R"]["seconds"]
        results["behavior"]=dict(against_original=with_original,within=within)
        results["gates"]={cohort.version+"_matches_original":not any(with_original[trial]),
                          "not_worse_than_v9":baseline["median_gain_pct"]>=0,
                          "matched_not_worse_than_v9":(baseline["matched_gain_pct"]>=0
                                                        if baseline["matched"] else None)}
    return results
