"""Join the six fixed AI histories without using any timed trial as a tick record."""
from pathlib import Path
import json

from .guarded_years import check,G,J
from .guarded_release import DATES
from .carry_game import fingerprint


ROOT=Path(__file__).resolve().parents[1]
EVIDENCE=ROOT/"evidence"
EXTRA=("2307.03.17","2311.01.01")
PHASE=dict(zip((*DATES,*EXTRA),(0,6,6,6,4,2),strict=True))


def load(name,base=EVIDENCE):
    return json.loads((base/(name+".json")).read_bytes())


def inspect(date,item,original,candidate,cohort=J):
    """A diagnostic pair must match the program, input switches, time span and observer."""
    start=item["start"]
    y,m,d=map(int,date.split("."))
    n=3600-PHASE[date]
    check(start["date"]==date and start["tick"]==PHASE[date] and
          start["day"]==360*y+30*(m-1)+d-1,"date or phase")
    check(item["images"]=={cohort.products["A"]:"B",cohort.identity:"C"} and
          item["mode"]=="serialai" and "timing" not in item,"image or mode")
    check(item["display"]==dict(dlc_hz=90,serial_hz=320),"different display")
    a,b=item["runs"]
    expected_end=str(y+1)+date[4:]
    check((a["tag"],b["tag"],a["role"],b["role"])==(original,candidate,"B","C") and
          all(k["end"]==expected_end and k["autosaves"]==2 and k["controller_records"]>0 and
              "seconds" not in k for k in (a,b)),"order or endpoint")
    pair,=item["pairs"]
    delays=item["observer"]
    expected=sum(s%30==0 and (s!=start["day"] or start["tick"]<=1)
                 for s in range(start["day"],start["day"]+360))
    check(delays["requested_ms"]==125 and (delays["tick"],delays["day_mod_30"])==(1,0)
          and set(delays["runs"])=={original,candidate} and
          all(r["count"]==expected for r in delays["runs"].values()),"calendar of observations")
    sync=pair["synchronous"]
    check(pair["order"]=="BC" and pair["tags"]==[original,candidate] and sync["ticks"]==n and
          (sync["first"] is None)==(a["ticks_sha256"]==b["ticks_sha256"]) and
          item["same_history"]==(a["history"]==b["history"]),"inconsistent history")
    parts=sorted(k for k in a.keys()|b.keys() if k not in ("role","tag") and a.get(k)!=b.get(k))
    if item["same_history"]:
        check(not parts and pair["observations_equal"] and pair["controls_match"] and
              sync["first"] is None and not sync["global_changes"] and not sync["ai_changes"] and
              not pair["visible_differences"] and not pair["autosave_differences"],"false equality")
    if date=="2310.03.25":
        source=item["trade_input"]
        check(source["calls"]==53 and source["source"]=="wall25y2310" and source["same_stock_history"] and
              source["original_history"]==a["history"],"clock tape")
    else:
        check("trade_input" not in item,"unexpected clock tape")
    return dict(ticks=n,controllers=[r["controller_records"] for r in (a,b)],
                unattached=[r["unattached_ids"] for r in (a,b)],end_counts=[r["counter"] for r in (a,b)],
                same=item["same_history"] and pair["observations_equal"],differences=parts,
                first=sync["first"],tags=pair["tags"],digest=fingerprint(item))


def supplemental(date,trial,goal):
    screen=trial["comparison"]
    year=date[:4]
    check(trial["date"]==date and screen["save"]==goal["save"] and trial["timed"]==fingerprint(goal),
          "different input in older comparison")
    ref,=(r for r in goal["runs"] if r["tag"]==trial["reference"])
    check(ref["label"].startswith("A"),"need original reference")
    sync=screen["pairs"][0]["synchronous"]
    check((sync["first"] is None)==trial["same_ticks"],"synchronous equality")
    profiles=trial["profiles"]
    joint=trial["joint"]
    check(set(profiles)=={"A","J"} and joint["streams"]==["A","J","A-sync","J-sync"] and
          joint["rows"]==sum(r["rows"] for r in profiles.values())+2*sync["ticks"],"reader coverage")
    archives=trial["archives"]
    check(len(archives)==3 and all(set(r["entries"])==set(r["position"])=={"A","J","older"}
          for r in archives.values()),"missing save")
    check(trial["matches_older"]==all(r["entries"]["older"]==r["entries"]["A"]==r["entries"]["J"]
                                    for r in archives.values()),"archive match")
    for who,row in zip("AJ",screen["runs"],strict=True):
        last=archives[row["end"]]
        check(last["entries"][who]==dict(gamestate=row["game"],meta=row["meta"]) and
              last["position"][who]["count"]==row["counter"],"inconsistent archive")
        if year=="2307":
            ok=(row["counter"],row["controllers"])==(155193703,56)
        else:
            july=archives["autosave_2311.07.01"]["position"][who]
            ok=trial["signs"][who] and (july["count"],row["counter"])==(35871873,50475419)
        check(trial["earlier"][who]["prediction"]==ok,"prediction changed")
    return dict(prediction={k:v["prediction"] for k,v in trial["earlier"].items()},
                asynchronous=sum(r["rows"] for r in profiles.values()),peak_drop=joint["minimum_peak_drop"],
                archival_match=trial["matches_older"],reference=ref["tag"],digest=fingerprint(trial))


def report(primary,more):
    fixed=primary["J"]
    check(set(fixed)==set(DATES) and set(more)==set(EXTRA),"wrong annual sample")
    reference=load("v28m-control")["M"]
    results={}
    checks={}
    for date in DATES:
        item=fixed[date]
        check(item["runs"][0]==reference[date]["runs"][0] and
              all(item[k]==reference[date][k] for k in ("save","start","start_sha256","settings")),
              "different existing original")
        results[date]=inspect(date,item,"eq03s"+date[:4]+"A","eq30s"+date[:4]+"J")
    for date in EXTRA:
        tag="eq31s"+date[:4]
        trial=more[date]
        case=trial["comparison"]
        results[date]=inspect(date,case,tag+"A",tag+"J")
        cohort=J if date==EXTRA[0] else G
        checks[date]=supplemental(date,trial,load(cohort.version+"-y"+date[:4],ROOT/"benchmarks"))
    check(len({tag for row in results.values() for tag in row["tags"]})==12 and
          all(t["settings"]==fixed[DATES[0]]["settings"]
              for t in [*fixed.values(),*(m["comparison"] for m in more.values())]),"reused process or setup")
    rows=list(results.values())
    return dict(image=J.identity,ticks=sum(x["ticks"] for x in rows),
                controllers=[sum(x["controllers"][k] for x in rows) for k in range(2)],
                paired=sum(x["same"] for x in rows),years=results,supplemental=checks)


def saved():
    return report(load("v29cb-control"),{d:load("v29cb-sync-"+d[:4]) for d in EXTRA})


if __name__=="__main__":
    print(json.dumps(saved(),sort_keys=True,indent=1))
