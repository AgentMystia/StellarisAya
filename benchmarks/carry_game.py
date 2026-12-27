"""Evaluate the two predeclared v29cb game screens without selecting individual runs."""
from hashlib import sha256
import json
from pathlib import Path

from . import guarded_years as games


HERE=Path(__file__).resolve().parent
EVIDENCE=HERE.parent/"evidence"


def load(folder,name):
    return json.loads((folder/f"v29cb-{name}.json").read_bytes())


def fingerprint(value):
    return sha256(json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def checked(report,controls,kind):
    expected={"u":("ui","2310.03.25"),"y2307":("serialtime","2307.03.17")}
    target=games.J
    games.check((report["mode"],report["date"])==expected[kind] and report["products"]==target.products
                and report["content"]==controls["dlc"]["host"],"different game environment")
    fresh=games.summarize(report,cohort=target)
    games.check(fresh==report["summary"],"stored summary differs")
    if kind=="u":
        games.check(report["paused"]==controls["dlc"]["paused"] and
                    report["save"]==controls["J"]["2310.03.25"]["save"],"paused identity")
        for row in report["runs"]:
            games.check(row["frames"]>0 and row["drag_ms"]<=row["drag_worst_ms"],"frame order")
    else:
        games.check(report["settings"]==controls["dlc"]["settings"],"settings")
    return fresh


def evaluate(controls,ui,year,forks):
    games.check(all(x["same_history"] and x["pairs"][0]["observations_equal"]
                    for x in controls["J"].values()) and len(controls["J"])==4,"missing fixed histories")
    first=checked(ui,controls,"u")
    later=checked(year,controls,"y2307")
    games.check(forks["screen"]==fingerprint(year) and tuple(forks["order"])==games.J.order,"wrong archive proof")
    groups={}
    for r in year["runs"]:
        groups.setdefault(fingerprint({k:r[k] for k in games.VISIBLE}),[]).append(r["label"])
        terminal=forks["archives"][r["end"]["date"]]
        games.check(terminal["entries"][r["label"]]=={k:v["sha256"] for k,v in r["end"]["archive"].items()},
                    "year file")
    games.check(groups==forks["groups"],"different grouping")
    rates={}
    for key in ("A","R"):
        rows=first[key]|{"seconds":later[key]["seconds"]}
        rates[key]={k:dict(status=d["direction"],matched=d["matched"],change=d["median_change_pct"],
                           strict=d["matched_direction"] if k=="seconds" else d["direction"],
                           worst_pair=max(p["change_pct"] for p in d["pairs"])) for k,d in rows.items()}
    stops=[]
    if any(d["status"]=="slower" for d in rates["A"].values()):
        stops.append("slower_than_stock")
    if rates["A"]["seconds"]["matched"]<2:
        stops.append("unmatched_year")
    if not any(d["strict"]=="faster" for d in rates["A"].values()):
        stops.append("no_clear_stock_gain")
    baseline=[k for k,r in rates["R"].items() if r["status"]=="slower"]
    return dict(image=games.J.identity,groups=list(groups.values()),rates=rates,stop=stops,slower_than_v9=baseline,
                receipts={key:fingerprint(v) for key,v in zip(("controls","ui","year","archives"),
                          (controls,ui,year,forks),strict=True)})


if __name__=="__main__":
    print(json.dumps(evaluate(load(EVIDENCE,"control"),load(HERE,"u"),load(HERE,"y2307"),
                              load(EVIDENCE,"y2307-forks")),sort_keys=True,indent=1))
