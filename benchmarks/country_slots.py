"""Track the four snapshots separately from the two controller checkpoints."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import json

from .guarded_years import check,COHORTS
from .clock_report import digest


ROOT=Path(__file__).resolve().parents[1]
OLD=402653215
MASK=(1<<24)-1
TYPES={"pirate":"2321.01.01","marauder_raiders":"2321.01.10"}
FILES=("2320.03.25","autosave_2320.07.01","autosave_2321.01.01","2321.03.25")


def load(name):
    return json.loads((ROOT/name).read_bytes())


def expect(row):
    """Evaluate all predictions, including a negative result and absent new objects."""
    start,july,january,end=row["archives"]
    first=start["watch"]["31"]
    check(first["key"]==OLD and first["active"] and first["type"]=="pirate","different initial country")
    old=july["watch"]["31"]
    checks=dict(summer=old["key"]==OLD and old["active"] and old["type"]=="pirate",
                removed=OLD in end["removed"],total=end["live"] in (68,69))
    created=end["created"]
    reports=[]
    if created:
        checks["one"]=len(created)==1
    for identity in created:
        key=str(identity&MASK)
        item=end["watch"][key]
        check(item["key"]==identity and item["active"],"wrong new country")
        january_row=january["watch"].get(key)
        present=identity in january["created"]
        if present:
            check(january_row and january_row["key"]==identity and january_row["active"],
                  "wrong January country")
        wanted=TYPES.get(item["type"])
        checks[str(identity)+"_type_date"]=wanted is not None and item["changed"]==wanted
        checks[str(identity)+"_january"]=wanted is not None and present==(wanted=="2321.01.01")
        reports.append(dict(key=identity,slot=int(key),generation=item["generation"],january=present,
                            changed=item["changed"],type=item["type"]))
    return dict(checks=checks,created=reports,passed=all(checks.values()))


def verify(row,stock):
    a=row["archives"]
    check(tuple(r["name"] for r in a)==FILES and a[0]==stock,"different initial state")
    for r in a:
        check(r["live"]==sum(r["types"].values())<=r["records"] and
              r["live"]==stock["live"]+len(r["created"])-len(r["removed"]),"country count")
        check(not (set(r["created"])&set(r["removed"])),"overlapping creation and removal")
        check(set(("10","31","47"))<=set(r["watch"]),"missing monitored slots")
        for slot,info in r["watch"].items():
            check(0<=int(slot)<=MASK and 0<=info["generation"]<256 and
                  info["key"]==(info["generation"]<<24)|int(slot),"wrong handle")
            if info["active"]:
                check(set(info["ai"])=={"seed","count","sync_seed","sync_count"} and
                      all(type(x) is int and 0<=x<1<<32 for x in info["ai"].values()),
                      "controller values")
            else:
                check(set(info)=={"key","generation","active"},"payload on empty slot")
        if "paused" in r:
            p=r["paused"]
            check(r["live"]+len(p["paused_only"])-len(p["saved_only"])==p["handles"],
                  "checkpoint population")
    end=a[-1]
    p=end["paused"]
    matches=not (p["saved_only"] or p["paused_only"] or p["values"]) and all(
                 p[k]==end[k] for k in ("count","tick","seed"))
    return expect(row)|dict(tag=row["tag"],live=[r["live"] for r in a],same_final=matches,
                            removed=end["removed"],retyped=end["retyped"])


def report(version,data=None):
    cohort=COHORTS[version]
    if data is None:
        data=load("evidence/"+version+"-country-slots.json")
    ref=ROOT/"benchmarks"/(version+"-m2320.json")
    timed=json.loads(ref.read_bytes())
    archive=load("evidence/"+version+"-m2320-forks.json")
    check(data["source"]==sha256(ref.read_bytes()).hexdigest() and data["version"]==version and
          data["save"]==timed["save"] and timed["products"]==cohort.products and
          timed["settings"]==digest(data["settings"]["measured"]),"timing identity")
    samples=data["runs"]
    old=samples[6:]
    if version=="v25g":
        check([r["tag"] for r in old]==["n2320r1O","n2320r2O","n2320r3O","n2320r4O","m2320r1O","m2320r2O"]
              and all(r["image"]==cohort.products["A"] and r["settings"]=="earlier" for r in old)
              and [k for k,v in data["settings"]["earlier"].items() if v!=data["settings"]["measured"][k]]
              ==["settings.txt"],"different retrospective controls")
    else:
        check(len(samples)==6 and not old,"unexpected older trials")
    for trial,row in zip(timed["runs"],samples[:6],strict=True):
        tag=trial["label"]
        end=trial["end"]
        p=row["archives"][-1]["paused"]
        check(trial["tag"]==row["tag"] and row["settings"]=="measured" and
              row["image"]==cohort.products[tag[0]] and p["fingerprint"]==end["paused_sha256"]
              and p["ai"]==end["ai_sha256"] and p["count"]==end["count"] and p["handles"]==end["ai_count"],
              "checkpoint identity")
        for r in row["archives"][1:]:
            old_entry=archive["archives"][r["name"]]
            check(r["entries"]==old_entry["entries"][tag] and
                  all(r[k]==v for k,v in old_entry["position"][tag].items()),"different stored bytes")
    start=samples[0]["archives"][0]
    paused=start["paused"]
    check(paused["snapshot"]==timed["start"],"wrong start")
    diffs=paused["values"]
    load_result=dict(count_change=paused["count"]-start["count"],controllers=len(diffs),
                     fields=sorted({field for v in diffs.values() for field in v}),
                     sync_change=sum(v["sync_count"][1]-v["sync_count"][0] for v in diffs.values()
                                     if "sync_count" in v))
    return dict(load=load_result,results=[verify(row,start) for row in samples])


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("version",choices=COHORTS)
    print(json.dumps(report(cli.parse_args().version),indent=1,sort_keys=True))
