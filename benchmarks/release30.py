"""Recompute v30d vs stock paired results. No game files are needed for this step."""
from argparse import ArgumentParser
import csv
from dataclasses import dataclass
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
from statistics import median
import sys

from patcher import ORIGINAL
from patcher.release import PRODUCT


HERE = Path(__file__).resolve().parent
PLAN = HERE/"release30-plan.zh-CN.md"
REPORT = HERE/"v30d-stock.json"
DATES = ("2200.01.01","2274.03.07","2307.03.17","2310.03.25","2311.01.01","2320.03.25")
SAVES = dict(zip(DATES, (
    "9635d174d5cf7e0821067fb30cc0cdc5407b806ade3a3cdd5458eef2f7aa4fe6",
    "e56c53e0645849b200558e570979b1cedbbce081599a02a28bf8122e95ecec9f",
    "f1731c2d5b9835339638521c5e901471dd86e36762d6afca18965690dd41964b",
    "4b76853457f0a8b520b30bb8cd829871d0becee67974984ca9dc9cd701314d40",
    "0cf6bfd5e3b31df9e3be0be6f7019f9968d888ea872a35f6a6ed26595c9eeaa3",
    "df607dedb84fef9114b7f973918d1a5afecc6e02afd35bfc1ace69a4d26fcca1",
), strict=True))
LABELS = ("A1","L1","L2","A2")
IMAGES = {"A":ORIGINAL,"L":PRODUCT}
ANNUAL = ("sim","serialtime","tasktime","year","natural10")
FRAME = ("idle_ms","full_ms","full_p95","drag_peak_ms","worst_drag_ms")
PLAY = ("single_ms","single_p95","system_idle_ms","system_idle_p95",
        "system_ms","system_p95","playing_ms","playing_p95","days30_s")


@dataclass(frozen=True)
class Scenario:
    mode: str
    date: str
    prefix: str

    @property
    def name(self):
        return self.mode + self.date[:4]

    @property
    def labels(self):
        # At the requested release cutoff the first 2310 serial pair was
        # complete. L2 had started. No later timing is part of this report.
        return LABELS[:2] if self.name=="serialtime2310" else LABELS

    @property
    def fields(self):
        if self.mode=="ui":
            return FRAME
        if self.mode=="play":
            return PLAY
        if self.mode=="year":
            return (*FRAME,"year_s")
        return ("decade_s",) if self.mode=="natural10" else ("year_s",)

    def paused(self, key):
        return key in FRAME or key in PLAY[:6]


SCENARIOS = (
    Scenario("ui",DATES[3],"eq33u"),
    Scenario("play",DATES[3],"eq34p2310r"),
    *(Scenario("sim",d,"eq34n"+d[:4]) for d in DATES),
    Scenario("year",DATES[3],"eq34y2310"),
    Scenario("tasktime",DATES[2],"eq34t2307"),
    *(Scenario("serialtime",d,"eq33y2307" if d==DATES[2] else "eq34s"+d[:4]) for d in DATES[:4]),
)


def check(ok, *why):
    if not ok:
        raise ValueError(*why)


def compare(values):
    """One pair per index. Frames, ticks and individual years are not replicas."""
    a,b = values["A"],values["L"]
    check(len(a) == len(b) and len(a) in (1,2) and
          all(type(t) in (float,int) and isfinite(t) and t>0 for t in a+b), "invalid samples")
    delta = [100*(y/x-1) for x,y in zip(a,b,strict=True)]
    gains = [100*(x/y-1) for x,y in zip(a,b,strict=True)]
    row = dict(stock=median(a), v30d=median(b), paired_pct=delta, change_pct=median(delta),
               worst_stock=max(a), worst_v30d=max(b), throughput_pct=median(gains))
    if len(a)==1:
        return row | dict(direction="single",spread_pct=None)
    spread = [100*(max(xs)-min(xs))/median(xs) for xs in (a,b)]
    clear = abs(row["change_pct"])>max(spread)
    direction = "faster" if clear and max(delta)<0 else "slower" if clear and min(delta)>0 else "mixed"
    return row | dict(direction=direction, spread_pct=spread)


def differences(left,right):
    check(left.keys()==right.keys(), "different observation fields")
    return sorted(k for k in left if left[k]!=right[k])


def digest(value):
    return sha256(json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()


def valid_hash(value):
    return isinstance(value,str) and len(value)==64 and set(value)<=set("0123456789abcdef")


def check_frames(mode, row):
    names = {"system-idle","single","system-full","playing"} if mode=="play" else {"full","idle"}
    keys = {"system","playing"} if mode=="play" else {"galaxy"}
    check(set(row["frames"])==names and all(type(n) is int and n>=4 for n in row["frames"].values()),
          "missing or invalid window updates")
    check(set(row["selection"])==keys and all(valid_hash(v) for v in row["selection"].values()),
          "missing selected objects")


def check_play(row):
    t = row["finish"]
    counts = row["history"]["daily"]
    check((t["ticks"],t["days"],t["date"],t["tick"])==(300,30,831714,6) and
          len(counts)==30 and all(type(c) is int and 0<=c<2**32 for c in counts)
          and t["count"]==counts[-1], "timing boundary")


def check_outputs(spec, row):
    history = row["history"]
    paused = spec.mode in ("ui","year","play")
    if paused:
        check(history["paused"]==row["start"], "wrong UI checkpoint")
        check_frames(spec.mode,row)
    else:
        check(not row["selection"],"unexpected selection")
    if spec.mode in ("year","ui"):
        drag = row["drag_ms"]
        check(len(drag)==3 and median(drag)==row["metrics"]["drag_peak_ms"]
              and max(drag)==row["metrics"]["worst_drag_ms"], "invalid drag measurements")
    if spec.mode in ANNUAL:
        years = 10 if spec.mode=="natural10" else 1
        check(len(row["year_seconds"])==len(row["annual"])==years and
              all(isfinite(x) and x>0 for x in row["year_seconds"]) and
              sum(row["year_seconds"])==row["metrics"][spec.fields[-1]], "year sum")
        check(set(history)=={"actions","decisions","effects","endpoints","game_log","error_log","saves"}
              | ({"paused"} if paused else set()) and
              all(valid_hash(v) for k,v in history.items() if k!="saves")
              and history["endpoints"]==digest(row["annual"]), "incomplete history")
        saves = history["saves"]
        dates = [str(int(spec.date[:4])+i)+spec.date[4:] for i in range(1,years+1)]
        check([p["date"] for p in row["annual"]]==dates and set(dates)<=set(saves)
              and all(p["controller_count"]>0 and valid_hash(p["paused"]) for p in row["annual"]),
              "wrong anniversary")
        check(set(saves)==set(row["members"]) and len(saves)==years+(5 if years==10 else 2)
              and all(k.startswith("autosave_") for k in set(saves)-set(dates))
              and all(valid_hash(v) for v in saves.values())
              and all(set(item)=={"gamestate","meta"} and all(valid_hash(v) for v in item.values())
                      for item in row["members"].values()), "output coverage")
    elif spec.mode=="play":
        check(set(history)=={"paused","daily"},"incomplete play history")
        check_play(row)
        t = row["finish"]
        day,tick,_ = row["after_pause"]
        check(0<=tick<10 and day*10+tick>=t["date"]*10+t["tick"], "pause precedes timing")
    else:
        check(set(history)=={"paused"},"unexpected UI history")


def summarize(spec, rows):
    check([row["tag"] for row in rows]==[spec.prefix+s for s in spec.labels], spec.name,"order")
    records = dict(zip(spec.labels,rows,strict=True))
    for label,r in records.items():
        check(r["image"]==IMAGES[label[0]] and set(r["metrics"])==set(spec.fields),
              spec.name,label,"wrong program or measurements")
        check(valid_hash(r["start"]) and valid_hash(r["settings"]) and
              r["start"]==rows[0]["start"] and r["save"]==SAVES[spec.date] and
              r["settings"]==rows[0]["settings"] and r["selection"]==rows[0]["selection"],
              spec.name,label,"changed inputs")
        check(r["options"]==dict(ai=int(spec.mode!="tasktime"),workers=int(spec.mode!="serialtime")),
              spec.name,label,"wrong AI or workers")
        check_outputs(spec,r)
    pair_labels = [("A1","L1")] if len(rows)==2 else [("A1","L1"),("A2","L2")]
    results = {}
    for metric in spec.fields:
        values = {k:[records[k+str(i)]["metrics"][metric] for i in range(1,len(pair_labels)+1)]
                  for k in IMAGES}
        results[metric] = compare(values)
    pairs = []
    for a,b in pair_labels:
        x,y = records[a]["history"],records[b]["history"]
        item = dict(labels=[a,b], different=differences(x,y))
        if spec.mode in ANNUAL:
            xs,ys = x["saves"],y["saves"]
            item["same_files"] = sorted(k for k in xs if xs[k]==ys.get(k))
            item["same_members"] = {member:sorted(k for k in xs if k in ys and
                records[a]["members"][k][member]==records[b]["members"][k][member])
                for member in ("meta","gamestate")}
            check(all(set(item["same_files"])<=set(m) for m in item["same_members"].values()),
                  "identical archive cannot have different members")
            item["same_years"] = [j for j,(u,v) in enumerate(zip(records[a]["annual"],
                                    records[b]["annual"],strict=True),1) if u==v]
        if spec.mode=="play":
            item["first_different_day"] = next((j for j,(u,v) in enumerate(
                zip(x["daily"],y["daily"],strict=True),1) if u!=v),None)
        pairs.append(item)
    within = {k:differences(records[k+"1"]["history"],records[k+"2"]["history"])
              for k in IMAGES} if len(rows)==4 else {}
    matched = sum(not p["different"] for p in pairs)
    for key,metric in results.items():
        # Keep the observed time change for every launch, even with different
        # work. Never label that contrast as a speed gain or a regression.
        metric["matched"] = len(pairs) if spec.paused(key) else matched
        metric["elapsed_direction"] = metric["direction"]
        if metric["matched"]!=len(pairs):
            metric["direction"] = "different_history"
            metric["throughput_pct"] = None
    return dict(metrics=results, pairs=pairs, within=within,
                same_history=matched)


def validate(report):
    check(report["products"]==IMAGES and report["plan"]==sha256(PLAN.read_bytes()).hexdigest(),
          "unexpected benchmark baseline or plan")
    check(set(report["scenarios"])=={s.name for s in SCENARIOS}, "missing scene")
    content = report["content"]
    check(not content["disabled"] and len(set(content["enabled"]))==29
          and len(set(content["unknown"]))==4, "unexpected DLC coverage")
    failed, = report["interrupted"]
    complete = report["scenarios"]["play2310"]["runs"][0]
    check(failed["image"]==IMAGES["A"] and failed["tag"]=="eq34p2310A1" and
          failed["selection"]==complete["selection"] and failed["save"]==complete["save"]
          and failed["history"]["paused"]==complete["start"]
          and failed["reason"]=="unstable post-pause sample"
          and set(failed["metrics"])==set(PLAY)
          and all(isfinite(v) and v>0 for v in failed["metrics"].values()), "incomplete trial")
    check_frames("play",failed)
    check_play(failed)
    stop = report["cutoff"]
    check(stop["tag"]=="eq34s2310L2" and stop["image"]==IMAGES["L"] and
          stop["save"]==SAVES[DATES[3]] and stop["reason"]=="expedited delivery"
          and 0<stop["observed_ticks"]<3594,"release cutoff")
    settings, starts, galaxy = set(), {}, set()
    for s in SCENARIOS:
        data = report["scenarios"][s.name]
        check(data["mode"]==s.mode and data["date"]==s.date and
              data["summary"]==summarize(s,data["runs"]),s.name,"stale results")
        first = data["runs"][0]
        settings.add(first["settings"])
        check(starts.setdefault(s.date,first["start"])==first["start"],s.name,"inconsistent start")
        if s.mode in ("play","year","ui"):
            galaxy.add(first["selection"]["playing" if s.mode=="play" else "galaxy"])
    check(len(settings)==len(galaxy)==1,"changed settings or selected objects")
    check(report["annual_totals"]==annual_totals(report),"wrong year totals")
    return report


def annual_totals(report):
    """Sum seconds of the fixed one-year pairs. Exclude UI, 30 days and the continuous decade."""
    year_pairs = []
    for spec in SCENARIOS:
        if "year_s" not in spec.fields:
            continue
        case = report["scenarios"][spec.name]
        rows = dict(zip(spec.labels,case["runs"],strict=True))
        for p in case["summary"]["pairs"]:
            a,b = (rows[k]["metrics"]["year_s"] for k in p["labels"])
            year_pairs.append((a,b,not p["different"],case["summary"]["same_history"]==2))

    def totals(rows):
        stock = sum(r[0] for r in rows)
        trial = sum(r[1] for r in rows)
        return dict(pairs=len(rows),stock_s=stock,v30d_s=trial,seconds_saved=stock-trial,
                    elapsed_pct=100*(trial/stock-1) if rows else None,
                    lower=sum(r[1]<r[0] for r in rows),higher=sum(r[1]>r[0] for r in rows))
    return dict(all=totals(year_pairs),matched=totals([r for r in year_pairs if r[2]]),
                both_matched=totals([r for r in year_pairs if r[3]]))


def table(report):
    yield ["scene","date","metric","pair","stock","v30d","elapsed_change_pct",
           "same_observations","different","stock_run","v30d_run"]
    for s in SCENARIOS:
        case = report["scenarios"][s.name]
        records = dict(zip(s.labels,case["runs"],strict=True))
        for key in s.fields:
            for i,p in enumerate(case["summary"]["pairs"]):
                a,b = (records[k] for k in p["labels"])
                different = [] if s.paused(key) else p["different"]
                yield [s.mode,s.date,key,i+1,a["metrics"][key],b["metrics"][key],
                       case["summary"]["metrics"][key]["paired_pct"][i],
                       not different," ".join(different),a["tag"],b["tag"]]


def movement():
    """Two stock executions share one v30d sample per group and balanced order."""
    from . import motion_local,motion_pairs
    evidence = HERE.parent/"evidence/v30d"
    regular = json.loads((evidence/"timing.json").read_bytes())
    separate = json.loads((evidence/"paired-angles.json").read_bytes())
    proof = evidence/"proof.json"
    check(json.loads(proof.read_bytes())["product"]==PRODUCT,"wrong release")
    motion_local.evaluate(regular,proof)
    fixtures = separate["fixtures"]
    check(separate["driver"]==motion_pairs.native.sha_file(motion_pairs.DRIVER)
          and separate["asm"]==motion_pairs.native.sha_file(motion_pairs.stage.ASM)
          and fixtures["A"]==fixtures["B"] and len({v["runner_sha256"] for v in fixtures.values()})==1
          and motion_pairs.summarize(separate)==separate["groups"],"wrong split angle results")
    yield ["inputs","group","calls_per_process","orders","stock_A_ns","stock_B_ns","v30d_ns","v9_ns",
           "vs_stock_A_pct","vs_stock_B_pct","vs_v9_pct","stock_B_vs_A_pct",
           "faster_than_A","faster_than_B","faster_than_v9","worst_pair_A_pct","worst_pair_B_pct"]
    for group,report in (("original_and_synthetic",regular),("independent_angles",separate)):
        for name,row in sorted(report["groups"].items()):
            measures = row["paired"]
            count = report["counts"][name] if report is regular else report["calls"]
            yield [group,name,count,len(motion_local.ORDER),*(row["ns"][key] for key in "ABCV"),
                   *(measures[key]["median_pct"] for key in ("CA","CB","CV","BA")),
                   *(measures[key]["faster"] for key in ("CA","CB","CV")),
                   *(measures[key]["max_pct"] for key in ("CA","CB"))]


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    outputs = cli.add_mutually_exclusive_group()
    outputs.add_argument("--csv",action="store_true",help="include both measurements of each original pair")
    outputs.add_argument("--motion",action="store_true",help="recalculate all 42 movement groups as CSV")
    args = cli.parse_args()
    if args.motion:
        csv.writer(sys.stdout,lineterminator="\n").writerows(movement())
        sys.exit(0)
    report = validate(json.loads(REPORT.read_bytes()))
    if args.csv:
        csv.writer(sys.stdout,lineterminator="\n").writerows(table(report))
    else:
        for spec in SCENARIOS:
            row = report["scenarios"][spec.name]["summary"]
            for metric in spec.fields:
                r = row["metrics"][metric]
                print(f"{spec.name:16} {metric:18} {r['stock']:9.3f} {r['v30d']:9.3f} "
                      f"{r['change_pct']:+7.2f}%  {r['direction']:17} "
                      f"{r['matched']}/{len(row['pairs'])} matched")
        for name,row in report["annual_totals"].items():
            print(f"One-year sums ({name}) {row['pairs']} pairs, "
                  f"stock {row['stock_s']:.3f} s, v30d {row['v30d_s']:.3f} s")
