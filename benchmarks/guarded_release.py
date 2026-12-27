"""Compute joint historical and matched timing results from complete process records."""
from argparse import ArgumentParser
from collections import Counter,defaultdict
from fractions import Fraction
from pathlib import Path
import json

from .guarded_years import check,PRODUCTS,UI,summarize,COHORTS,G

ROOT=Path(__file__).resolve().parents[1]
DATES=("2200.01.01","2274.03.07","2310.03.25","2320.03.25")
YEARS=("2307.03.17","2311.01.01")
SCENES={"m"+d[:4]:("sim",d) for d in DATES}|{"y"+d[:4]:("serialtime",d) for d in YEARS}
SCENES["u"]=("ui",DATES[2])
NATURAL="A1 G1 G2 A2 G3 A3 A4 G4 A5 G5 G6 A6".split()
RUN_KEYS=("ticks","paused","annual","autosaves","final_count","inputs","effects","selections")
DECADE_FIELDS=("checkpoints","retained_autosaves","inputs","decisions_sha256","effects_sha256",
               "errors_sha256","game_log")


def distance(left,right):
    """Unpaired empirical frequencies only. Each run contributes one observation."""
    require_both=left.total()>0 and right.total()>0
    check(require_both,"empty empirical distribution")
    delta=sum(abs(Fraction(left[k],left.total())-Fraction(right[k],right.total()))
              for k in left.keys()|right.keys())/2
    return [delta.numerator,delta.denominator]


def fixed_trials(data,*,cohort=G):
    pairs=data[cohort.role]
    check(set(pairs)==set(DATES),"fixed dates")
    for d,t in pairs.items():
        check(t["images"]=={cohort.products["A"]:"B",cohort.identity:"C"} and
              len(t["runs"])==2 and len(t["pairs"])==1,"incorrect fixed images")
        a,g=t["runs"]
        pair=t["pairs"][0]
        check([a["tag"],g["tag"]]==["eq03s"+d[:4]+"A",cohort.prefix+"s"+d[:4]+cohort.role] and
              pair["tags"]==[a["tag"],g["tag"]],"fixed order")
        check(pair["synchronous"]["ticks"]==(3600 if d==DATES[0] else 3594),"wrong duration")
        check((a["history"]==g["history"])==t["same_history"],"fixed history flag")
    return dict(ticks=sum(x["pairs"][0]["synchronous"]["ticks"] for x in pairs.values()),
                controllers=sum(x["runs"][0]["controller_records"] for x in pairs.values()),
                equal=all(x["same_history"] and x["pairs"][0]["observations_equal"] for x in pairs.values()))


def natural(data,fixed,*,complete=True,cohort=G):
    rows=data["runs"]
    n=len(rows)
    labels=[k.replace("G",cohort.role) for k in NATURAL[:n]]
    check(n in (4,8,12) and [r["tag"] for r in rows]==[cohort.prefix+"r"+k for k in labels],
          "invalid order or count")
    reference=fixed[cohort.role][DATES[-1]]
    check(data["input"]==reference["save"],"different late input")
    counts={role:Counter() for role in ("A",cohort.role)}
    by_sign={True:set(),False:set()}
    by_role={key:set() for key in counts}
    payload={}
    joint=defaultdict(list)
    for index,row in enumerate(rows):
        if index in (4,8):
            check(not all(len(v)==2 for v in by_role.values()) and
                  all(len(v)<=1 for v in by_sign.values()),"late stopping condition already met")
        who=row["role"]
        label=row["history"]
        sign=row["predicted_positive"]
        path=row["route"]
        check(who==labels[index][0] and type(sign) is bool and path["positive"]==sign and
              path["low_byte"]==7 and path["entry_rva"]=="0x1a9763c" and
              path["power"]==43295744 and path["queries"]==1,
              "different role or class")
        check(len(label)==64 and bytes.fromhex(label).hex()==label,"joint history id")
        check(row["before"]==961356022,"different starting count")
        current={k:row[k] for k in RUN_KEYS}
        check(payload.setdefault(label,current)==current,"conflicting outcomes for same history")
        counts[who][label]+=1
        by_sign[sign].add(label)
        by_role[who].add(sign)
        joint[label].append(row["tag"])
    both=all(len(v)==2 for v in by_role.values())
    consistent=all(len(v)<=1 for v in by_sign.values())
    check(data["coverage"]=={k:sorted(v) for k,v in by_role.items()} and data["two_signs"]==both,
          "inconsistent coverage flags")
    consistent=consistent and data["consistent"] and all(r["after"]==961365363+2*r["predicted_positive"]
                                                       for r in rows)
    if complete:
        check(n==12 or not consistent or both,"unfinished group sequence")
    a,g=counts["A"],counts[cohort.role]
    original=reference["runs"][0]
    overlap={label:dict(original=a[label],candidate=g[label],tags=tags,
                        same_fixed_original=label==original["history"],**payload[label])
             for label,tags in sorted(joint.items())}
    return dict(groups=n//4,runs=n,consistent=consistent,both_signs=both,
                same_observed_set=a.keys()==g.keys(),histories=overlap,
                same_counts=a==g,empirical_total_variation=distance(a,g),
                positive={k:sum(r["role"]==k and r["predicted_positive"] for r in rows) for k in counts},
                paired_per_history=sum((a&g).values()))


def decades(data,*,cohort=G):
    a,g=data["runs"]
    check([a["tag"],g["tag"]]==[cohort.prefix+"d"+k for k in ("A",cohort.role)] and
          [a["product"],g["product"]]==[cohort.products["A"],cohort.identity],"decade identities")
    for row in (a,g):
        check(len(row["seconds"])==10 and len(row["checkpoints"])==10 and
              len(row["retained_autosaves"])==5,"decade duration")
        check(all(type(x) in (int,float) and 0<x<float("inf") for x in row["seconds"]),"year time")
        check([p["date"] for p in row["checkpoints"]]==[f"{i}.03.25" for i in range(2311,2321)],
              "checkpoint order")
    diff=[k for k in DECADE_FIELDS if a[k]!=g[k]]
    annual=[{k:x[k]==y[k] for k in x} for x,y in zip(a["checkpoints"],g["checkpoints"],strict=True)]
    check(data["different"]==diff and data["annual"]==annual,"decade projections")
    return dict(different=diff,first_annual=next((i+1 for i,x in enumerate(annual) if not all(x.values())),None),
                totals=[sum(row["seconds"]) for row in (a,g)],
                slowest=[max(row["seconds"]) for row in (a,g)])


def screening(measurements,*,cohort=G):
    check(set(measurements)==set(SCENES),"missing trial")
    failures={}
    gates={}
    for code,(mode,d) in SCENES.items():
        info=measurements[code]
        check(info["mode"]==mode and info["date"]==d and info["products"]==cohort.products,"different scene")
        outcome=summarize(info,cohort=cohort)
        check(info["summary"]==outcome,"changed timing claims")
        if mode=="sim":
            gates[d]=outcome["gates"]
        for ref in ("A","R"):
            for name in (UI if mode=="ui" else ("seconds",)):
                x=outcome[ref][name]
                issues=[]
                if x["matched"]<2:
                    issues.append("incomplete_pairing")
                if not x["all_faster"]:
                    issues.append("non_improving_pair")
                if x["worst_run_change_pct"]>0:
                    issues.append("slower_maximum")
                if x["direction"]!="faster":
                    issues.append(x["direction"])
                if issues:
                    failures[f"{code}/{ref}/{name}"]=issues
    return dict(gates=gates,unresolved_or_slower=failures)


def audit(fixed,late,measurements,decade,*,cohort=G):
    from verification.v11_evidence import release_checks
    serial=fixed_trials(fixed,cohort=cohort)
    histories=natural(late,fixed,cohort=cohort)
    timed=screening(measurements,cohort=cohort)
    decade_results=decades(decade,cohort=cohort)
    for code,data in measurements.items():
        check(data["content"]==fixed["dlc"]["host"],"different DLC")
        if code=="u":
            check(data["paused"]==fixed["dlc"]["paused"],"different paused state")
        else:
            check(data["settings"]==fixed["dlc"]["settings"],"different timing setup")
        if data["date"] in DATES:
            check(data["save"]==fixed[cohort.role][data["date"]]["save"],"different save")
    check(decade["save"]==fixed[cohort.role][DATES[2]]["save"] and decade["start"]==fixed["dlc"]["paused"] and
          decade["settings"]==fixed["dlc"]["settings"] and
          decade["content"]==fixed["dlc"]["host"],"different decade setup")
    records={name:r|dict(trial=dict(inputs=r["inputs"])) for name,r in
             zip(("origDec10",cohort.version+"Dec10"),decade["runs"],strict=True)}
    prior=dict(serial=fixed[cohort.role],histories=dict(current_only=histories),
               bench=dict(gates=timed["gates"]),decade=records)
    old=release_checks(prior,candidate=cohort.version)
    return dict(version=cohort.version,identity=cohort.identity,historical_checks=old,
                fixed=serial,late=histories,performance=timed,decade=decade_results)


def read_saved(root=ROOT,*,cohort=G):
    def get(name,area="evidence"):
        return json.loads((root/area/(cohort.version+"-"+name+".json")).read_bytes())
    return audit(get("control"),get("late"),{k:get(k,"benchmarks") for k in SCENES},get("decade"),
                 cohort=cohort)


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--version",choices=COHORTS,default=G.version)
    print(json.dumps(read_saved(cohort=COHORTS[parser.parse_args().version]),sort_keys=True,indent=1))
