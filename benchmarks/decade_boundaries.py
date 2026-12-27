"""Reconcile the joint daily bounds with all ten unmodified annual observations."""
from argparse import ArgumentParser
import json
from hashlib import sha256
from pathlib import Path

from .guarded_release import COHORTS,decades,check


ROOT=Path(__file__).resolve().parents[1]/"evidence"


def digest(value):
    return sha256(json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()


def audit(base,report):
    version=report["version"]
    result=decades(base,cohort=COHORTS[version])
    check(report["decade"]==digest(base) and len(report["years"])==10,"different observations")
    a,b=base["runs"]
    years=[]
    same={}
    for name in ("inputs","decisions","effects"):
        entry=report[name]
        field=name if name=="inputs" else name+"_sha256"
        check(entry["traces"]==[v[field] for v in (a,b)] and
              (a[field]==b[field])==entry["equal"] and 0<=entry["prefix"]<=min(entry["lengths"]),
              "different actions")
    daily=[0,0]
    per_process=[0,0]
    for i,row in enumerate(report["years"]):
        x,y=a["checkpoints"][i],b["checkpoints"][i]
        first=row["first_day"]
        check(row["year"]==i+1 and row["date"]==x["date"]==y["date"] and
              first==831684+i*360,"date order")
        solution=row["solution"]
        days=set(range(first+1,first+360))-set(solution["missing"])
        check(solution["requested"]==359 and solution["covered"]==len(days)==359-len(solution["missing"])
              and [w[0] for w in solution["witness"]]==sorted(days),"gaps")
        check(0<=solution["separated"]<=len(days) and
              (solution["first"] is None)==(solution["peak"] is None)==(solution["separated"]==0)
              and sum(solution["by_stream"])==solution["extra"] and
              min(solution["by_stream"]+solution["base"])>=0,"invalid descent")
        if solution["first"]:
            for name in ("first","peak"):
                rec=solution[name]
                check(rec["day"] in days and rec["gap"]==max(rec["left"][0]-rec["right"][1],
                      rec["right"][0]-rec["left"][1])>0 and rec["gap"]<=solution["extra"],
                      "invalid interval")
        if not solution["joint_components"]:
            check(solution["extra"]==solution["independent"],"independent bounds")
        for k in range(2):
            positions=[r[1+k] for r in solution["witness"]]
            check(positions==sorted(positions) and all(0<p<row["profile"][k]["samples"] for p in positions),
                  "placement order")
            daily[k]+=solution["base"][k]
            per_process[k]+=solution["by_stream"][k]
        check(all(type(r[-1]) is int and 0<=r[-1]<1<<32 for r in solution["witness"]),"counter range")
        ctrl=row["controllers"]
        check(ctrl["common"]+len(ctrl["only_left"])==x["controllers"] and
              ctrl["common"]+len(ctrl["only_right"])==y["controllers"] and
              ctrl["different"]<=ctrl["common"],"bad controller overlap")
        for key,r in row["saves"].items():
            parts=[v["archive"][key] for v in (x,y)]
            check(r["hashes"]==[v["sha256"] for v in parts] and r["sizes"]==[v["bytes"] for v in parts]
                  and r["equal"]==(parts[0]==parts[1]),"archive mismatch")
            if not r["equal"]:
                check(0<=r["first_byte"]<=min(r["sizes"]),"archive position")
        for key,flag in base["annual"][i].items():
            if flag:
                same.setdefault(key,[]).append(i+1)
        years.append(dict(year=i+1,date=x["date"],seconds=[v["seconds"][i] for v in (a,b)],
            count=[x["global_count"],y["global_count"]],controllers=[x["controllers"],y["controllers"]],
            shared=ctrl["common"],changed=ctrl["different"],sampled=len(days),separate=solution["separated"],
            first=solution["first"],peak=solution["peak"],extra=solution["extra"],
            first_labels=row["saves"]["gamestate"].get("first_labels")))
    return dict(version=version,years=years,annual_same=same,totals=result["totals"],
                sampled=sum(r["sampled"] for r in years),separate=sum(r["separate"] for r in years),
                observed=daily,extra=sum(per_process),witness_costs=per_process)


def read(version):
    return audit(*(json.loads((ROOT/(version+"-"+kind+".json")).read_bytes()) for kind in ("decade","daily")))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("version",choices=COHORTS)
    print(json.dumps(read(cli.parse_args().version),sort_keys=True,indent=1))
