"""Bind opening effects, choices and the independent first input to the decade records."""
import json
import re

from .motion_counter_records import EVIDENCE,LIVE,SUFFIX,digest,load,log_segments,require


def marker(kind,text):
    if kind=="decision":
        match=re.fullmatch(r"Event ([A-Za-z0-9_.]+) added info about event selection\. "
                           r"selectedOption (\d+), human (-?\d+), playerEventId (\d+)",text)
        require(match,"unknown decision")
        return dict(event=match[1],option=int(match[2]),human=int(match[3]),id=int(match[4]))
    match=re.match(r"^\[([0-9.]+)\] Log effect, (?:file: (events/[A-Za-z0-9_]+\.txt) line: (\d+)"
                   r"|(common/scripted_effects/[A-Za-z0-9_]+\.txt):(\d+) )",text)
    require(match,"unknown opening effect")
    return dict(date=match[1],source=match[2] or match[4],line=int(match[3] or match[5]))


def opening(tag,record,expected):
    folder=LIVE/tag
    require(load(folder/"complete.json")["mode"]=="natural10","wrong history")
    lines=((folder/SUFFIX).parent/"logs/game.log").read_text(errors="replace").splitlines()
    keys=(folder/"input.log").read_text().splitlines()
    states=[load(folder/f"year{i:02d}.json") for i in range(11)]
    require(log_segments(lines,keys,states,record)==expected,"different decade history")
    first=[]
    choices=[]
    period=1
    for index,line in enumerate(lines):
        if "Performance run took" in line:
            period+=1
        for token,kind in (("eventcommands.cpp","decision"),("effect_impl.cpp","effect")):
            if token not in line or (kind=="effect" and period>1):
                continue
            parsed=marker(kind,line.partition("]: ")[-1])
            if period==1:
                first.append(dict(index=index,kind=kind,**parsed))
            if kind=="decision":
                choices.append(dict(index=index,period=period,**parsed))
    day,tick,response=keys[0].split(maxsplit=2)
    require(response=="Return","first input changed")
    return dict(period1=first,first_input=[int(day),int(tick),response],choices=choices)


def report():
    old=load(EVIDENCE/"v28m-counter-years.json")
    out={}
    for version in ("v25g","v28m"):
        prior=load(EVIDENCE/(version+"-decade.json"))
        require(old["trials"][version]["decade"]==digest(prior),"different decade")
        for run in prior["runs"]:
            tag=run["tag"]
            out[tag]=opening(tag,run,old["runs"][tag]["events"])
    return out


if __name__=="__main__":
    print(json.dumps(report(),sort_keys=True,indent=1))
