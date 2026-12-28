"""Compare the raw, isolated annual files. Preserve timing-only differences explicitly."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
from zipfile import ZipFile

from patcher import ORIGINAL, motion_local
from .root_flow import require


PROFILE = Path("home/.local/share/Paradox Interactive/Stellaris")
RAW = ("home/ticks.bin","year00.json","year01.json","options00.json","options01.json",
       "complete.json","input.log","home/foreign.tsv","home/seconds.bin","home/shuffle.bin")
TIME = re.compile(rb"^\[\d{2}:\d{2}:\d{2}\]", re.MULTILINE)
ELAPSED = re.compile(rb"Performance run took ([0-9]+(?:\.[0-9]+)?)s(?=\r?$)", re.MULTILINE)


def digest(data):
    return sha256(data).hexdigest()


def compare_logs(first, second, name):
    raw = [p.read_bytes() for p in (first,second)]
    rows = [TIME.sub(b"", body) for body in raw]
    elapsed = [ELAPSED.findall(body) for body in rows]
    require(all(len(times) == int(name=="game.log") for times in elapsed), "time lines", name)
    bodies = [ELAPSED.sub(b"Performance run took <elapsed>", body) for body in rows]
    require(bodies[0] == bodies[1], "non-timing log difference", name)
    return dict(lines=len(bodies[0].splitlines()), equal_raw=raw[0]==raw[1],
                without_times=digest(bodies[0]), elapsed=[x.decode() for group in elapsed for x in group])


def files(lab):
    paths = sorted((lab/PROFILE/"save games").glob("*/*.sav"))
    require(len(paths)==len({p.name for p in paths})==4, "unexpected saves",lab.name)
    require(len({(s.st_dev,s.st_ino) for s in map(Path.stat, paths)})==4,
            "file reused under a different name",lab.name)
    return {p.name:p for p in paths}


def pair(a, b, year):
    x, y = [json.loads((lab/"identity.json").read_bytes()) for lab in (a,b)]
    require(x["image"] == ORIGINAL and y["image"] == motion_local.PRODUCT, "image identity")
    for key in ("date","save","arguments","lab_layout","observer","observer_delay_ms","tick_trace","lab_trade"):
        require(x.get(key)==y.get(key), "different annual input",year,key)
    require(x["date"].startswith(year+".") and x["tick_trace"] and x["observer_delay_ms"]==125,
            "not fixed input",year)
    identical = {}
    for key in RAW:
        left, right = a/key,b/key
        if not left.exists() and not right.exists():
            require((key in {"home/foreign.tsv","home/seconds.bin","home/shuffle.bin"} and
                     year != "2310") or (key=="input.log" and year in ("2200","2320")),
                    "missing record", key)
            continue
        data = left.read_bytes()
        require(not left.samefile(right) and data == right.read_bytes(), "raw difference",year,key)
        identical[key] = dict(bytes=len(data), sha256=digest(data))
    original, trial = files(a), files(b)
    require(original.keys()==trial.keys() and x["date"]+".sav" in original, "different saves",year)
    saves = {}
    for name, path in original.items():
        data = path.read_bytes()
        require(not path.samefile(trial[name]) and data == trial[name].read_bytes(),
                "different saved file",year,name)
        if name == x["date"]+".sav":
            require(digest(data)==x["save"],"starting save changed")
            continue
        with ZipFile(BytesIO(data)) as archive:
            require(sorted(archive.namelist())==["gamestate","meta"] and archive.testzip() is None,
                    "invalid archive",year,name)
        saves[name] = dict(bytes=len(data),sha256=digest(data))
    logs = {name:compare_logs(a/PROFILE/"logs"/name,b/PROFILE/"logs"/name,name)
            for name in ("game.log","error.log")}
    return dict(reference=a.name, trial=b.name, files=identical, identical_saves=saves, logs=logs)


def last_poll(root, primary):
    """A transient game-thread counter may be sampled before the final pause."""
    labels = ("eq03s2310A","eq12pAO","stable252310original","wall25y2310","eq33s2310L")
    keys = ("year00.json","year01.json","input.log","home/ticks.bin","home/foreign.tsv","home/seconds.bin")
    same = {key:(primary/key).read_bytes() for key in keys}
    pause = json.loads(same["year01.json"])
    saves = files(primary)
    observations = {}
    for tag in labels:
        lab = root/tag
        identity = json.loads((lab/"identity.json").read_bytes())
        require(identity["image"] == (motion_local.PRODUCT if tag==labels[-1] else ORIGINAL),
                "wrong comparison",tag)
        require(all(payload==(lab/key).read_bytes() for key,payload in same.items()),
                "different clock or synchronous record",tag)
        other = files(lab)
        require(other.keys()==saves.keys() and all(p.read_bytes()==other[n].read_bytes()
                for n,p in saves.items()), "different saved output",tag)
        reads = [list(map(int,line.split())) for line in (lab/"year01.trace").read_bytes().splitlines()]
        observations[tag] = [v for day,tick,seed,v in reads if
                             (day,tick,seed)==(pause["day"],pause["tick"],pause["seed"])]
    require(observations[labels[-1]] in [observations[k] for k in labels[:-1]],
            "unobserved polling outcome")
    return dict(day=pause["day"],tick=pause["tick"],paused=pause["count"],polls=observations)


def audit(root):
    result = {y:pair(root/f"eq03s{y}A",root/f"eq33s{y}L", y)
              for y in ("2200","2274","2310","2320")}
    return dict(product=motion_local.PRODUCT, years=result, poll=last_poll(root, root/"eq03s2310A"))


def timed_archives(root, screen):
    """Keep same-index comparisons even if one or both stock histories disagree."""
    from benchmarks.guarded_years import L, summarize
    require(screen["mode"]=="serialtime" and screen["date"]=="2307.03.17" and
            screen["products"]==L.products and summarize(screen,cohort=L)==screen["summary"],
            "wrong timing screen")
    outputs = {}
    identities = set()
    for row in screen["runs"]:
        lab = root/row["tag"]
        info = json.loads((lab/"identity.json").read_bytes())
        require(info["save"] == screen["save"] and info["image"] == row["image"] and
                not info["tick_trace"] and info["observer"] is None, "unrelated run")
        record = outputs[row["label"]] = {}
        for name,p in files(lab).items():
            stat = p.stat()
            identity = (stat.st_dev,stat.st_ino)
            require(identity not in identities, "archive reused",name)
            identities.add(identity)
            data = p.read_bytes()
            if name == screen["date"]+".sav":
                require(digest(data)==info["save"], "different input")
                continue
            with ZipFile(BytesIO(data)) as archive:
                require(sorted(archive.namelist())==["gamestate","meta"], "unexpected contents")
                sections = {s:digest(archive.read(s)) for s in archive.namelist()}
            if not name.startswith("autosave_"):
                require(sections == {k:v["sha256"] for k,v in row["end"]["archive"].items()},
                        "anniversary disagreement",row["label"])
            record[name] = dict(bytes=len(data),sha256=digest(data),sections=sections)
        require(len(record)==3, "missing output archive")
    def diff(a,b):
        x,y = outputs[a],outputs[b]
        return sorted(name for name in x.keys()|y.keys() if x.get(name)!=y.get(name))
    return dict(archives=outputs, changed={k:diff("A"+k[1],k) for k in ("L1","L2","R1","R2")}
                | {"A1_A2":diff("A1","A2"),"L1_L2":diff("L1","L2"),"R1_R2":diff("R1","R2")})


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("runs", type=Path)
    cli.add_argument("--timed", type=Path, help="2307 screen from guarded_trials.py")
    args = cli.parse_args()
    result = timed_archives(args.runs,json.loads(args.timed.read_bytes())) if args.timed else audit(args.runs)
    print(json.dumps(result, sort_keys=True, indent=1))
