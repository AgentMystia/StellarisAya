"""Rebuild and compare O/R/T/W at the original category and resource callers."""
import argparse
import json
import os
from pathlib import Path
from statistics import median
import subprocess
from unittest.mock import patch

from patcher import build, ORIGINAL, RELEASE
from verification import economy_bound as proof
from verification.root_flow import require
from . import economy_dual_zero as bench, economy_dual as dual, ordered_scan as parent
from .name_witness import stats

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT/"benchmarks/economy-bound-plan.zh-CN.md"
KEYS = tuple("ORTW")
ORDER = "ORTW RWOT WTRO TOWR RWOT ORTW TOWR WTRO".split()
MODES = bench.BATCHES
CPU = 2
ARCHIVE = "5b8e3d8b91befdbc4de4cd5fc01e3c505d10f1332ec94e3dd48ac795e310af5d"


def encode(data):
    return (json.dumps(data, separators=(",", ":"), sort_keys=True)+"\n").encode()


def save(path, data):
    with path.open("xb") as f:
        f.write(encode(data))


def sources():
    inputs = [Path(__file__), Path(proof.__file__), PLAN, proof.HISTORY,
              Path(bench.__file__), Path(dual.__file__), Path(proof.prior.__file__),
              Path(proof.paths.__file__), Path(proof.checks.__file__), proof.checks.SOURCE,
              Path(proof.z.__file__), Path(__file__).with_name("name_witness.py")]
    return dual.sources() | {p.relative_to(ROOT).as_posix(): build.digest(p.read_bytes()) for p in inputs}


def archived():
    raw = proof.HISTORY.read_bytes()
    require(build.digest(raw) == ARCHIVE, "historical input changed")
    baseline = json.loads(raw)["plan"]
    require(baseline["work"] == dual.WORK and baseline["cases"] == bench.CASES, "different workloads")
    return baseline


def prepare(folder, game, reference):
    folder.mkdir(mode=0o700)
    prior = archived()
    require(build.digest((reference/"v9/stellaris").read_bytes()) == RELEASE, "wrong v9")
    with patch.object(proof.d, "STOCK", game), patch.object(parent, "PRIVATE", reference), \
         patch.object(bench, "KEYS", KEYS):
        raw = proof.d.stock()
        bases, variants = proof.assemble(folder, raw)
        report = proof.verify(folder, raw, bases, variants)
        save(folder/"proof.json", report)
        plan = dict(cpu=CPU, order=ORDER, batches=MODES, work=dual.WORK, sources=sources(),
                    images=dict(O=ORIGINAL, R=RELEASE), proof=build.digest((folder/"proof.json").read_bytes()))
        for mode in MODES:
            dry, answers = bench.fixtures(folder/("dry-"+mode), raw, variants, mode, True)
            timed, _ = bench.fixtures(folder/("timed-"+mode), raw, variants, mode, False)
            require(answers == prior[mode]["answers"] and len(answers) == len(bench.CASES[mode]),
                    "historical original disagrees", mode)
            for group in (dry, timed):
                require(len(set(x["runner"] for x in group.values())) == 1, "different harnesses")
            plan[mode] = dict(dry=dry, timed=timed, answers=build.digest(encode(answers)))
            print(mode, len(answers), plan[mode]["answers"], flush=True)
        save(folder/"plan.json", plan)


def validate(plan):
    require(plan["sources"] == sources() and plan["order"] == ORDER and plan["cpu"] == CPU
            and plan["batches"] == list(MODES) and plan["work"] == dual.WORK
            and plan["images"] == {"O": ORIGINAL, "R": RELEASE}, "different trial")
    prior = archived()
    for mode in MODES:
        require(plan[mode]["answers"] == build.digest(encode(prior[mode]["answers"])), "wrong result hash")
        for label in ("timed", "dry"):
            group = plan[mode][label]
            require(set(group) == set(KEYS) and len({x["program"] for x in group.values()}) == 4
                    and len({x["runner"] for x in group.values()}) == 1, "unexpected programs")
    return prior


def packed(mode, answers, ns):
    """Reconstruct each process payload using only archived answers and its timings."""
    out = bytearray()
    for label, value, elapsed in zip(bench.CASES[mode], answers, ns, strict=True):
        p, shape, size, *tags = label.split("/")
        item = parent.CASES.index(shape)
        if mode == "amounts":
            item += 3*bench.TAGS.index(tags[0])-1
        out.extend(parent.RECORD.pack(parent.PARENTS.index(p), item, int(size), *value, elapsed))
    return bytes(out)


def measure(folder):
    plan = json.loads((folder/"plan.json").read_bytes())
    prior = validate(plan)
    require(plan["proof"] == build.digest((folder/"proof.json").read_bytes()), "changed proof")
    os.sched_setaffinity(0, {CPU})
    require(os.sched_getaffinity(0) == {CPU}, "unable to pin CPU")
    with (folder/"raw.jsonl").open("xb") as stream:
        for mode in MODES:
            for cycle, order in enumerate(ORDER):
                for slot, key in enumerate(order):
                    exe = folder/("timed-"+mode)/key/"parent"
                    expected = plan[mode]["timed"][key]["program"]
                    require(build.digest(exe.read_bytes()) == expected, "changed benchmark")
                    child = subprocess.Popen([exe], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    try:
                        data, err = child.communicate(timeout=120)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
                        raise
                    (folder/f"{mode}-{cycle}-{key}.bin").write_bytes(data)
                    require(child.returncode == 0 and not err, "failed trial", child.pid, err)
                    rows = list(parent.RECORD.iter_unpack(data))
                    values = [list(row[3:6]) for row in rows]
                    ns = [row[6] for row in rows]
                    record = dict(mode=mode, cycle=cycle, slot=slot, key=key, pid=child.pid,
                                  code=child.returncode, answers=build.digest(encode(values)),
                                  sha256=build.digest(data), ns=ns)
                    stream.write(encode(record))
                    stream.flush()
                    require(data == packed(mode, prior[mode]["answers"], ns) and all(n>1 for n in ns),
                            "wrong caller result", mode, key)
                print(mode, cycle+1, order, flush=True)
    save(folder/"report.json", summarize(plan, (folder/"raw.jsonl").read_bytes()))


def records(plan, raw):
    prior = validate(plan)
    seen = set()
    rows = list(map(json.loads, raw.splitlines()))
    groups = {m: {k: [] for k in KEYS} for m in MODES}
    order = [(m, i, j, key) for m in MODES for i, perm in enumerate(ORDER) for j, key in enumerate(perm)]
    for expected, r in zip(order, rows, strict=True):
        mode, cycle, slot, key = expected
        require((r["mode"], r["cycle"], r["slot"], r["key"]) == expected and r["code"] == 0
                and type(r["pid"]) is int and r["pid"] > 0 and r["pid"] not in seen, "order, status or reuse")
        seen.add(r["pid"])
        values = prior[mode]["answers"]
        require(r["answers"] == plan[mode]["answers"] and len(r["ns"]) == len(values)
                and all(type(ns) is int and ns > 1 for ns in r["ns"]), "changed answers, missing times")
        times = {label: ns/value[0] for label, value, ns in
                 zip(bench.CASES[mode], values, r["ns"], strict=True)}
        require(r["sha256"] == build.digest(packed(mode,values,r["ns"])), "different raw process output")
        groups[mode][key].append(times)
    return groups


def task(trials, label):
    amounts = {k: [row[label] for row in rows] for k, rows in trials.items()}
    require(all(len(v) == len(ORDER) for v in amounts.values()), "incomplete comparisons")
    return dict(timing={k: dict(median=median(v), worst=max(v), spread=100*(max(v)-min(v))/median(v))
                        for k, v in amounts.items()},
                pairs={a+"W": stats(amounts[a], amounts["W"]) for a in "ORT"})


def summarize(plan, raw):
    groups = records(plan, raw)
    out = dict(raw=build.digest(raw), plan=build.digest(encode(plan)), cpu=CPU, processes=64, batches={})
    for mode, trials in groups.items():
        rows = {label: task(trials, label) for label in bench.CASES[mode]}
        pairs = {}
        for arm in ("OW", "RW", "TW"):
            pairs[arm] = {s: [label for label, item in rows.items() if item["pairs"][arm][s]]
                          for s in ("gain", "loss")}
        long_table = [f"{p}/{shape}/{n}" for p in parent.PARENTS[:2] for shape in ("miss","last","mixed")
                      for n in (108,211,212,213,337)] if mode == "ordinary" else []
        selected = long_table + [f"{p}/first/337" for p in parent.PARENTS[:2]] if mode == "ordinary" else []
        out["batches"][mode] = dict(count=len(rows), digest=build.digest(encode(rows)), comparisons=pairs,
                                    selected={label:rows[label] for label in selected})
    trials = groups["ordinary"]
    extra = {}
    for p in parent.PARENTS[:2]:
        extra[p] = {}
        for k in KEYS:
            values = [median(row[f"{p}/miss/{n}"]-row[f"{p}/first/{n}"] for n in range(2,16))
                      for row in trials[k]]
            extra[p][k] = dict(median=median(values), worst=max(values), raw=values)
    out["short_miss_minus_first_ns"] = extra
    ordinary = out["batches"]["ordinary"]["comparisons"]
    required = [f"{p}/{s}/337" for p in parent.PARENTS[:2] for s in ("miss","mixed")]
    main = all(t in ordinary["OW"]["gain"] for t in required)
    regression = any(batch["comparisons"][arm]["loss"] for batch in out["batches"].values()
                     for arm in ("OW","TW"))
    gained = [
        label for label in ordinary["TW"]["gain"] if label in out["batches"]["ordinary"]["selected"]
        and "/first/" not in label]
    out["decision"] = dict(main=main, regression=regression, additional_long=gained,
                           timing_only=bool(main and not regression and gained))
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("prepare", "measure", "replay"))
    p.add_argument("folder", type=Path)
    p.add_argument("--stock", type=Path, default=os.environ.get("GAME"))
    p.add_argument("--reference", type=Path, default=ROOT/"build")
    args = p.parse_args()
    folder = args.folder.resolve()
    if args.action == "prepare":
        require(args.stock and args.stock.is_file(), "provide the stock image")
        prepare(folder, args.stock.resolve(), args.reference.resolve())
    elif args.action == "measure":
        measure(folder)
    else:
        plan = json.loads((folder/"plan.json").read_bytes())
        result = summarize(plan, (folder/"raw.jsonl").read_bytes())
        require(result == json.loads((folder/"report.json").read_bytes()), "different replay")
        print(json.dumps(result["decision"]))


if __name__ == "__main__":
    main()
