"""Pre-registered complete Motion comparison of O, Ra, D and the D+Wave fixture."""
from argparse import ArgumentParser
from collections import Counter
import json
import os
from pathlib import Path
from statistics import median

from verification.root_flow import require
from . import motion_parent as native, trig_bench as earlier, trig_fourth as d
from . import trig_fourth_native as hardware


PLAN = Path(__file__).with_name("trig_fourth_plan.zh-CN.md")
PRIOR = PLAN.with_name("trig_measurements.json")
CPU, TARGET = 31, 131072
ORDERS = ("ORDW", "RWOD", "WDRO", "DOWR", "RWOD", "ORDW", "DOWR", "WDRO")
PAIRS = ("DR", "WD", "WO", "WR")
COHORTS = ("live", "legacy", "b10", "dedicated")
EXTRA = dict(special_d=242, d_direct=178, d_normalized=64, previous_d=14, previous_e=110)


def registration():
    for column in zip(*ORDERS, strict=True):
        require(Counter(column) == dict.fromkeys(d.ROLES, 2), "unbalanced position")
    pairs = Counter((a, b) for row in ORDERS for a, b in zip(row, row[1:]))
    require(pairs == {(a, b): 2 for a in d.ROLES for b in d.ROLES if a != b}, "unbalanced transition")
    return dict(plan=native.sha_file(PLAN), proof=native.sha_file(d.PROOF), driver=native.sha_file(native.NATIVE),
                prior=native.sha_file(PRIOR), order=list(ORDERS), pairs=list(PAIRS), target=TARGET,
                cpu=CPU, cohorts=list(COHORTS))


def validate(setup):
    binding = registration()
    evidence = json.loads(d.PROOF.read_bytes())
    registered = json.loads(PRIOR.read_bytes())
    require(setup["registration"] == binding and evidence["images"] == d.compat.EXPECTED and
            evidence["compatibility"] == native.sha_file(d.compat.PROOF) and evidence["driver"] == binding["driver"]
            and evidence["block"] == d.compat.proof.BLOCK and setup["programs"] == evidence["programs"],
            "changed plan or fixtures")
    require(set(setup["trials"]) == set(COHORTS), "missing cohort")
    for name, item in setup["trials"].items():
        if name != "dedicated":
            previous = registered["setup"]["trials"][name]
            require(item == {k: v for k, v in previous.items() if k != "first"}, "different earlier corpus")
        else:
            require(item["groups"] == list(EXTRA) and item["inputs"] == EXTRA, "D/E controls")
        for key, (count, _) in zip(item["groups"], item["work"], strict=True):
            length = item["inputs"][key]
            require(count == (TARGET+length-1)//length*length, "changed repetitions", name, key)


def prepare(folder, fourth=d.compat.PILOT):
    folder.mkdir(mode=0o700, parents=True)
    earlier.summarize(json.loads(PRIOR.read_bytes()))
    data = d.compat.images(fourth)
    block = d.compat.w.assemble(folder)
    hardware.check_input(data)
    inputs, _ = d.ordinary(data["stock"])
    ordinary = native.corpus(inputs, 1)
    before = json.loads(d.PROOF.read_bytes())
    require(native.sha(ordinary.payload) == before["payload"] and native.sha(ordinary.outputs) == before["outputs"],
            "changed ordinary fixture inputs")
    programs = hardware.fixtures(folder, fourth, block)
    setup = dict(registration=registration(), programs=programs, trials={})
    for key, groups in d.timing_groups(inputs).items():
        corpus = native.corpus(groups, TARGET)
        (folder/(key+".bin")).write_bytes(corpus.payload)
        setup["trials"][key] = dict(groups=list(groups), inputs={label: len(xs) for label, xs in groups.items()},
                                     payload=native.sha(corpus.payload), outputs=native.sha(corpus.outputs),
                                     work=[list(v) for v in corpus.summaries])
        for role in d.ROLES:
            for index in range(len(ORDERS)):
                native.run_one(folder/role/"motion", corpus, index)
    validate(setup)
    native.write_new(folder/"setup.json", setup)
    return setup


def measure(folder):
    setup = json.loads((folder/"setup.json").read_bytes())
    validate(setup)
    for role, program in setup["programs"].items():
        require(native.sha_file(folder/role/"motion") == program["program"], "different executable", role)
    workloads = {}
    for key, item in setup["trials"].items():
        data = native.unpack((folder/(key+".bin")).read_bytes(), item["groups"])
        require(native.sha(data.payload) == item["payload"] and native.sha(data.outputs) == item["outputs"]
                and [list(v) for v in data.summaries] == item["work"], "different native series", key)
        workloads[key] = data
    os.sched_setaffinity(0, {CPU})
    require(os.sched_getaffinity(0) == {CPU}, "wrong affinity")
    native.write_new(folder/"started.json", dict(cpu=CPU, setup=native.sha_file(folder/"setup.json")))
    with (folder/"records.jsonl").open("x") as output:
        for cohort in COHORTS:
            for i, order in enumerate(ORDERS):
                for j, role in enumerate(order):
                    result = native.run_one(folder/role/"motion", workloads[cohort], i, measured=True)
                    row = dict(cohort=cohort, round=i, position=j, role=role, groups=result)
                    output.write(json.dumps(row, separators=(",", ":"))+"\n")
                    output.flush()


def summarize(receipt):
    setup = receipt["setup"]
    validate(setup)
    encoded = (json.dumps(setup, ensure_ascii=False, indent=2, sort_keys=True)+"\n").encode()
    require(receipt["started"] == dict(cpu=CPU, setup=native.sha(encoded)), "different start")
    rows = receipt["records"]
    require(len(rows) == len(COHORTS)*len(ORDERS)*len(d.ROLES) == 128, "incomplete processes")
    table = {}
    for p, row in enumerate(rows):
        batch, index = divmod(p, 32)
        turn, position = divmod(index, 4)
        cohort, role = COHORTS[batch], ORDERS[turn][position]
        item = setup["trials"][cohort]
        names = item["groups"]
        require((row["cohort"], row["round"], row["position"], row["role"]) ==
                (cohort, turn, position, role) and set(row["groups"]) == set(names), "process order", p)
        for i, name in enumerate(names):
            observed = row["groups"][name]
            order = (i-3*(turn//2)) % len(names)
            expected = len(names)-1-order if turn%2 else order
            require(observed["turn"] == expected and [observed["calls"], observed["check"]] == item["work"][i]
                    and type(observed["ns"]) is int and observed["ns"] > 0, "changed group work", p, name)
            table.setdefault(name, {k: [] for k in d.ROLES})[role].append(observed["ns"]/observed["calls"])
    require(len(table) == 21, "incomplete comparisons")
    result = {}
    for name, times in table.items():
        require(all(len(series) == len(ORDERS) for series in times.values()), "missing observations")
        pairs = {}
        for new, base in PAIRS:
            changes = [100*(a/b-1) for a, b in zip(times[new], times[base], strict=True)]
            pct = median(changes)
            faster, slower = sum(x < 0 for x in changes), sum(x > 0 for x in changes)
            direction = ("faster" if faster == 8 and pct <= -1 else
                         "slower" if slower == 8 and pct >= 1 else "mixed")
            pairs[new+"/"+base] = dict(pct=pct, changes=changes, direction=direction, faster=faster, slower=slower)
        result[name] = dict(stats={k: dict(ns=median(v), tail=max(v)) for k, v in times.items()}, pairs=pairs)
    return result


def report(folder):
    receipt = dict(setup=json.loads((folder/"setup.json").read_bytes()),
                   started=json.loads((folder/"started.json").read_bytes()),
                   records=[json.loads(line) for line in (folder/"records.jsonl").read_text().splitlines()])
    stats = summarize(receipt)
    with (folder/"receipt.json").open("x") as output:
        output.write(json.dumps(receipt, separators=(",", ":"))+"\n")
    return stats


def show(rows):
    for name, row in rows.items():
        print(name, *[f'{row["stats"][k]["ns"]:.3f}' for k in d.ROLES],
              *[f'{key} {x["pct"]:+.3f}% {x["faster"]}W/{x["slower"]}L {x["direction"]}'
                for key, x in row["pairs"].items()],
              "warnings", [k for k, x in row["pairs"].items() if x["slower"] >= 7])


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    verbs = cli.add_subparsers(dest="mode", required=True)
    pre = verbs.add_parser("prepare")
    pre.add_argument("path", type=Path)
    pre.add_argument("--receipt", type=Path)
    pre.add_argument("--fourth", type=Path, default=d.compat.PILOT)
    for verb in ("measure", "report", "verify"):
        verbs.add_parser(verb).add_argument("path", type=Path)
    args = cli.parse_args()
    location = args.path.resolve()
    if args.mode == "prepare":
        manifest = prepare(location, args.fourth)
        if args.receipt:
            stored = json.loads(args.receipt.read_bytes())
            summarize(stored)
            require(stored["setup"] == manifest, "different preparation")
        print(native.sha_file(location/"setup.json"), manifest["programs"])
    elif args.mode == "measure":
        measure(location)
    elif args.mode == "report":
        show(report(location))
    else:
        show(summarize(json.loads(location.read_bytes())))
