"""Wave vs each unchanged Motion baseline. Never constructs a complete game binary."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
from statistics import median

from verification.root_flow import require
from . import band_motion as prior, band_trig as model, motion_parent as motion
from . import trig_oracle as oracle, trig_proof, trig_wave as wave, trig_wave_check as check


PLAN = Path(__file__).with_name("trig_plan.zh-CN.md")
LABELS = {"O": ("stock", "base"), "R": ("v25ra", "base"),
          "W": ("stock", "wave"), "T": ("v25ra", "wave")}
ORDERS = ("ORWT", "RTOW", "TWRO", "WOTR", "RTOW", "ORWT", "WOTR", "TWRO")
PAIRS = (("W", "O"), ("T", "R"))
COHORTS = ("live", "legacy", "b10")
CPU, TARGET = 31, 131072


def binding():
    return dict(cpu=CPU, target=TARGET, plan=motion.sha_file(PLAN), proof=motion.sha_file(check.PROOF),
                native=motion.sha_file(motion.NATIVE), previous=motion.sha_file(check.BEFORE),
                source=motion.sha_file(wave.SOURCE), cohorts=list(COHORTS), order=list(ORDERS))


def executable(folder, role):
    origin, variant = LABELS[role]
    return folder/origin/variant/"motion"


def binaries(evidence):
    return {k: evidence[src]["original"]["binary_sha256"] if mode == "base" else evidence[src]["wave"]
            for k, (src, mode) in LABELS.items()}


def groups(raw):
    samples, _ = oracle.ordinary(raw)
    live = {}
    for key in ("tick31", "tick1801", "tick3451"):
        live.update(motion.make_groups(samples[key], key))
    b10 = {"b10_all": samples["stable"]}
    for flag, key in ((False, "b10_ordinary"), (True, "b10_wrap")):
        b10[key] = [item for item in samples["stable"]
                    if (item["input"]["coeff"][2] >= model.FIRST_WRAP) == flag]
    return {"live": live, "legacy": motion.make_groups(samples["legacy"], "legacy"), "b10": b10}


def validate(setup):
    require(setup["registration"] == binding(), "changed plan")
    proof = json.loads(check.PROOF.read_bytes())
    require(proof["block"] == trig_proof.BLOCK and proof["source"] == setup["registration"]["source"]
            and proof["previous"] == setup["registration"]["previous"]
            and proof["original"] == {k: check.angles.IMAGES[k] for k in check.LABELS}
            and setup["binaries"] == binaries(proof["fixtures"]), "changed proof or executables")
    require(set(setup["trials"]) == set(COHORTS), "missing trial")
    for label in COHORTS:
        trial = setup["trials"][label]
        if label != "b10":
            previous = prior.registered(label)
            require(trial["groups"] == previous["groups"] and trial["inputs"] == previous["input_counts"]
                    and trial["payload"] == previous["payload_sha256"]
                    and trial["outputs"] == previous["outputs_sha256"] and trial["work"] == previous["summary"],
                    "different prior workload", label)
        else:
            old = json.loads(check.BEFORE.read_bytes())["stable"]
            require(trial["inputs"] == {"b10_all": 160, "b10_ordinary": 132, "b10_wrap": 28}
                    and trial["groups"] == ["b10_all", "b10_ordinary", "b10_wrap"] and
                    trial["first"] == old["output_bytes"], "wrong signed suffix")
        for name, (count, _) in zip(trial["groups"], trial["work"], strict=True):
            length = trial["inputs"][name]
            require(count == (TARGET+length-1)//length*length, "partial repetition")


def prepare(folder):
    folder.mkdir(mode=0o700, parents=True)
    images = check.sources()
    block = wave.assemble(folder)
    proof = json.loads(check.PROOF.read_bytes())
    fixtures = check.fixtures(folder, images, block)
    require(motion.sha(block) == proof["block"] and fixtures == proof["fixtures"], "changed fixture")
    setup = dict(registration=binding(), binaries=binaries(fixtures), trials={})
    for kind, rows in groups(images["stock"]).items():
        corpus = motion.corpus(rows, TARGET)
        (folder/(kind+".bin")).write_bytes(corpus.payload)
        trial = dict(groups=list(rows), inputs={k: len(v) for k, v in rows.items()},
                     payload=motion.sha(corpus.payload), outputs=motion.sha(corpus.outputs),
                     work=[list(r) for r in corpus.summaries])
        if kind == "b10":
            trial["first"] = motion.sha(corpus.outputs[:len(rows["b10_all"])*motion.replay.OUTPUT.size])
        setup["trials"][kind] = trial
        for role in LABELS:
            for i in range(len(ORDERS)):
                motion.run_one(executable(folder, role), corpus, i)
    validate(setup)
    motion.write_new(folder/"setup.json", setup)
    return setup


def measure(folder):
    setup = json.loads((folder/"setup.json").read_bytes())
    validate(setup)
    workloads = {}
    for role, key in setup["binaries"].items():
        require(motion.sha_file(executable(folder, role)) == key, "changed binary", role)
    for label, trial in setup["trials"].items():
        data = motion.unpack((folder/(label+".bin")).read_bytes(), trial["groups"])
        require(motion.sha(data.payload) == trial["payload"] and motion.sha(data.outputs) == trial["outputs"]
                and [list(r) for r in data.summaries] == trial["work"], "changed workload", label)
        workloads[label] = data
    os.sched_setaffinity(0, {CPU})
    require(os.sched_getaffinity(0) == {CPU}, "wrong CPU")
    motion.write_new(folder/"started.json", dict(setup=motion.sha_file(folder/"setup.json"), cpu=CPU))
    with (folder/"records.jsonl").open("x") as out:
        for label in COHORTS:
            for i, order in enumerate(ORDERS):
                for j, role in enumerate(order):
                    result = motion.run_one(executable(folder, role), workloads[label], i, measured=True)
                    row = dict(cohort=label, role=role, round=i, position=j, groups=result)
                    out.write(json.dumps(row, separators=(",", ":"))+"\n")
                    out.flush()


def summarize(receipt):
    setup = receipt["setup"]
    validate(setup)
    serial = (json.dumps(setup, ensure_ascii=False, indent=2, sort_keys=True)+"\n").encode()
    require(receipt["started"] == {"setup": motion.sha(serial), "cpu": CPU}, "wrong start")
    records = receipt["records"]
    require(len(records) == len(COHORTS)*len(ORDERS)*len(LABELS), "incomplete processes")
    table = {}
    for index, row in enumerate(records):
        batch, pos = divmod(index, len(ORDERS)*len(LABELS))
        round_id, slot = divmod(pos, len(LABELS))
        label, role = COHORTS[batch], ORDERS[round_id][slot]
        trial = setup["trials"][label]
        names = trial["groups"]
        require((row["cohort"], row["role"], row["round"], row["position"]) ==
                (label, role, round_id, slot) and set(row["groups"]) == set(names), "order", index)
        for k, name in enumerate(names):
            item = row["groups"][name]
            at = (k-3*(round_id//2)) % len(names)
            turn = len(names)-1-at if round_id%2 else at
            require([item["calls"], item["check"]] == trial["work"][k] and item["turn"] == turn and
                    type(item["ns"]) is int and item["ns"] > 0, "changed work", index, name)
            times = table.setdefault(name, {key: [] for key in LABELS})
            times[role].append(item["ns"]/item["calls"])
    output = {}
    for group, times in table.items():
        require(all(len(v) == len(ORDERS) for v in times.values()), "round count")
        stats = {key: dict(ns=median(v), tail=max(v)) for key, v in times.items()}
        comparisons = {}
        for new, old in PAIRS:
            changes = [100*(a/b-1) for a, b in zip(times[new], times[old], strict=True)]
            center = median(changes)
            wins, losses = sum(x < 0 for x in changes), sum(x > 0 for x in changes)
            direction = ("faster" if wins == 8 and center <= -1 else
                         "slower" if losses == 8 and center >= 1 else "mixed")
            comparisons[new+"/"+old] = dict(pct=center, changes=changes, faster=wins,
                                             slower=losses, direction=direction)
        output[group] = dict(stats=stats, pairs=comparisons)
    return output


def report(rows):
    for name, row in rows.items():
        print(name, *(f'{row["stats"][k]["ns"]:.3f}' for k in LABELS),
              *(f'{ref} {p["pct"]:+.3f}% {p["faster"]}W/{p["slower"]}L {p["direction"]}'
                for ref, p in row["pairs"].items()),
              "warnings", [ref for ref, p in row["pairs"].items() if p["slower"] >= 7])


def review(folder):
    receipt = {"setup": json.loads((folder/"setup.json").read_bytes()),
               "started": json.loads((folder/"started.json").read_bytes()),
               "records": [json.loads(row) for row in (folder/"records.jsonl").read_text().splitlines()]}
    rows = summarize(receipt)
    with (folder/"receipt.json").open("x") as f:
        json.dump(receipt, f, separators=(",", ":"))
        f.write("\n")
    return rows


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    pre = commands.add_parser("prepare")
    pre.add_argument("path", type=Path)
    pre.add_argument("--receipt", type=Path)
    for verb in ("measure", "report", "verify"):
        commands.add_parser(verb).add_argument("path", type=Path)
    args = parser.parse_args()
    path = args.path.resolve()
    if args.action == "prepare":
        setup = prepare(path)
        if args.receipt:
            previous = json.loads(args.receipt.read_bytes())
            summarize(previous)
            require(previous["setup"] == setup, "trial reconstruction")
        print(motion.sha_file(path/"setup.json"), setup["binaries"])
    elif args.action == "measure":
        measure(path)
    elif args.action == "report":
        report(review(path))
    else:
        report(summarize(json.loads(path.read_bytes())))
