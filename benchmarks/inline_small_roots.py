"""Measure O, V, S and F under the registered eight-round order."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path

from patcher import ORIGINAL, RELEASE, inline_small_roots as inline, piecewise, split_roots as split
from verification import inline_small_seed as model
from verification.root_flow import LOOPS, require
from . import compact_roots as bench, piecewise_roots as trial, split_roots as previous


HERE = Path(__file__).resolve().parent
PLAN = HERE/"inline_small_roots_plan.zh-CN.md"
PROOF = HERE.parent/"verification/inline_small_evidence.json"
OLD = HERE/"split_roots.json"
IMAGES = dict(stock=ORIGINAL, v9=RELEASE, split=split.EXPECTED, inline=inline.EXPECTED)
LABELS = tuple(IMAGES)
ORDERS = tuple(tuple(LABELS[previous.LABELS.index(k)] for k in row) for row in previous.ORDERS)
PAIRS = (("inline", "stock"), ("split", "stock"), ("inline", "v9"),
         ("split", "v9"), ("inline", "split"))
LONG = {"root_a/long", "root_b/long"}
WATCH = LONG | {"root_a/threshold", "root_b/threshold"}


def sources(root):
    return dict(stock=piecewise.STOCK, v9=bench.SOURCE["v9"],
                split=root.parent/"split3/stellaris", inline=root.parent/"inline2/stellaris")


def proofs():
    return dict(split=bench.digest(previous.PROOF.read_bytes()), inline=bench.digest(PROOF.read_bytes()))


def inputs(raw):
    source, tasks, history = previous.inputs(raw)
    rows = trial.datasets(bench.history(raw)[0])
    values = {n for seq, _ in rows.values() for n in seq}
    counts = {site:{n:model.divisions(site, n) for n in values} for site in LOOPS}
    rebuilt, extra = bench.table(rows, counts)
    require(rebuilt == source, "changed answer or input table")
    for name, row in tasks.items():
        del row["divisions"]["bridge"]
        row["divisions"]["inline"] = extra[name]["divisions"]
    return source, tasks, history


def build(root):
    previous.build_fixtures(root, sources(root), inputs, proofs(), PLAN, OLD, ORDERS, prepared)


def verify_meta(meta):
    require(meta["plan"] == bench.digest(PLAN.read_bytes()) and meta["previous"] == bench.digest(OLD.read_bytes())
            and meta["proof"] == proofs() and meta["order"] == [list(r) for r in ORDERS], "trial binding")
    old = json.loads(OLD.read_bytes())
    results = previous.summary(old)
    require({k for k, (_, p) in results.items() if p["split","v9"]["direction"] == "slower"} == LONG and
            {k for k, (_, p) in results.items() if min(p["split","v9"]["changes"]) > 0} == WATCH,
            "S counterexamples")
    proof = json.loads(PROOF.read_bytes())
    baseline = json.loads(previous.PROOF.read_bytes())
    require(proof["faults"]["native"] == baseline["faults"]["native"] and
            proof["faults"]["records_per_image"] == 342 and proof["candidate"] == IMAGES["inline"],
            "F native faults")
    require(list(meta["images"]) == list(LABELS) and list(meta["cases"]) == list(old["cases"])
            and len(meta["cases"]) == 27 and meta["history"] == old["history"] == proof["history"], "cases")
    for k, sig in IMAGES.items():
        item = meta["images"][k]
        require(item["image"] == sig and item["runner"] == old["images"]["stock"]["runner"], "clock", k)
        if k != "inline":
            require(item == old["images"][k], "different control fixture", k)
    work = {}
    for name, row in meta["cases"].items():
        origin = old["cases"][name]
        expected = {k:origin["divisions"][k] for k in LABELS[:-1]}
        expected["inline"] = proof["cases"][name]["divisions"]
        require(row == origin | {"divisions": expected}, "modified dataset", name)
        for site in LOOPS:
            work[site+"/"+name] = row["size"]*row["repeats"]
    return work


def prepared(root):
    data = json.loads((root/"inputs.json").read_bytes())
    verify_meta(data)
    return previous.confirm_files(root, data, sources(root), IMAGES)


def summary(data):
    require(data["cpu"] == 31, "CPU")
    return trial.observations(data, verify_meta(data), LABELS, ORDERS, PAIRS)


def replay(root):
    return previous.replay_log(root, prepared(root), inputs)


def report(data, all_rows):
    results = summary(data)
    for test, ref in PAIRS:
        groups = {"all":set(results)}
        if ref == "v9":
            groups.update(old17=trial.OLD_KEYS, prior20=previous.PREVIOUS, watch4=WATCH)
        for label, keys in groups.items():
            table = {k:pairs[test, ref] for k, (_, pairs) in results.items() if k in keys}
            seen = Counter(x["direction"] for x in table.values())
            slow = {k:round(x["pct"], 2) for k, x in table.items() if x["direction"] == "slower"}
            print(test, ref, label, dict(seen), "slower %", slow)
    print("site/group  median ns, slowest ns, range %   "+"/".join(LABELS))
    for key, (stats, pairs) in results.items():
        if all_rows or key in WATCH or "/fixed_" in key or key.endswith(("/norm", "/small_mixed")) or key in (
                "root_a/signed_min", "root_a/unsigned_max", "root_c/long", "root_c/threshold"):
            print(key, " ".join(f'{s["ns"]:.3f}/{s["tail"]:.3f}/{s["spread"]:.2f}'
                                for s in stats.values()))
            print(" ", " ".join(f'{k} {pairs["inline",k]["pct"]:+.2f}% {pairs["inline",k]["direction"]}'
                                for k in LABELS[:-1]))


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stage", choices=("build", "check", "time", "report", "replay"))
    cli.add_argument("path", type=Path)
    cli.add_argument("--all", action="store_true")
    args = cli.parse_args()
    root = args.path.resolve()
    if args.stage == "build":
        build(root)
    elif args.stage == "check":
        print(prepared(root)["proof"])
    elif args.stage == "time":
        trial.record_processes(root, 31, prepared(root), ORDERS, summary)
    else:
        report(replay(root) if args.stage == "replay" else json.loads(root.read_bytes()), args.all)
