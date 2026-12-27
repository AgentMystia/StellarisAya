"""Replay the registered O/V/F/G comparison."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path

from patcher import ORIGINAL, RELEASE, guarded_roots, inline_small_roots, piecewise
from verification import guarded_seed
from verification.root_flow import LOOPS, require
from . import compact_roots as bench, inline_small_roots as prior
from . import piecewise_roots as trial, split_roots as fixtures


HERE = Path(__file__).resolve().parent
PLAN = HERE/"guarded_roots_plan.zh-CN.md"
PROOF = HERE.parent/"verification/guarded_evidence.json"
OLD = HERE/"inline_small_roots.json"
IMAGES = dict(stock=ORIGINAL, v9=RELEASE, inline=inline_small_roots.EXPECTED, guarded=guarded_roots.EXPECTED)
LABELS = tuple(IMAGES)
ORDERS = tuple(tuple(LABELS[prior.LABELS.index(k)] for k in row) for row in prior.ORDERS)
PAIRS = (("guarded", "stock"), ("inline", "stock"), ("guarded", "v9"),
         ("inline", "v9"), ("guarded", "inline"))


def sources(root):
    return dict(stock=piecewise.STOCK, v9=bench.SOURCE["v9"], inline=root.parent/"inline2/stellaris",
                guarded=root.parent/"guarded3/stellaris")


def proofs():
    return dict(inline=bench.digest(prior.PROOF.read_bytes()), guarded=bench.digest(PROOF.read_bytes()))


def inputs(raw):
    source, tasks, history = prior.inputs(raw)
    rows = trial.datasets(bench.history(raw)[0])
    values = {n for seq, _ in rows.values() for n in seq}
    counts = {site:{n:guarded_seed.divisions(site,n) for n in values} for site in LOOPS}
    rebuilt, extra = bench.table(rows, counts)
    require(rebuilt == source, "different table")
    for name, row in tasks.items():
        del row["divisions"]["split"]
        row["divisions"]["guarded"] = extra[name]["divisions"]
    return source, tasks, history


def verify_meta(meta):
    require(meta["plan"] == bench.digest(PLAN.read_bytes()) and meta["previous"] == bench.digest(OLD.read_bytes())
            and meta["proof"] == proofs() and meta["order"] == [list(r) for r in ORDERS], "trial binding")
    old = json.loads(OLD.read_bytes())
    results = prior.summary(old)
    require({k for k, (_, p) in results.items() if p["inline","v9"]["direction"] == "slower"} ==
            {"root_b/threshold"}, "previous counterexample")
    proof = json.loads(PROOF.read_bytes())
    baseline = json.loads(prior.PROOF.read_bytes())
    require(proof["faults"]["native"] == baseline["faults"]["native"] and
            proof["faults"]["records_per_image"] == 342 and proof["candidate"] == IMAGES["guarded"],
            "native faults")
    require(list(meta["images"]) == list(LABELS) and list(meta["cases"]) == list(old["cases"])
            and len(meta["cases"]) == 27 and meta["history"] == old["history"] == proof["history"], "cases")
    for k, sig in IMAGES.items():
        item = meta["images"][k]
        require(item["image"] == sig and item["runner"] == old["images"]["stock"]["runner"], "clock", k)
        if k != "guarded":
            require(item == old["images"][k], "changed control fixture", k)
    work = {}
    for name, row in meta["cases"].items():
        origin = old["cases"][name]
        expected = {k:origin["divisions"][k] for k in LABELS[:-1]}
        expected["guarded"] = proof["cases"][name]["divisions"]
        require(row == origin | {"divisions": expected}, "modified dataset", name)
        for site in LOOPS:
            work[site+"/"+name] = row["size"]*row["repeats"]
    return work


def prepared(root):
    data = json.loads((root/"inputs.json").read_bytes())
    verify_meta(data)
    return fixtures.confirm_files(root, data, sources(root), IMAGES)


def summary(data):
    require(data["cpu"] == 31, "CPU")
    return trial.observations(data, verify_meta(data), LABELS, ORDERS, PAIRS)


def replay(root):
    return fixtures.replay_log(root, prepared(root), inputs)


def report(data, all_rows):
    results = summary(data)
    for pair in PAIRS:
        groups = {"all":set(results)}
        if pair[1] == "v9":
            groups.update(old17=trial.OLD_KEYS, prior20=fixtures.PREVIOUS)
        for label, selected in groups.items():
            rows = {k:p[pair] for k,(_,p) in results.items() if k in selected}
            print(pair, label, Counter(x["direction"] for x in rows.values()))
            print("  slower %", {k:round(v["pct"],2) for k,v in rows.items() if v["direction"]=="slower"})
            print("  all eight slower %", {k:round(v["pct"],2) for k,v in rows.items()
                                             if min(v["changes"]) > 0})
    print("site/group  median ns, slowest ns, range %   "+"/".join(LABELS))
    for key,(stats,pairs) in results.items():
        if all_rows or key.endswith(("/norm","/long","/small_mixed","/threshold","/mixed_bands",
                                     "/signed_min","/unsigned_max")) or "/fixed_" in key:
            print(key, " ".join(f'{s["ns"]:.3f}/{s["tail"]:.3f}/{s["spread"]:.2f}'
                                for s in stats.values()))
            print(" ", " ".join(f'{k} {pairs["guarded",k]["pct"]:+.2f}% {pairs["guarded",k]["direction"]}'
                                for k in LABELS[:-1]))


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stage", choices=("build","check","time","report","replay"))
    cli.add_argument("path", type=Path)
    cli.add_argument("--all", action="store_true")
    args = cli.parse_args()
    root = args.path.resolve()
    if args.stage == "build":
        fixtures.build_fixtures(root, sources(root), inputs, proofs(), PLAN, OLD, ORDERS, prepared)
    elif args.stage == "check":
        print(prepared(root)["proof"])
    elif args.stage == "time":
        trial.record_processes(root, 31, prepared(root), ORDERS, summary)
    else:
        data = replay(root) if args.stage == "replay" else json.loads(root.read_bytes())
        report(data, args.all)
