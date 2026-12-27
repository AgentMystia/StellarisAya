"""Same-RVA split-width benchmark with a separate division record per site."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path

from patcher import ORIGINAL, RELEASE, bridge_roots as bridge, piecewise, split_roots as split
from verification import piecewise_native, split_seed
from verification.root_flow import LOOPS, require
from . import bridge_roots as prior, compact_roots as bench, piecewise_roots as trial


HERE = Path(__file__).resolve().parent
PLAN = HERE/"split_roots_plan.zh-CN.md"
PROOF = HERE.parent/"verification/split_evidence.json"
OLD = HERE/"bridge_roots.json"
IMAGES = dict(stock=ORIGINAL, v9=RELEASE, bridge=bridge.EXPECTED, split=split.EXPECTED)
LABELS = tuple(IMAGES)
ORDERS = tuple(tuple(LABELS[prior.LABELS.index(k)] for k in row) for row in prior.ORDERS)
PAIRS = (("split", "stock"), ("bridge", "stock"), ("split", "v9"),
         ("bridge", "v9"), ("split", "bridge"))
PREVIOUS = frozenset("root_"+site+"/"+label for label, sites in (
    ("short","ab"), ("medium","ab"), ("word32","abc"), ("gate32","ab"), ("long","ab"),
    ("last_square","abc"), ("signed_max","abc"), ("sum33","abc")) for site in sites)
TINY = {f"root_a/fixed_{n}" for n in range(2, 6)}


def sources(root):
    return dict(stock=piecewise.STOCK, v9=bench.SOURCE["v9"],
                bridge=root.parent/"bridge1/stellaris", split=root.parent/"split3/stellaris")


def base():
    before = json.loads(OLD.read_bytes())
    results = prior.summary(before)
    require({k for k, (_, pairs) in results.items() if pairs["bridge","v9"]["direction"] == "slower"}
            == PREVIOUS and len(PREVIOUS) == 20, "historical H/V cases")
    require({k for k, (_, pairs) in results.items() if min(pairs["bridge","stock"]["changes"]) > 0}
            == TINY, "historical H/O cases")
    return before


def proofs():
    return {"bridge": bench.digest(prior.PROOF.read_bytes()), "split": bench.digest(PROOF.read_bytes())}


def inputs(raw):
    norm, history = bench.history(raw)
    rows = trial.datasets(norm)
    values = {n for seq, _ in rows.values() for n in seq}
    counts = {k: {n:prior.divisions(n, k) for n in values} for k in LABELS[:-1]}
    counts.update({s:{n:split_seed.divisions(s, n) for n in values} for s in LOOPS})
    source, cases = bench.table(rows, counts)
    for row in cases.values():
        div = row["divisions"]
        div["split"] = {s:div.pop(s) for s in LOOPS}
    return source, cases, history


def build(root):
    return build_fixtures(root, sources(root), inputs, proofs(), PLAN, OLD, ORDERS, prepared)


def build_fixtures(root, paths, datasets, receipts, plan, previous, orders, prepare):
    root.mkdir(mode=0o700, parents=True)
    labels = tuple(paths)
    raw = paths["stock"].read_bytes()
    source, cases, history = datasets(raw)
    images = {k:bench.assemble(root/k, k, paths[k].read_bytes(), source) for k in labels[:2]}
    for k in labels[2:]:
        path = paths[k]
        proof = json.loads((path.parent/"proof.json").read_bytes())
        blob = path.read_bytes()
        require(proof["candidate"] == bench.digest(blob) and
                receipts[k] == bench.digest((path.parent/"proof.json").read_bytes()), "image proof binding", k)
        images[k] = piecewise_native.fixture(root, k, path, blob, proof["layout"]["roots"])
    meta = dict(plan=bench.digest(plan.read_bytes()), previous=bench.digest(previous.read_bytes()),
                proof=receipts, images=images, cases=cases, order=orders, history=history)
    for k in labels:
        bench.launch(root, meta, k, 255)
    with (root/"inputs.json").open("x") as out:
        json.dump(meta, out, indent=1)
        out.write("\n")
    print("verified", prepare(root)["proof"])


def verify_meta(meta):
    require(meta["plan"] == bench.digest(PLAN.read_bytes()) and meta["previous"] == bench.digest(OLD.read_bytes())
            and meta["proof"] == proofs() and meta["order"] == [list(r) for r in ORDERS], "trial binding")
    old = base()
    proof = json.loads(PROOF.read_bytes())
    require(proof["faults"]["records_per_image"] == 342 and proof["faults"]["native"] ==
            old["contexts"]["native"] and proof["candidate"] == IMAGES["split"], "native fault observations")
    require(list(meta["images"]) == list(LABELS) and list(meta["cases"]) == list(old["cases"])
            and len(meta["cases"]) == 27 and meta["history"] == old["history"] == proof["history"], "cases")
    for k, sig in IMAGES.items():
        item = meta["images"][k]
        require(item["image"] == sig and item["runner"] == old["images"]["stock"]["runner"], "clock", k)
        if k != "split":
            require(item == old["images"][k], "different control fixture", k)
    work = {}
    for name, row in meta["cases"].items():
        baseline = old["cases"][name]
        expected = {k:baseline["divisions"][k] for k in LABELS[:-1]}
        expected["split"] = proof["cases"][name]["divisions"]
        require(row == baseline | {"divisions": expected}, "modified dataset", name)
        for site in LOOPS:
            work[site+"/"+name] = row["size"]*row["repeats"]
    return work


def prepared(root):
    data = json.loads((root/"inputs.json").read_bytes())
    verify_meta(data)
    return confirm_files(root, data, sources(root), IMAGES)


def confirm_files(root, data, paths, images):
    for k, path in paths.items():
        require(bench.digest(path.read_bytes()) == images[k] and
                bench.digest((root/k/"fixture").read_bytes()) == data["images"][k]["executable"],
                "fixture or source image changed", k)
        if k in data["proof"]:
            require(bench.digest((path.parent/"proof.json").read_bytes()) == data["proof"][k],
                    "local proof changed", k)
    return data


def summary(data):
    require(data["cpu"] == 31, "CPU")
    return trial.observations(data, verify_meta(data), LABELS, ORDERS, PAIRS)


def replay(root):
    return replay_log(root, prepared(root), inputs)


def replay_log(root, meta, datasets):
    result = json.loads((root/"results.json").read_bytes())
    require(all(result[k] == v for k, v in meta.items()), "setup changed")
    require(result["records"] == [json.loads(r) for r in (root/"runs.jsonl").read_text().splitlines()],
            "process log")
    _, cases, history = datasets(piecewise.STOCK.read_bytes())
    require(cases == result["cases"] and history == result["history"], "samples")
    return result


def report(data, all_rows):
    results = summary(data)
    for test, ref in PAIRS:
        groups = {"all": set(results)}
        if ref == "v9":
            groups.update(old17=trial.OLD_KEYS, prior20=PREVIOUS, other61=set(results)-PREVIOUS)
        for label, keys in groups.items():
            table = {k:pairs[test, ref] for k, (_, pairs) in results.items() if k in keys}
            seen = Counter(x["direction"] for x in table.values())
            slow = {k:round(x["pct"], 2) for k, x in table.items() if x["direction"] == "slower"}
            print(test, ref, label, dict(seen), "slower %", slow)
    print("site/group  median ns, slowest ns, range %   "+"/".join(LABELS))
    for key, (stats, pairs) in results.items():
        if all_rows or key in PREVIOUS | TINY or key.endswith("/norm") or key in (
                "root_a/signed_min", "root_a/unsigned_max"):
            print(key, " ".join(f'{s["ns"]:.3f}/{s["tail"]:.3f}/{s["spread"]:.2f}'
                                for s in stats.values()))
            print(" ", " ".join(f'{k} {pairs["split",k]["pct"]:+.2f}% {pairs["split",k]["direction"]}'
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
