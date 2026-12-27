"""Balanced independent comparison of stock, v9, v24e and H."""
from argparse import ArgumentParser
import json
from pathlib import Path

from patcher import ORIGINAL, RELEASE, V24E, bridge_roots as bridge, composed, piecewise
from verification import bridge_roots as check, linear_roots, mutation_refinement_roots as roots
from verification import piecewise_native, piecewise_roots as previous, tangent_faults
from verification.root_flow import require
from . import compact_roots as bench, piecewise_roots as trial


HERE = Path(__file__).resolve().parent
PLAN = HERE/"bridge_roots_plan.zh-CN.md"
OLD = HERE/"piecewise_roots.json"
PROOF = HERE.parent/"verification/bridge_evidence.json"
IMAGES = dict(stock=ORIGINAL, v9=RELEASE, linear=V24E, bridge=bridge.EXPECTED)
LABELS = tuple(IMAGES)
ORDERS = tuple(tuple(LABELS[(i+j)%4] for i in (0, 1, 3, 2)) for j in (0, 2, 1, 3, 2, 0, 3, 1))
PAIRS = (("bridge", "stock"), ("bridge", "v9"), ("linear", "v9"),
         ("bridge", "linear"), ("linear", "stock"))


def sources(root):
    return dict(stock=piecewise.STOCK, v9=bench.SOURCE["v9"],
                linear=root/"products/linear/stellaris", bridge=root/"products/bridge/stellaris")


def divisions(n, label):
    return check.divisions(n) if label == "bridge" else trial.divisions(n, label)


def build(root):
    root.mkdir(mode=0o700, parents=True)
    paths = sources(root)
    report, data = check.checked_build(paths["stock"], paths["bridge"].parent)
    raw = paths["stock"].read_bytes()
    paths["linear"].parent.mkdir(mode=0o700)
    linear = composed.make(paths["linear"].parent, raw, "v24e")
    old = paths["v9"].read_bytes()
    require(bench.digest(old) == RELEASE and bench.digest(raw) == ORIGINAL, "control builds")
    roots.shape(raw, old)
    linear_roots.shape(raw, linear)
    norm, history = bench.history(raw)
    rows = trial.datasets(norm)
    values = sorted({x for seq, _ in rows.values() for x in seq} | set(tangent_faults.witnesses())
                    | set(previous.samples()))
    control, counts = {}, {}
    counts["stock"], faults = bench.audit(raw, "stock", values, control)
    counts["v9"], faults_v9 = bench.audit(old, "v9", values, control)
    counts["linear"] = trial.audit_linear(linear, values, control)
    require(faults == faults_v9 == 171 and len(values) == 2960, "coverage")
    counts["bridge"] = {n: check.divisions(n) for n in values}
    cases, tasks = bench.table(rows, counts)
    require(all(entry["divisions"]["bridge"] == report["cases"][name]["divisions"]["bridge"]
                for name, entry in tasks.items()), "H division traces")
    images = {label: bench.assemble(root/label, label, blob, cases)
              for label, blob in (("stock", raw), ("v9", old))}
    details = {"bridge": report["layout"]["roots"]}
    for label in LABELS[2:]:
        path = paths[label]
        images[label] = piecewise_native.fixture(root, label, path, path.read_bytes(), details.get(label, {}))
    meta = dict(plan=bench.digest(PLAN.read_bytes()), historical=trial.historical_controls(),
                previous=bench.digest(OLD.read_bytes()), order=ORDERS, images=images, cases=tasks,
                history=history, distinct=len(values), faults=faults, proof=bench.digest(data),
                frames=report["frames"], vectors=report["vectors"],
                contexts=piecewise_native.contexts(root, paths, details))
    for label in LABELS:
        bench.launch(root, meta, label, 255)
    with (root/"inputs.json").open("x") as output:
        json.dump(meta, output, indent=1)
        output.write("\n")
    verify_meta(json.loads((root/"inputs.json").read_bytes()))
    print("H fixtures and contexts verified", meta["proof"], meta["contexts"]["records_per_image"])


def verify_meta(data):
    require(data["plan"] == bench.digest(PLAN.read_bytes()) and data["previous"] == bench.digest(OLD.read_bytes())
            and data["historical"] == trial.historical_controls(), "plan and previous inputs")
    require(data["order"] == [list(r) for r in ORDERS] and tuple(data["images"]) == LABELS,
            "process order")
    old = json.loads(OLD.read_bytes())
    proof = json.loads(PROOF.read_bytes())
    require(data["proof"] == bench.digest(PROOF.read_bytes()) and proof["candidate"] == IMAGES["bridge"]
            and data["frames"] == proof["frames"] and data["vectors"] == proof["vectors"],
            "H proof binding")
    for name, info in data["images"].items():
        require(info["image"] == IMAGES[name] and info["runner"] == old["images"]["stock"]["runner"],
                "image or clock", name)
        if name != "bridge":
            require(info == old["images"][name] | {"image": IMAGES[name]}, "different control", name)
    require(data["history"] == old["history"] and data["distinct"] == old["distinct"] == 2960
            and data["faults"] == old["faults"] == 171 and
            data["contexts"]["native"] == old["contexts"]["native"]
            and data["contexts"]["records_per_image"] == 342, "coverage")
    require(data["frames"] == dict(index_entries=147534, signal_positions=321, gaps=141629, root_ranges=3),
            "unwind coverage")
    for name, row in data["cases"].items():
        prev = old["cases"][name]
        require(row == prev | {"divisions": row["divisions"]}
                and all(row["divisions"][k] == prev["divisions"][k] for k in LABELS[:-1])
                and row["divisions"]["bridge"] == proof["cases"][name]["divisions"]["bridge"],
                "changed dataset", name)
    require(data["cases"]["norm"]["divisions"]["bridge"] == [1247, 0], "historical regime")
    return trial.verify_cases(data, LABELS, divisions)


def summary(data):
    require(data["cpu"] == 31, "CPU")
    return trial.observations(data, verify_meta(data), LABELS, ORDERS, PAIRS)


def prepared(root):
    meta = json.loads((root/"inputs.json").read_bytes())
    verify_meta(meta)
    for name, path in sources(root).items():
        require(bench.digest(path.read_bytes()) == IMAGES[name] and
                bench.digest((root/name/"fixture").read_bytes()) == meta["images"][name]["executable"],
                "image or fixture", name)
    require(bench.digest((root/"products/bridge/proof.json").read_bytes()) == meta["proof"], "proof identity")
    return meta


def replay(root):
    meta = prepared(root)
    data = json.loads((root/"results.json").read_bytes())
    require(all(data[k] == row for k, row in meta.items()), "changed fixture metadata")
    require(data["records"] == [json.loads(t) for t in (root/"runs.jsonl").read_text().splitlines()],
            "changed measurements")
    norm, history = bench.history(piecewise.STOCK.read_bytes())
    rows = trial.datasets(norm)
    values = {n for seq, _ in rows.values() for n in seq}
    counts = {v: {n: divisions(n, v) for n in values} for v in LABELS}
    require(history == meta["history"] and bench.table(rows, counts)[1] == data["cases"],
            "original cases")
    return data


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stage", choices=("build", "check", "time", "replay", "report"))
    cli.add_argument("path", type=Path)
    cli.add_argument("--all", action="store_true")
    args = cli.parse_args()
    root = args.path.resolve()
    if args.stage == "build":
        build(root)
    elif args.stage == "check":
        print("checked proof and fixtures", prepared(root)["proof"])
    elif args.stage == "time":
        trial.record_processes(root, 31, prepared(root), ORDERS, summary)
    else:
        loaded = replay(root) if args.stage == "replay" else json.loads(root.read_bytes())
        trial.print_report(summary(loaded), LABELS, all_rows=args.all)
