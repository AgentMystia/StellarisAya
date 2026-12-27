"""Six independent same-RVA fixtures with balanced process and task orders."""
from argparse import ArgumentParser
from collections import Counter
import json
import os
from pathlib import Path
from random import Random
from statistics import median

from patcher import ORIGINAL, RELEASE, V23S, piecewise
from verification import blocks, linear_roots, mutation_refinement_roots as roots
from verification import piecewise_native, piecewise_roots as check, piecewise_seed
from verification import tangent_faults
from verification.root_flow import LOOPS, require
from . import compact_roots as bench


HERE = Path(__file__).resolve().parent
PLAN = HERE/"piecewise_roots_plan.zh-CN.md"
OLD = HERE.parent/"verification/tangent_evidence.json"
LABELS = ("stock", "v9", "linear", "seed", "divide", "near")
ORDERS = tuple(tuple(LABELS[(i+j)%6] for i in (0, 1, 5, 2, 4, 3)) for j in (0, 3, 1, 4, 2, 5))
BASES = dict(stock=ORIGINAL, v9=RELEASE, linear=V23S)
OLD_KEYS = frozenset("root_"+site+"/"+name for name, sites in (
    ("short", "b"), ("medium", "abc"), ("word32", "ab"), ("below32", "ab"),
    ("long", "abc"), ("last_square", "abc"), ("signed_max", "abc")) for site in sites)
MIX = (0, 1, 2, 7, 8, 31, 32, 257, 1 << 18, (1 << 32)-1, 1 << 32, 100000**2,
       3 << 32, 1 << 35, 1 << 62, roots.SIGN)


def historical_controls():
    third = json.loads(OLD.read_bytes())[2]
    seen = set()
    for key, times in third["ns"].items():
        state = third["cases"][key.split("/")[1]]
        values = {"v9": times["v9"], "v22p": times["linear"]}
        result = bench.compare(values, state["size"]*state["repeats"], "v9")
        if result["direction"] == "slower":
            seen.add(key)
    require(seen == OLD_KEYS and len(seen) == 17, "historical exceptions changed")
    return bench.digest(OLD.read_bytes())


def datasets(norm):
    rows = bench.datasets(norm)
    gen = Random(bench.SEED)
    rows["gate32"] = ([32]*256, 4096)
    for name, center in (("tangent_start", 2 << 32), ("tangent_end", 3 << 32),
                         ("power_resume", 8 << 32), ("sum33", 1 << 62)):
        seq = list(range(center-64, center+64))
        gen.shuffle(seq)
        rows[name] = seq, 512
    mixed = list(MIX)*8
    gen.shuffle(mixed)
    rows["mixed_bands"] = mixed, 512
    return rows


def sources(root):
    return dict(stock=piecewise.STOCK, v9=bench.SOURCE["v9"], linear=piecewise.BASE) | {
        k: root/"products"/k/"stellaris" for k in piecewise.MODES}


def linear_count(n):
    if n < 2 or n >= roots.SIGN:
        return bench.calculate(n, "stock")[1]
    y, count = linear_roots.seed(n), 1
    while True:
        next_y = (y+n//y)//2
        if next_y >= y:
            return count
        y, count = next_y, count+1
        require(count <= 21, "linear convergence")


def divisions(n, label):
    if label in ("stock", "v9"):
        count = bench.calculate(n, label)[1]
    elif label == "linear":
        return 0, linear_count(n)
    else:
        count = check.calculate(n, label)[1]
        require(count <= linear_count(n), "more divisions than L", n)
    wide = n >= (roots.SIGN if label in ("divide", "near") else 1 << 32)
    return (0, count) if wide else (count, 0)


def audit_linear(image, values, control):
    counts = {}
    for name, (reg, _, _, wide, *_) in LOOPS.items():
        runner = roots.Run(image, name, iteration_pc=wide+5)
        rng = Random(bench.SEED)
        for n in values:
            state = blocks.registers(rng) | {reg:n}
            state["eflags"] |= rng.getrandbits(16) & (roots.STATUS | 0x400)
            outcome = runner.run(state)
            require(tuple(outcome.items()) == control[name, n], "linear output", name, n)
            require(runner.iterations == linear_count(n), "linear count", name, n)
            counts[n] = 0, runner.iterations
    return counts


def build(folder):
    folder.mkdir(mode=0o700, parents=True)
    paths = sources(folder)
    raw = paths["stock"].read_bytes()
    base = paths["linear"].read_bytes()
    require(bench.digest(raw) == ORIGINAL and bench.digest(base) == V23S, "source images")
    norm, history = bench.history(raw)
    rows = datasets(norm)
    values = sorted({x for seq, _ in rows.values() for x in seq} |
                    set(tangent_faults.witnesses()) | set(check.samples()))
    counts, control, details, checks = {}, {}, {}, {}
    counts["stock"], faults = bench.audit(raw, "stock", values, control)
    previous = paths["v9"].read_bytes()
    require(bench.digest(previous) == RELEASE, "v9 identity")
    roots.shape(raw, previous)
    counts["v9"], old_faults = bench.audit(previous, "v9", values, control)
    require(faults == old_faults, "v9 exceptions")
    linear_roots.shape(raw, base)
    counts["linear"] = audit_linear(base, values, control)
    traces = {k: check.trace(data, k) for k, data in
              (("stock", raw), ("v9", previous), ("linear", base))}
    for mode in piecewise.MODES:
        data, record = piecewise.make(raw, base, paths[mode].parent, mode)
        shape = check.shape(raw, base, data, record, incoming=True)
        traces[mode] = check.trace(data, mode)
        details[mode] = shape["roots"]
        vectors, counts[mode] = check.compare(raw, data, mode, details[mode], values)
        checks[mode] = dict(layout=shape, vectors=vectors, candidate=record["sha256"],
                            frames=piecewise_native.frames(paths[mode].parent/"frames", raw, data,
                                                          mode, shape),
                            controls=check.controls(raw, data, mode, details[mode]))
    for label in LABELS:
        require(all(counts[label][n] == divisions(n, label) for n in values), "cost mismatch", label)
    cases, tasks = bench.table(rows, counts)
    images = {k: bench.assemble(folder/k, k, data, cases) for k, data in (("stock", raw), ("v9", previous))}
    for label in LABELS[2:]:
        path = paths[label]
        images[label] = piecewise_native.fixture(folder, label, path, path.read_bytes(), details.get(label, {}))
    for name in piecewise.MODES:
        for n in (str(roots.SIGN), str(roots.MASK-1)):
            for site in range(3):
                calls = traces[name][n][site]
                require(calls == traces["stock"][n][site]+5 == traces["v9"][n][site]+1,
                        "negative path instruction count", n, name)
    meta = dict(plan=bench.digest(PLAN.read_bytes()), old=historical_controls(), order=ORDERS,
                images=images, cases=tasks, history=history, distinct=len(values), faults=faults,
                checks=checks, proof=piecewise_seed.proof(), traces=traces,
                contexts=piecewise_native.contexts(folder, paths, details))
    for label in LABELS:
        bench.launch(folder, meta, label, 255)
    with (folder/"inputs.json").open("x") as stream:
        stream.write(json.dumps(meta, indent=1)+"\n")
    verify_meta(json.loads((folder/"inputs.json").read_bytes()))
    print("Verified", len(values), "inputs per site.", meta["contexts"])


def verify_meta(data):
    require(data["plan"] == bench.digest(PLAN.read_bytes()) and data["old"] == historical_controls(),
            "plan or previous controls")
    require(data["order"] == [list(k) for k in ORDERS] and list(data["images"]) == list(LABELS),
            "image order")
    require(len({v["runner"] for v in data["images"].values()}) == 1, "unequal clock code")
    for k in LABELS:
        expected = BASES[k] if k in BASES else data["checks"][k]["candidate"]
        require(data["images"][k]["image"] == expected, "image", k)
    return verify_cases(data, LABELS, divisions)


def verify_cases(data, labels, calculator):
    require(data["history"]["inputs"] == bench.SAMPLE_HASH and
            data["history"]["trace"] == bench.TRACE_HASH, "old samples")
    rows = datasets([])
    require(list(data["cases"]) == list(rows) and len(rows) == 27, "case order")
    work = {}
    for name, (seq, reps) in rows.items():
        info = data["cases"][name]
        require(info["repeats"] == reps and list(info["divisions"]) == list(labels), "work", name)
        if name == "norm":
            require(info["size"] == 1104 and info["excluded"] == 0 and
                    info["values"] == data["history"]["norm"], "norm")
        else:
            used = [v for v in seq if bench.calculate(v, "stock")[0] is not None]
            expected = [bench.calculate(v, "stock")[0] for v in used]
            require(info["size"] == len(used) and info["excluded"] == len(seq)-len(used)
                    and info["values"] == bench.digest(bench.packed(used))
                    and info["answers"] == bench.digest(bench.packed(expected))
                    and info["checksum"] == sum(expected) & roots.MASK, "dataset", name)
            for label, counts in info["divisions"].items():
                short, wide = zip(*(calculator(n, label) for n in used))
                require(counts == [sum(short), sum(wide)], "divisions", name, label)
        for site in LOOPS:
            work[site+"/"+name] = info["size"]*reps
    require(len(work) == 81 and OLD_KEYS <= work.keys(), "missing old input")
    return work


def measure(folder, cpu):
    meta = json.loads((folder/"inputs.json").read_bytes())
    verify_meta(meta)
    record_processes(folder, cpu, meta, ORDERS, summary)


def record_processes(folder, cpu, meta, orders, summarize):
    os.sched_setaffinity(0, {cpu})
    require(os.sched_getaffinity(0) == {cpu}, "pinning failed")
    model = next(s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                 if s.startswith("model name"))
    records = []
    with (folder/"runs.jsonl").open("x") as output:
        for index, row in enumerate(orders):
            for label in row:
                ns = bench.launch(folder, meta, label, index)
                entry = dict(index=index, label=label, ns=ns)
                output.write(json.dumps(entry)+"\n")
                output.flush()
                records.append(entry)
    result = dict(meta, cpu=cpu, model=model, records=records)
    summarize(result)
    with (folder/"results.json").open("x") as output:
        text = json.dumps(result, separators=(",", ":"))
        for key in ("images", "cases", "history", "checks", "proof", "contexts", "records"):
            text = text.replace(',"'+key+'":', ',\n"'+key+'":')
        output.write(text.replace("},{\"index\"", "},\n{\"index\"")+"\n")
    print("Recorded", len(records), "processes on CPU", cpu)


def summary(data):
    work = verify_meta(data)
    pairs = [("linear", "stock"), ("linear", "v9")]+[(v, r) for v in LABELS[3:] for r in BASES]
    return observations(data, work, LABELS, ORDERS, pairs)


def observations(data, work, labels, orders, comparisons):
    keys = list(work)
    obs = {k: {v: [] for v in labels} for k in keys}
    require(len(data["records"]) == len(orders)*len(labels), "process count")
    for j, row in enumerate(data["records"]):
        index, pos = divmod(j, len(labels))
        order = [keys[(index//2*7+(len(keys)-1-k if index%2 else k)) % len(keys)]
                 for k in range(len(keys))]
        require(row["index"] == index and row["label"] == orders[index][pos]
                and list(row["ns"]) == order, "process or task order", j)
        for key, ns in row["ns"].items():
            require(ns > 0, "wrong duration", key)
            obs[key][row["label"]].append(ns)
    result = {}
    for k, times in obs.items():
        require(all(len(v) == len(orders) for v in times.values()), "rounds")
        stats = {label: dict(ns=median(v)/work[k], tail=max(v)/work[k],
                 spread=100*(max(v)-min(v))/median(v)) for label, v in times.items()}
        pairs = {}
        for candidate, ref in comparisons:
            changes = [100*(v/r-1) for v, r in zip(times[candidate], times[ref], strict=True)]
            pct = median(changes)
            status = "mixed"
            if abs(pct) > max(stats[candidate]["spread"], stats[ref]["spread"]) and all(
                    x*pct > 0 for x in changes):
                status = "faster" if pct < 0 else "slower"
            pairs[candidate, ref] = dict(changes=changes, pct=pct, direction=status)
        result[k] = (stats, pairs)
    return result


def report(data, *, all_rows=False):
    print_report(summary(data), LABELS, all_rows=all_rows)


def print_report(results, labels, *, all_rows=False):
    for test, reference in next(iter(results.values()))[1]:
        groups = ("old17", "other64") if reference == "v9" else ("all",)
        for group in groups:
            table = {k: pairs[test, reference] for k, (_, pairs) in results.items()
                     if group == "all" or ((k in OLD_KEYS) == (group == "old17"))}
            count = Counter(v["direction"] for v in table.values())
            slow = {k: round(v["pct"], 2) for k, v in table.items() if v["direction"] == "slower"}
            print(test, reference, group, dict(count), "slower %", slow)
    print("site/group  median ns, slowest ns, range %   "+"/".join(labels))
    for key, (stats, pairs) in results.items():
        if all_rows or key in OLD_KEYS or key.endswith("/norm"):
            print(key, " ".join(f'{s["ns"]:.3f}/{s["tail"]:.3f}/{s["spread"]:.2f}' for s in stats.values()))
            for test in labels[3:]:
                print(" ", test, " ".join(
                    f'{ref} {pairs[test, ref]["pct"]:+.2f}% {pairs[test, ref]["direction"]}'
                    for ref in BASES))


def replay(folder):
    data = json.loads((folder/"results.json").read_bytes())
    meta = json.loads((folder/"inputs.json").read_bytes())
    require(all(data[k] == v for k, v in meta.items()), "setup")
    require(data["records"] == [json.loads(line) for line in (folder/"runs.jsonl").read_text().splitlines()],
            "process log")
    for key, path in sources(folder).items():
        require(bench.digest(path.read_bytes()) == data["images"][key]["image"] and
                bench.digest((folder/key/"fixture").read_bytes()) == data["images"][key]["executable"],
                "binary", key)
    norm, history = bench.history(piecewise.STOCK.read_bytes())
    rows = datasets(norm)
    values = {n for seq, _ in rows.values() for n in seq}
    counts = {k: {n:divisions(n, k) for n in values} for k in LABELS}
    require(history == data["history"] and bench.table(rows, counts)[1] == data["cases"],
            "source values or counts")
    return data


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stage", choices=("build", "time", "report", "replay"))
    cli.add_argument("path", type=Path)
    cli.add_argument("--cpu", type=int, default=31)
    cli.add_argument("--all", action="store_true")
    args = cli.parse_args()
    root = args.path.resolve()
    if args.stage == "build":
        build(root)
    elif args.stage == "time":
        measure(root, args.cpu)
    else:
        loaded = replay(root) if args.stage == "replay" else json.loads(root.read_bytes())
        report(loaded, all_rows=args.all)
