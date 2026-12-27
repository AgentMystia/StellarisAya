"""Compare native Band root intervals, holding the observed input order fixed."""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
from random import Random

from verification import blocks, piecewise_native, split_roots, tangent_faults
from verification import mutation_refinement_roots as root_vm
from verification.root_flow import LOOPS, require
from verification.signed_all import Arithmetic
from . import band_motion as common
from . import compact_roots as bench
from . import piecewise_roots as trial
from . import signed_all as signed


LOWER, UPPER = common.LOWER, common.UPPER
LABELS, ORDERS = common.LABELS, common.ORDERS
PAIRS = tuple(("band", name) for name in LABELS[:-1])
LIVE = tuple(f"tick{tick}_{site}" for tick in (31, 1801, 3451) for site in "abc")
EXTRA = ("below", "inside_low", "inside_high", "above", "squares", "uniform",
         "outside_left", "outside_right", "alternating", "shuffled")
OLD = tuple(trial.datasets([]))


def batches(raw):
    norm, history = bench.history(raw)
    groups = trial.datasets(norm)
    prior = common.registered("live")
    for _, (label, events) in common.recorded_windows(prior):
        for site in "abc":
            values = [row["n"] for row in events if row["site"] == site]
            add(groups, f'tick{label["first"]}_{site}', values)
    groups.update(edge_groups())
    require(len(groups) == 46 and tuple(groups) == OLD + LIVE + EXTRA, "missing group")
    return groups, history


def edge_groups():
    groups = {}
    for name, center in zip(EXTRA[:4], (LOWER-256, LOWER, UPPER-256, UPPER), strict=True):
        add(groups, name, list(range(center, center+256)))
    add(groups, "squares", [r*r + k for r in range(99950, 100550)
                            for k in (0, 1, r-1, r, r+1, 2*r-1, 2*r)])
    rng = Random(bench.SEED)
    inside, left, right = (
        [rng.randrange(lo, hi) for _ in range(1024)]
        for lo, hi in ((LOWER, UPPER), (2 << 32, LOWER), (UPPER, 3 << 32)))
    mixed = [v for i in range(1024) for v in (inside[i], (left, right)[i % 2][i // 2])]
    shuffled = list(mixed)
    Random(bench.SEED + 1).shuffle(shuffled)
    for name, values in zip(EXTRA[5:], (inside, left, right, mixed, shuffled), strict=True):
        add(groups, name, values)
    return groups


def add(groups, name, values):
    require(values and name not in groups, "empty or repeated group", name)
    groups[name] = values, (common.TARGET + len(values) - 1) // len(values)


class SeedProbe(split_roots.Probe):
    """Count both 32-bit sites, wide descent, and both signed retry sites."""

    def __init__(self, image, site, detail):
        super().__init__(image, site, detail)
        for pc in (LOOPS[site][3] + 5, detail["signed_retry"] + 8, detail["wide"]):
            bench.take(bench.DIS, image, pc, "idiv rsi")
        for pc in (detail["cached"], detail["narrow"]):
            bench.take(bench.DIS, image, pc, "div esi")

    def check(self, n, label, site, state):
        outcome = self.run(state)
        counts = self.counts["narrow"] + self.counts["cached"], self.counts["wide"] + self.iterations
        result, rounds = bench.calculate(n, "stock")
        if result is None:
            require(self.faults, "missing exception", label, site)
            expected = 0, rounds
        else:
            require(not self.faults and outcome["rsi"] == result, "root result", label, site)
            expected = ((0, 0) if label == "band" and LOWER <= n < UPPER
                        else Arithmetic.divisions(site, n))
        require(counts == expected, "changed division count", site, label, counts, expected)
        return tuple(outcome.items()), counts


def audit(images, details, groups):
    """Compare actual outgoing register files for every distinct n at every site."""
    used = {n for values, _ in groups.values() for n in values}
    witnesses = set(tangent_faults.witnesses())
    inputs = sorted(used | witnesses)
    faults = [n for n in inputs if bench.calculate(n, "stock")[0] is None]
    require(witnesses <= set(faults), "expected #DE samples")
    counts = {label: {site: {} for site in LOOPS} for label in LABELS}
    for site, (operand, *_) in LOOPS.items():
        probes = {k: bench.Probe(images[k], site, k) for k in ("stock", "v9")}
        probes.update({k: SeedProbe(images[k], site, details[k][site]) for k in ("ra", "band")})
        rng = Random(bench.SEED)
        for n in inputs:
            state = blocks.registers(rng)
            state[operand] = n
            state["eflags"] |= rng.getrandbits(16) & (root_vm.STATUS | 0x400)
            reference = None
            for label, vm in probes.items():
                outcome, divisions = vm.check(n, label, site, dict(state))
                if reference is None:
                    reference = outcome
                require(outcome == reference, "register or fault state changed", label, site)
                counts[label][site][n] = divisions
        for name in ("stock", "v9"):
            require(counts[name][site] == counts[name]["root_a"], "site-dependent baseline", name, site)
    return counts, {"tested_per_site": len(inputs), "requested_inputs": len(used), "faults": len(faults),
                    "sample_sha256": bench.digest(bench.packed(inputs)),
                    "fault_sha256": bench.digest(bench.packed(faults))}


def table(groups, counts):
    controls = {k: counts[k]["root_a"] for k in LABELS[:2]}
    for label in ("ra", "band"):
        controls.update({label + site: counts[label][site] for site in LOOPS})
    source, cases = bench.table(groups, controls)
    for name, row in cases.items():
        costs = row["divisions"]
        for label in ("ra", "band"):
            costs[label] = {site: costs.pop(label + site) for site in LOOPS}
        row["paths"] = dict(Counter(common.classification(n) for n in groups[name][0]
                                    if bench.calculate(n, "stock")[0] is not None))
    return source, cases


def registration():
    return common.binding() | {"motion": common.native.sha_file(common.archive("live")),
                               "previous": common.native.sha_file(signed.OLD),
                               "runner": common.native.sha_file(common.HERE / "compact_roots.c")}


def prepare(folder):
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    images = common.source_images()
    details = common.layouts()
    groups, history = batches(images["stock"])
    counts, audits = audit(images, details, groups)
    source, cases = table(groups, counts)
    fixtures = {k: bench.assemble(folder / k, k, images[k], source) for k in LABELS[:2]}
    for k in LABELS[2:]:
        fixtures[k] = piecewise_native.fixture(folder, k, common.SOURCES[k], images[k], details[k])
    setup = registration() | {"images": fixtures, "history": history, "audit": audits, "cases": cases}
    for label in LABELS:
        bench.launch(folder, setup, label, 255)
    validate(setup)
    # The C case table and the recorded invocation order share insertion order.
    with (folder / "inputs.json").open("x") as out:
        json.dump(setup, out, indent=1)
        out.write("\n")
    return setup


def validate(setup):
    require(all(setup[k] == v for k, v in registration().items()), "plan or proof changed")
    old = json.loads(signed.OLD.read_bytes())
    require(setup["history"] == old["history"], "historical norm inputs")
    status = setup["audit"]
    require(status["tested_per_site"] >= status["requested_inputs"] >= 4200 and
            status["faults"] >= len(set(tangent_faults.witnesses())), "incomplete checks")
    require(tuple(setup["cases"]) == OLD + LIVE + EXTRA, "case order")
    require(tuple(setup["images"]) == LABELS and
            {k: v["image"] for k, v in setup["images"].items()} == common.IMAGES and
            len({v["runner"] for v in setup["images"].values()}) == 1, "fixture identity")
    work = {}
    for name, row in setup["cases"].items():
        size = row["size"]
        paths = row["paths"]
        costs = row["divisions"]
        require(size > 0 and sum(paths.values()) == size, "path weights", name)
        if name in OLD:
            previous = old["cases"][name]
            require(all(row[k] == value for k, value in previous.items() if k != "divisions")
                    and all(costs[k] == previous["divisions"][k] for k in LABELS[:2]),
                    "changed historical control", name)
        else:
            require(row["excluded"] == 0 and
                    row["repeats"] == (common.TARGET + size - 1) // size, "new case work", name)
        if name in ("below", "above", "outside_left", "outside_right"):
            require(paths == {"fallback": size}, "unexpected outside case")
        if name in ("inside_low", "inside_high", "squares", "uniform"):
            require(paths == {"hit": size}, "unexpected inside case")
        if name in ("alternating", "shuffled"):
            require(paths == {"hit": 1024, "fallback": 1024}, "unexpected mixture")
        for site in LOOPS:
            if not paths.get("hit"):
                require(costs["band"][site] == costs["ra"][site], "outside division change")
            if paths.get("hit") == size:
                require(costs["band"][site] == [0, 0], "divide in band")
            work[site + "/" + name] = size * row["repeats"]
    require(len(work) == 138, "unexpected task count")
    return work


def prepared(folder):
    setup = json.loads((folder / "inputs.json").read_bytes())
    validate(setup)
    for k, fixture in setup["images"].items():
        require(common.native.sha_file(folder / k / "fixture") == fixture["executable"],
                "native fixture changed", k)
    return setup


def summary(data):
    require(data["cpu"] == common.CPU, "unexpected CPU")
    return trial.observations(data, validate(data), LABELS, ORDERS, PAIRS)


def report(data, all_rows=False):
    values = summary(data)
    groups = {
        "old": {site + "/" + k for site in LOOPS for k in OLD},
        "observed": {"root_" + k[-1] + "/" + k for k in LIVE},
        "cross-site": {site + "/" + k for site in LOOPS for k in LIVE if k[-1] != site[-1]},
        "extra": {site + "/" + k for site in LOOPS for k in EXTRA},
        "all": set(values),
    }
    for pair in PAIRS:
        for group, keys in groups.items():
            statuses = Counter(values[k][1][pair]["direction"] for k in keys)
            print(pair, group, dict(sorted(statuses.items())))
        for k, (_, ratios) in values.items():
            row = ratios[pair]
            n = sum(x > 0 for x in row["changes"])
            if n >= 7:
                print(pair, "adverse", k, n, round(row["pct"], 3), row["direction"])
    for key, (stats, ratios) in values.items():
        if all_rows or key in groups["observed"] | groups["extra"] or key.endswith("/norm"):
            print(key, "ns/tail", *(f'{stats[k]["ns"]:.3f}/{stats[k]["tail"]:.3f}' for k in LABELS),
                  "B vs O,V,R", *(f'{ratios[p]["pct"]:+.2f}%' for p in PAIRS))


def main():
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("mode", choices=("prepare", "check", "measure", "report", "verify"))
    cli.add_argument("path", type=Path)
    cli.add_argument("--receipt", type=Path)
    cli.add_argument("--all", action="store_true")
    args = cli.parse_args()
    path = args.path.resolve()
    if args.mode == "prepare":
        setup = prepare(path)
        if args.receipt:
            data = json.loads(args.receipt.read_bytes())
            summary(data)
            require(all(v == data[k] for k, v in setup.items()), "reconstruction changed")
        print(setup["audit"])
    elif args.mode == "check":
        print(prepared(path)["audit"])
    elif args.mode == "measure":
        trial.record_processes(path, common.CPU, prepared(path), ORDERS, summary)
    elif args.mode == "report":
        data = json.loads((path / "results.json").read_bytes())
        require(all(data[k] == v for k, v in prepared(path).items()), "changed preparation")
        require(data["records"] == [json.loads(s) for s in (path / "runs.jsonl").read_text().splitlines()],
                "process log mismatch")
        report(data, args.all)
    else:
        report(json.loads(path.read_bytes()), args.all)


if __name__ == "__main__":
    main()
