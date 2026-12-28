"""Compare the whole original Motion routine with an in-place build.

Two independent executions of stock (A and B) give a noise control. V is
the previous performance reference. All 21 groups and all eight balanced
orders are fixed before timing. A disagreement in any output aborts the
measurement. Retain every time, including a slow maximum.
"""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory

from patcher import ORIGINAL, RELEASE
from verification import piecewise_native
from verification.root_flow import require
from . import motion_parent as native, trig_fourth as inputs
from . import trig_fourth_bench as protocol


PLAN = Path(__file__).with_name("trig_fourth2_measurements.json")
ORDER = tuple(row.translate(str.maketrans("ORDW", "ABVC")) for row in protocol.ORDERS)


def summarize(samples):
    result = {}
    require(len(samples) == len(ORDER), "missing rounds")
    for order, batch in zip(ORDER, samples, strict=True):
        require([r[0] for r in batch] == list(order), "process order")
        keys = set(batch[0][1])
        require(len(keys) == 21 and all(keys == values.keys() for _, values in batch), "missing group")
        for name in keys:
            values = result.setdefault(name, {k:[] for k in "ABVC"})
            for k, row in batch:
                require(row[name] > 0, "nonpositive CPU time")
                values[k].append(row[name])
    report = {}
    for name, values in sorted(result.items()):
        mid = {k:round(median(v), 4) for k,v in values.items()}
        peak = {k:round(max(v), 4) for k,v in values.items()}
        comparisons = {}
        for left, right in ("CA", "CB", "CV", "BA"):
            diff = [(v/u-1)*100 for v,u in zip(values[left], values[right], strict=True)]
            comparisons[left+right] = dict(median_pct=round(median(diff), 4),
                                            max_pct=round(max(diff), 4),
                                            faster=sum(p < 0 for p in diff))
        report[name] = dict(ns=mid, maximum=peak, paired=comparisons)
    return report


def evaluate(record, proof):
    """Recalculate every paired comparison against the independently recorded work."""
    require(record["plan"] == native.sha_file(PLAN) and record["proof"] == native.sha_file(proof),
            "changed protocol or proof")
    identities = json.loads(proof.read_bytes())
    expected = dict(A=ORIGINAL, B=ORIGINAL, V=RELEASE, C=identities["product"])
    fixtures = record["fixtures"]
    require(identities["stock"] == ORIGINAL and record["cpu"] == protocol.CPU and
            {k:x["image_sha256"] for k,x in fixtures.items()} == expected and
            fixtures["A"] == fixtures["B"] and len({x["runner_sha256"] for x in fixtures.values()}) == 1,
            "source identity")
    registered = json.loads(PLAN.read_bytes())["setup"]["trials"]
    calls = {k:n for spec in registered.values()
             for k,(n,_) in zip(spec["groups"], spec["work"], strict=True)}
    require(record["counts"] == calls, "changed work count")
    rows = []
    for batch in record["total_ns"]:
        row = []
        for label,times in batch:
            require(times.keys() == calls.keys() and all(type(n) is int and n>0 for n in times.values()),
                    "incomplete or invalid measurement")
            row.append([label, {k:ns/calls[k] for k,ns in times.items()}])
        rows.append(row)
    groups = summarize(rows)
    require(groups == record["groups"], "incorrect paired summary")
    return {k:dict(faster=sum(g["paired"]["C"+k]["faster"] for g in groups.values()),
                   worst_pct=max(g["paired"]["C"+k]["max_pct"] for g in groups.values()),
                   faster_maxima=sum(g["maximum"]["C"] < g["maximum"][k] for g in groups.values()))
            for k in "ABV"}


def run(reference, product, previous, proof, work):
    report = json.loads(proof.read_bytes())
    require(report["stock"] == native.sha_file(reference) == ORIGINAL and
            report["product"] == native.sha_file(product) and
            native.sha_file(previous) == RELEASE, "source images")
    paths = dict(A=reference, B=reference, V=previous, C=product)
    extra = piecewise_native.extra(previous.read_bytes(), "v9", {})
    fixtures = {k:native.compile_fixture(work/k, path, extra if k=="V" else {})
                for k,path in paths.items()}
    require(fixtures["A"] == fixtures["B"] and
            len({f["runner_sha256"] for f in fixtures.values()}) == 1, "runner mismatch")
    require(fixtures["C"]["image_sha256"] == report["product"], "candidate changed")
    cases, _ = inputs.ordinary(reference.read_bytes())
    registered = json.loads(PLAN.read_bytes())["setup"]["trials"]
    suites = inputs.timing_groups(cases)
    require(tuple(suites) == protocol.COHORTS, "cohort order")
    data = {}
    for key, groups in suites.items():
        series = native.corpus(groups, protocol.TARGET)
        spec = registered[key]
        require(native.sha(series.payload) == spec["payload"] and
                native.sha(series.outputs) == spec["outputs"] and
                list(series.names) == spec["groups"] and
                [list(r) for r in series.summaries] == spec["work"], "altered workload")
        for label in paths:
            for i in range(len(ORDER)):
                native.run_one(work/label/"motion", series, i)
        data[key] = series
    os.sched_setaffinity(0, {protocol.CPU})
    require(os.sched_getaffinity(0) == {protocol.CPU}, "CPU affinity")
    samples = []
    for i, order in enumerate(ORDER):
        batch = []
        for role in order:
            values = {}
            for series in data.values():
                rows = native.run_one(work/role/"motion", series, i, measured=True)
                for name, row in rows.items():
                    require(name not in values, "repeated group")
                    values[name] = row["ns"]
            batch.append([role, values])
        samples.append(batch)
    costs = {k:n for spec in registered.values() for k,(n,_) in zip(spec["groups"],spec["work"],strict=True)}
    scaled = [[[label, {k:ns/costs[k] for k,ns in values.items()}] for label,values in batch]
              for batch in samples]
    result = dict(proof=native.sha_file(proof), plan=native.sha_file(PLAN), fixtures=fixtures,
                  cpu=protocol.CPU, counts=costs, total_ns=samples, groups=summarize(scaled))
    evaluate(result, proof)
    return result


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    for key in ("stock", "trial", "v9", "proof", "result"):
        cli.add_argument(key, type=Path)
    a = cli.parse_args()
    with TemporaryDirectory() as tmp:
        receipt = run(a.stock, a.trial, a.v9, a.proof, Path(tmp))
    native.write_new(a.result, receipt)
    for name, row in receipt["groups"].items():
        print(name, row["ns"], row["paired"]["CA"], row["paired"]["CV"]["median_pct"])
