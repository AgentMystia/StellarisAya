"""Replay the fixed native trial series without launching any timed process."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path

from benchmarks import compact_roots as bench
from .root_flow import require


LABELS = (("stock", "v22p", "t21", "balanced"),
          ("stock", "full", "branch", "v9"),
          ("stock", "linear", "five", "v9"))
HERE = Path(__file__).resolve().parent


def orders(labels):
    return [[labels[list(bench.HASH).index(label)] for label in row]
            for row in bench.orders()]


def tasks(meta):
    return {site+"/"+case: row["size"]*row["repeats"] for case, row in meta["cases"].items()
            for site in bench.SITES}


def collect(folder, labels):
    meta = json.loads((folder/"inputs.json").read_bytes())
    raw = (folder/"timings.json").read_bytes()
    series = json.loads(raw)
    rows = [json.loads(line) for line in (folder/"runs.jsonl").read_text().splitlines()]
    require(rows == series["records"] and len(rows) == 32, "process log")
    schedule = orders(labels)
    require(series["orders"] == schedule and series["inputs"] ==
            bench.digest((folder/"inputs.json").read_bytes()), "setup")
    norm, history = bench.history(bench.SOURCE["stock"].read_bytes())
    answers = [bench.calculate(n, "stock")[0] for n in norm]
    require(meta["samples"] == history and meta["cases"]["norm"]["answers"] ==
            bench.digest(bench.packed(answers)), "norm inputs and answers")
    work = tasks(meta)
    keys = list(work)
    times = {k: {v: [] for v in labels} for k in keys}
    for j, row in enumerate(rows):
        i, position = divmod(j, 4)
        name = schedule[i][position]
        order = [keys[(i//2*7 + (len(keys)-1-k if i%2 else k)) % len(keys)]
                 for k in range(len(keys))]
        require(row["index"] == i and row["label"] == name and list(row["ns"]) == order,
                "process or task order")
        for task, ns in row["ns"].items():
            require(ns > 0, "invalid time")
            times[task][name].append(ns)
    images = {}
    for name in labels:
        label = "run-"+name
        image = meta["images"][label]
        path = bench.SOURCE.get(name, folder/name/"stellaris")
        require(bench.digest(path.read_bytes()) == image["image"], "image changed", name)
        require(bench.digest((folder/label/"fixture").read_bytes()) == image["executable"], "runner")
        images[name] = {k: image[k] for k in ("image", "executable", "runner")}
    return dict(cpu=series["cpu"], model=series["model"], plan=meta.get("plan", series["plan"]),
                orders=series["orders"], inputs=series["inputs"], result=bench.digest(raw),
                images=images, history=meta["samples"], cases=meta["cases"],
                contexts=meta.get("contexts"), ns=times)


def summarize(trials):
    rows, norm = bench.datasets([]), None
    for labels, data in zip(LABELS, trials, strict=True):
        refs = ("stock", "v22p") if labels[1] == "v22p" else ("stock", "v9")
        tests = [x for x in labels if x not in refs]
        require(list(data["images"]) == list(labels) and data["orders"] == orders(labels) and
                len({r["runner"] for r in data["images"].values()}) == 1, "trial identity")
        for label in refs:
            require(data["images"][label]["image"] == bench.HASH[label], "control image", label)
        require(data["history"]["inputs"] == bench.SAMPLE_HASH and data["history"]["trace"] ==
                bench.TRACE_HASH and data["history"]["observations"] == 1104, "history")
        norm = norm or data["cases"]["norm"]["values"]
        require(data["history"]["norm"] == norm == data["cases"]["norm"]["values"],
                "norm digest")
        require(list(rows) == list(data["cases"]), "case list")
        for k, (seq, repeats) in rows.items():
            case = data["cases"][k]
            require(case["repeats"] == repeats, "repeats", k)
            if k == "norm":
                require(case["size"] == 1104 and case["excluded"] == 0, "norm size")
            else:
                used = [n for n in seq if bench.calculate(n, "stock")[0] is not None]
                expected = [bench.calculate(n, "stock")[0] for n in used]
                require(len(used) == case["size"] and case["values"] == bench.digest(bench.packed(used))
                        and case["answers"] == bench.digest(bench.packed(expected)), "input", k)
        work = tasks(data)
        require(list(work) == list(data["ns"]), "task count")
        for test in tests:
            for ref in refs:
                totals, losses = Counter(), {}
                for task, size in work.items():
                    timing = data["ns"][task]
                    require(list(timing) == list(labels) and all(len(v) == 8 and min(v) > 0
                            for v in timing.values()), "missing process or time")
                    result = bench.compare({"control": timing[ref], "v22p": timing[test]}, size,
                                           "control")
                    totals[result["direction"]] += 1
                    if result["direction"] == "slower":
                        losses[task] = round(result["median"], 2)
                    if task.endswith("/norm"):
                        print(test, ref, task, "ns/call", round(result["reference"]["ns_per_call"], 3),
                              round(result["trial"]["ns_per_call"], 3), "tail",
                              round(result["trial"]["slowest_ns"], 3),
                              "change %", round(result["median"], 2))
                print(test, ref, dict(totals), "slower %", losses)


def main():
    args = ArgumentParser(description=__doc__)
    args.add_argument("--root", type=Path, help="reconstruct from local original logs")
    args.add_argument("--save", type=Path, help="new private output only")
    opts = args.parse_args()
    if opts.root is None:
        trials = json.loads((HERE/"tangent_evidence.json").read_bytes())
    else:
        trials = [collect(opts.root.resolve()/f"tangent{i:02d}", labels)
                  for i, labels in enumerate(LABELS, 1)]
        require(trials == json.loads((HERE/"tangent_evidence.json").read_bytes()),
                "local trials differ from the retained observations")
    summarize(trials)
    if opts.save:
        with opts.save.open("x") as stream:
            text = json.dumps(trials, separators=(",", ":"))
            for key in ("images", "history", "cases", "contexts", "ns", "root_a/", "root_b/", "root_c/"):
                text = text.replace(',"'+key, ',\n"'+key)
            stream.write(text+"\n")


if __name__ == "__main__":
    main()
