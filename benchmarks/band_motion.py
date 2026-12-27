"""Paired native comparison of complete parent calls with the band seed."""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
from statistics import median

from patcher import band_roots, signed_all
from verification import motion_parent as parent
from verification import piecewise_native
from verification.root_flow import LOOPS, require
from . import compact_roots as roots, motion_parent as native


HERE = Path(__file__).resolve().parent
PLAN = HERE / "band_plan.zh-CN.md"
BUILD = HERE.parents[1] / "build"
LIVE = BUILD / "static-recompile/live"
CALLS = LIVE / "eq15cA/home/motion.jsonl"
INPUTS = LIVE / "eq15rA/home/motion.jsonl"
SOURCES = {"stock": roots.SOURCE["stock"], "v9": roots.SOURCE["v9"],
           "ra": BUILD / "aya-mutation-proof/signed-all2/stellaris",
           "band": BUILD / "aya-equivalence/band-raw1/stellaris"}
IMAGES = {"stock": roots.HASH["stock"], "v9": roots.HASH["v9"],
          "ra": signed_all.EXPECTED, "band": band_roots.EXPECTED}
PROOFS = {"ra": HERE.parent / "verification/signed_all_evidence.json",
          "band": HERE.parent / "evidence/band-roots.json"}
LABELS = tuple(IMAGES)
ORDERS = tuple(tuple({"ra": "band", "rd": "ra"}.get(k, k) for k in row)
               for row in native.schedule())
LOWER, UPPER = 99950**2, 100550**2
CPU = 31
TARGET = 131072


def classification(n):
    if LOWER <= n < UPPER:
        return "hit"
    return "fallback" if n >> 32 == 2 else "unchanged"


def archive(kind):
    require(kind in ("legacy", "live"), "unknown Motion cohort")
    return HERE / f"motion_parent_{kind}.json"


def registered(kind):
    path = archive(kind)
    native.verify_receipt(path)
    prior = json.loads(path.read_bytes())["manifest"]
    require(prior["cohort"] == ("legacy" if kind == "legacy" else "captured"),
            "Motion cohort mismatch")
    return prior


def binding():
    return {"plan": native.sha_file(PLAN), "proof": {k: native.sha_file(p) for k, p in PROOFS.items()},
            "order": [list(r) for r in ORDERS]}


def layouts():
    previous, current = (json.loads(PROOFS[k].read_bytes()) for k in ("ra", "band"))
    old = previous["layout"]["roots"]
    new = current["roots"]
    require(previous["candidate"] == IMAGES["ra"] and current["candidate"] == IMAGES["band"],
            "unexpected proof target")
    require(set(old) == set(new) == set(LOOPS), "wrong site set")
    for site, old_size, size in zip(LOOPS, (305, 320, 411), (305, 320, 683), strict=True):
        require(old[site]["start"] == new[site]["start"] and
                old[site]["size"] == old_size and new[site]["size"] == size, "layout", site)
    require(new["root_c"]["start"] + new["root_c"]["size"] - new["root_a"]["start"] == 1323,
            "extension extent")
    return {"stock": {}, "v9": {}, "ra": old, "band": new}


def source_images():
    images = {}
    for label in LABELS:
        raw = SOURCES[label].read_bytes()
        require(native.sha(raw) == IMAGES[label], "input identity", label)
        images[label] = raw
    return images


def recorded_windows(prior):
    manifest = prior["proof"]
    require(manifest["calls_sha256"] == native.sha_file(CALLS) and
            manifest["roots_sha256"] == native.sha_file(INPUTS), "capture file changed")
    windows = parent.captured_windows(CALLS, INPUTS)
    for ((info, calls), (label, events)), archived in zip(windows, manifest["windows"], strict=True):
        require(archived["call_window"] == info and archived["root_window"] == label and
                archived["proof"]["input_output_sha256"] == parent.fingerprint(calls) and
                archived["separate_root_capture"]["captured_sha256"] == parent.fingerprint(events),
                "different captured window", info["first"])
    return windows


def path_counts(items, events, prefix):
    """Count actual opportunities, including mixed B/C paths, by original invocation."""
    groups = native.make_groups(items, prefix)
    visits = {k: {s: Counter() for s in "abc"} for k in groups}
    classes = {k: Counter() for k in groups}
    cursor = 0
    for item in items:
        route = item["route"]
        sites = {"a": "a", "bc": "bc", "other": ""}[route]
        kinds = []
        for site in sites:
            require(cursor < len(events), "short root stream")
            root = events[cursor]
            cursor += 1
            require(root["site"] == site and root["tick"] == item["tick"], "root assignment")
            kinds.append(classification(root["n"]))
        for group in (prefix + "_all", prefix + "_" + route):
            for site, field in zip(sites, kinds, strict=True):
                visits[group][site][field] += 1
            classes[group]["/".join(kinds) or "no_root"] += 1
    require(cursor == len(events), "unclaimed roots")
    return {k: {"calls": dict(classes[k]), "visits": {s: dict(v) for s, v in visits[k].items()}}
            for k in groups}


def cohorts(images, cohort, prior):
    groups, hits, proofs = {}, {}, {}

    def one(key, calls, old, capture=None):
        proof, events = parent.validate(images, calls)
        require(all(value == old[k] for k, value in proof.items() if k != "images"),
                "different parent outcomes", key)
        if capture is not None:
            sampled, earlier = capture
            now = parent.check_stream(events, sampled, True)
            require(earlier["agrees"] and earlier == now | {"agrees": True},
                    "different per-window root prefix", key)
        groups.update(native.make_groups(calls, key))
        hits.update(path_counts(calls, events, key))
        proofs[key] = proof

    if cohort == "legacy":
        rows = parent.legacy(images["stock"], 512, 9281)
        one("legacy", rows, prior["proof"])
        damage = parent.damage(images["band"], rows)
        require(damage == prior["proof"]["damage"]["stock"], "changed negative control")
    else:
        for ((info, rows), (_, sampled)), old in zip(recorded_windows(prior), prior["proof"]["windows"],
                                                     strict=True):
            one(f'tick{info["first"]}', rows, old["proof"], (sampled, old["separate_root_capture"]))
    data = native.corpus(groups, TARGET)
    require(native.sha(data.payload) == prior["payload_sha256"] and
            native.sha(data.outputs) == prior["outputs_sha256"] and
            data.names == tuple(prior["groups"]) and
            [list(r) for r in data.summaries] == prior["summary"] and
            native.unpack(data.payload, data.names) == data, "prior timed input or order changed")
    return data, hits, proofs


def prepare(dest, cohort):
    dest.mkdir(mode=0o700, parents=True, exist_ok=False)
    prior = registered(cohort)
    images, details = source_images(), layouts()
    data, hits, replays = cohorts(images, cohort, prior)
    (dest / "corpus.bin").write_bytes(data.payload)
    fixtures = {}
    for label in LABELS:
        extra = piecewise_native.extra(images[label], label, details[label])
        receipt = native.compile_fixture(dest / label, SOURCES[label], extra)
        require(receipt["image_sha256"] == IMAGES[label], "changed source during build")
        if label != "band":
            require(receipt == prior["fixtures"][label], "changed native control", label)
        fixtures[label] = receipt
        for i in range(len(ORDERS)):
            native.run_one(dest / label / "motion", data, i)
    setup = binding() | {"cohort": cohort, "prior": native.sha_file(archive(cohort)),
                         "groups": list(data.names), "checks": [list(r) for r in data.summaries],
                         "payload": native.sha(data.payload), "outputs": native.sha(data.outputs),
                         "fixtures": fixtures, "replays": replays, "opportunities": hits,
                         "runner_source": native.sha_file(native.NATIVE)}
    validate(setup)
    native.write_new(dest / "setup.json", setup)
    return setup


def validate(setup):
    cohort = setup["cohort"]
    prior = registered(cohort)
    require(all(setup[k] == v for k, v in binding().items()) and
            setup["prior"] == native.sha_file(archive(cohort)) and
            setup["runner_source"] == native.sha_file(native.NATIVE), "registration changed")
    require(setup["payload"] == prior["payload_sha256"] and setup["outputs"] == prior["outputs_sha256"]
            and setup["groups"] == prior["groups"] and setup["checks"] == prior["summary"],
            "different parent corpus")
    fixtures = setup["fixtures"]
    require({k: d["image_sha256"] for k, d in fixtures.items()} == IMAGES and
            len({d["runner_sha256"] for d in fixtures.values()}) == 1 and
            all(fixtures[k] == prior["fixtures"][k] for k in LABELS[:-1]), "different controls")
    require(all(sum(setup["opportunities"][k]["calls"].values()) == n
                for k, n in prior["input_counts"].items()), "missing path count")
    previous = ({"legacy": prior["proof"]} if cohort == "legacy" else
                {f'tick{w["call_window"]["first"]}': w["proof"] for w in prior["proof"]["windows"]})
    require(set(previous) == set(setup["replays"]), "missing detailed replay")
    for key, proof in setup["replays"].items():
        old = previous[key]
        require(proof["detailed"] and proof["images"] == list(LABELS) and
                all(proof[field] == old[field] for field in
                    ("calls", "input_output_sha256", "routes", "roots", "ordered_roots_sha256",
                     "db", "first_reads", "events_per_image")), "different observation", key)
        visits = setup["opportunities"][key + "_all"]["visits"]
        for site in "abc":
            require(sum(visits[site].values()) == proof["roots"].get(site, 0),
                    "unaccounted visits", key, site)


def measure(dest):
    setup = json.loads((dest / "setup.json").read_bytes())
    validate(setup)
    data = native.unpack((dest / "corpus.bin").read_bytes(), setup["groups"])
    require(native.sha(data.payload) == setup["payload"] and native.sha(data.outputs) == setup["outputs"]
            and [list(r) for r in data.summaries] == setup["checks"], "corpus changed")
    for label, fixture in setup["fixtures"].items():
        require(native.sha_file(dest / label / "motion") == fixture["binary_sha256"],
                "fixture changed", label)
    os.sched_setaffinity(0, {CPU})
    require(os.sched_getaffinity(0) == {CPU}, "CPU affinity")
    started = {"cpu": CPU, "setup": native.sha_file(dest / "setup.json")}
    native.write_new(dest / "started.json", started)
    with (dest / "raw.jsonl").open("x") as out:
        for i, order in enumerate(ORDERS):
            for j, label in enumerate(order):
                values = native.run_one(dest / label / "motion", data, i, measured=True)
                row = {"round": i, "position": j, "image": label, "groups": values}
                out.write(json.dumps(row, sort_keys=True) + "\n")
                out.flush()


def summarize(receipt):
    setup = receipt["setup"]
    validate(setup)
    serial = (json.dumps(setup, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()
    require(receipt["started"] == {"cpu": CPU, "setup": hashlib.sha256(serial).hexdigest()},
            "start differs from setup")
    groups = setup["groups"]
    values = {k: {v: [] for v in LABELS} for k in groups}
    require(len(receipt["records"]) == len(ORDERS)*len(LABELS), "incomplete process series")
    for index, row in enumerate(receipt["records"]):
        turn, position = divmod(index, len(LABELS))
        label = ORDERS[turn][position]
        require((row["round"], row["position"], row["image"]) == (turn, position, label)
                and set(row["groups"]) == set(groups), "process order")
        for g, name in enumerate(groups):
            x = row["groups"][name]
            slot = (g - 3 * (turn // 2)) % len(groups)
            if turn % 2:
                slot = len(groups) - 1 - slot
            require(x["turn"] == slot and [x["calls"], x["check"]] == setup["checks"][g] and
                    type(x["ns"]) is int and x["ns"] > 0, "measurement mismatch", index, name)
            values[name][label].append(x["ns"] / x["calls"])
    result = {}
    for name, series in values.items():
        refs = {}
        for label in LABELS[:-1]:
            pct = [(b/r - 1)*100 for b, r in zip(series["band"], series[label], strict=True)]
            center = median(pct)
            refs[label] = {"faster": sum(x < 0 for x in pct), "slower": sum(x > 0 for x in pct),
                           "median_pct": round(center, 5), "min_pct": round(min(pct), 5),
                           "max_pct": round(max(pct), 5),
                           "clear": "faster" if max(pct) < 0 and center <= -1 else
                                    "slower" if min(pct) > 0 and center >= 1 else "mixed"}
        result[name] = {"ns": {k: round(median(v), 5) for k, v in series.items()},
                        "tail": {k: round(max(v), 5) for k, v in series.items()}, "band": refs}
    return result


def report(dest):
    result = {"setup": json.loads((dest / "setup.json").read_bytes()),
              "started": json.loads((dest / "started.json").read_bytes()),
              "records": [json.loads(s) for s in (dest / "raw.jsonl").read_text().splitlines()]}
    result["result"] = summarize(result)
    native.write_new(dest / "receipt.json", result)
    return result["result"]


def verify(receipt):
    data = json.loads(receipt.read_bytes())
    require(summarize(data) == data["result"], "archived summary mismatch")
    return data


def main():
    cli = ArgumentParser(description=__doc__)
    actions = cli.add_subparsers(dest="mode", required=True)
    pre = actions.add_parser("prepare")
    pre.add_argument("cohort", choices=("live", "legacy"))
    pre.add_argument("path", type=Path)
    pre.add_argument("--receipt", type=Path)
    for verb in ("measure", "report", "verify"):
        actions.add_parser(verb).add_argument("path", type=Path)
    args = cli.parse_args()
    if args.mode == "prepare":
        setup = prepare(args.path, args.cohort)
        if args.receipt:
            require(setup == verify(args.receipt)["setup"], "different reconstructed fixture")
        out = setup["opportunities"]
    elif args.mode == "measure":
        measure(args.path)
        return
    elif args.mode == "report":
        out = report(args.path)
    else:
        out = verify(args.path)["result"]
    print(json.dumps(out, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
