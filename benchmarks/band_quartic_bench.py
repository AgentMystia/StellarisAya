"""Hold prior Motion and root inputs fixed, replacing the Band arm with direct."""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter
import json
import os
from pathlib import Path
from random import Random
from statistics import median

from verification import blocks, piecewise_native, split_roots, tangent_faults
from verification.root_flow import LOOPS, require
from . import band_motion as previous, band_roots as old_roots
from . import band_quartic as candidate, band_quartic_check as check
from . import compact_roots as roots, motion_parent as motion, piecewise_roots as trial


HERE = Path(__file__).resolve().parent
PLAN = HERE / "band_quartic_plan.zh-CN.md"
PROOF = HERE / "band_quartic_proof.json"
COHORTS = ("live", "legacy", "roots")
SOURCES = {k: previous.SOURCES[k] for k in previous.LABELS[:-1]}
SOURCES["direct"] = previous.BUILD / "aya-mutation-proof/quartic-direct-1/stellaris"
LABELS = tuple(SOURCES)
ORDERS = tuple(tuple("direct" if role == "band" else role for role in row) for row in previous.ORDERS)
IMAGES = {k: previous.IMAGES[k] for k in LABELS[:-1]} | {"direct": candidate.EXPECTED}
BASES = {k: HERE / f"band_motion_{k}.json" for k in COHORTS[:-1]} | {"roots": HERE / "band_roots.json"}
PAIRS = tuple(("direct", k) for k in LABELS[:-1])


def binding(cohort):
    return {"cohort": cohort, "plan": motion.sha_file(PLAN), "proof": motion.sha_file(PROOF),
            "baseline": motion.sha_file(BASES[cohort]), "order": [list(row) for row in ORDERS],
            "cpu": previous.CPU}


def controls(cohort):
    path = BASES[cohort]
    if cohort == "roots":
        data = json.loads(path.read_bytes())
        old_roots.summary(data)
        return data
    return previous.verify(path)["setup"]


def prepare_calls(folder, cohort, images, layouts):
    if cohort == "legacy":
        records = motion.proof.legacy(images["stock"], 512, 9281)
        proof, _ = motion.proof.validate(images, records)
        require(motion.proof.damage(images["direct"], records) == dict(a=5, b=19, c=1),
                "parent negative control")
        replays = {"legacy": proof}
        groups = motion.make_groups(records, "legacy")
    else:
        groups, evidence = motion.real_groups(images, previous.CALLS, previous.INPUTS)
        replays = {}
        old = previous.registered(cohort)["proof"]
        for row, last in zip(evidence["windows"], old["windows"], strict=True):
            require(all(row[k] == last[k] for k in ("call_window", "root_window", "separate_root_capture"))
                    and row["separate_root_capture"]["agrees"], "different correlated roots")
            replays[f'tick{row["call_window"]["first"]}'] = row["proof"]
    data = motion.corpus(groups, previous.TARGET)
    require(data == motion.unpack(data.payload, data.names), "invalid parent payload")
    (folder / "corpus.bin").write_bytes(data.payload)
    fixtures = {}
    for key in LABELS:
        additions = piecewise_native.extra(images[key], key, layouts[key])
        fixtures[key] = motion.compile_fixture(folder/key, SOURCES[key], additions)
        for i in range(len(ORDERS)):
            motion.run_one(folder/key/"motion", data, i)
    return {"images": fixtures, "replays": replays, "groups": list(data.names),
            "checks": [list(t) for t in data.summaries], "payload": motion.sha(data.payload),
            "outputs": motion.sha(data.outputs), "runner_source": motion.sha_file(motion.NATIVE)}


def count_roots(images, layouts, groups):
    values = sorted({n for seq, _ in groups.values() for n in seq} | set(tangent_faults.witnesses()))
    measured = {s: {} for s in LOOPS}
    for site, (operand, *_) in LOOPS.items():
        probes = {k: roots.Probe(images[k], site, k) for k in LABELS[:2]}
        probes["ra"] = old_roots.SeedProbe(images["ra"], site, layouts["ra"][site])
        direct = split_roots.Probe(images["direct"], site, layouts["direct"][site])
        rng = Random(roots.SEED)
        for n in values:
            state = blocks.registers(rng)
            state[operand] = n
            state["eflags"] |= rng.getrandbits(16) & (roots.roots.STATUS | 0x400)
            got = tuple(direct.run(state).items())
            for key, vm in probes.items():
                result, _ = vm.check(n, key, site, state)
                require(result == got and vm.faults == direct.faults, "register difference", site, key)
            cost = (direct.counts["cached"] + direct.counts["narrow"],
                    direct.iterations + direct.counts["wide"])
            require(cost == check.Arithmetic.divisions(site, n), "incorrect division count", site)
            measured[site][n] = cost
    return measured, roots.digest(roots.packed(values))


def prepare_roots(folder, images, layouts):
    groups, history = old_roots.batches(images["stock"])
    counts, digest = count_roots(images, layouts, groups)
    source, cases = roots.table(groups, counts)
    fixtures = {k: roots.assemble(folder / k, k, images[k], source) for k in LABELS[:2]}
    for k in LABELS[2:]:
        fixtures[k] = piecewise_native.fixture(folder, k, SOURCES[k], images[k], layouts[k])
    meta = {"images": fixtures, "cases": cases, "history": history, "sample_sha256": digest}
    for name in LABELS:
        roots.launch(folder, meta, name, 255)
    return meta


def validate(setup):
    cohort = setup["cohort"]
    require(all(setup[k] == v for k, v in binding(cohort).items()), "registration changed")
    before = controls(cohort)
    now = setup["images"]
    fields = ("image", "runner") if cohort == "roots" else ("image_sha256", "runner_sha256")
    prior = before["images" if cohort == "roots" else "fixtures"]
    require({k: v[fields[0]] for k, v in now.items()} == IMAGES and
            all(now[k] == prior[k] for k in LABELS[:-1]) and len({v[fields[1]] for v in now.values()}) == 1,
            "controls or clock changed")
    if cohort != "roots":
        require(all(setup[k] == before[k] for k in ("payload", "outputs", "checks", "groups", "runner_source"))
                and setup["runner_source"] == motion.sha_file(motion.NATIVE), "different parent tasks")
        requested = {k: v | {"images": list(LABELS)} for k, v in before["replays"].items()}
        require(requested == setup["replays"], "different parent trace")
        return {k: n for k, (n, _) in zip(setup["groups"], setup["checks"], strict=True)}
    require(list(setup["cases"]) == list(before["cases"]) and setup["history"] == before["history"]
            and setup["sample_sha256"] == before["audit"]["sample_sha256"], "different root inputs")
    work = {}
    for name, row in setup["cases"].items():
        control = before["cases"][name]
        require(all(v == control[k] for k, v in row.items() if k != "divisions"), "different work", name)
        for site in LOOPS:
            n = control["paths"].get("unchanged", 0)
            if n == 0:
                require(row["divisions"][site] == [0, 0], "high-word-two division")
            if n == row["size"]:
                require(row["divisions"][site] == control["divisions"]["ra"][site],
                        "unrelated division change")
            work[site+"/"+name] = row["size"] * row["repeats"]
    return work


def save(path, value):
    # Preserve task order for the existing freestanding C consumer.
    with path.open("x") as f:
        json.dump(value, f, separators=(",", ":"))
        f.write("\n")


def prepare(folder, cohort):
    folder.mkdir(mode=0o700, parents=True)
    images = {k: p.read_bytes() for k, p in SOURCES.items()}
    require({k: motion.sha(v) for k, v in images.items()} == IMAGES, "bound file changed")
    proof = json.loads(PROOF.read_bytes())
    require(proof["candidate"] == candidate.EXPECTED and proof["parent"] == IMAGES["ra"]
            and proof["parent_proof"] == motion.sha_file(previous.PROOFS["ra"]), "direct proof")
    base = previous.layouts()
    layouts = {k: base[k] for k in LABELS[:-1]} | {"direct": proof["layout"]["roots"]}
    outputs = (prepare_roots(folder, images, layouts) if cohort == "roots"
               else prepare_calls(folder, cohort, images, layouts))
    setup = binding(cohort) | outputs
    validate(setup)
    save(folder/"inputs.json", setup)
    return setup


def measure(folder):
    setup = json.loads((folder/"inputs.json").read_bytes())
    validate(setup)
    parent = setup["cohort"] != "roots"
    if parent:
        data = motion.unpack((folder/"corpus.bin").read_bytes(), setup["groups"])
        require(motion.sha(data.payload) == setup["payload"] and motion.sha(data.outputs) == setup["outputs"],
                "changed corpus")
    for name, row in setup["images"].items():
        program, key = ("motion", "binary_sha256") if parent else ("fixture", "executable")
        require(motion.sha_file(folder/name/program) == row[key], "changed fixture")
    os.sched_setaffinity(0, {previous.CPU})
    require(os.sched_getaffinity(0) == {previous.CPU}, "affinity")
    save(folder / "started.json", {"inputs": motion.sha_file(folder/"inputs.json"), "cpu": previous.CPU})
    with (folder / "runs.jsonl").open("x") as f:
        for i, order in enumerate(ORDERS):
            for label in order:
                row = {"index": i, "label": label}
                if parent:
                    row["groups"] = motion.run_one(folder/label/"motion", data, i, measured=True)
                else:
                    row["ns"] = roots.launch(folder, setup, label, i)
                f.write(json.dumps(row, separators=(",", ":")) + "\n")
                f.flush()


def summarize(receipt):
    setup, records = receipt["setup"], receipt["records"]
    work = validate(setup)
    serial = (json.dumps(setup, separators=(",", ":"))+"\n").encode()
    require(receipt["started"] == {"inputs": motion.sha(serial), "cpu": previous.CPU},
            "different start")
    if setup["cohort"] == "roots":
        stats = trial.observations({"records": records}, work, LABELS, ORDERS, PAIRS)
        return {k: {"stats": info, "direct": {ref: v for (_, ref), v in delta.items()}}
                for k, (info, delta) in stats.items()}
    require(len(records) == 32, "incomplete sequence")
    values = {k: {v: [] for v in LABELS} for k in work}
    for t, row in enumerate(records):
        i, pos = divmod(t, 4)
        label = ORDERS[i][pos]
        require(row["index"] == i and row["label"] == label and set(row["groups"]) == set(work),
                "different process order")
        for j, name in enumerate(work):
            result = row["groups"][name]
            turn = (j - i//2*3) % len(work)
            if i % 2:
                turn = len(work)-1-turn
            require([result["calls"], result["check"]] == setup["checks"][j] and result["turn"] == turn
                    and type(result["ns"]) is int and result["ns"] > 0, "different grouped work")
            values[name][label].append(result["ns"]/work[name])
    results = {}
    for name, obs in values.items():
        comparisons = {}
        for k in LABELS[:-1]:
            delta = [100*(v/r-1) for v, r in zip(obs["direct"], obs[k], strict=True)]
            pct = median(delta)
            comparisons[k] = {"changes": delta, "pct": pct,
                              "direction": "faster" if max(delta) < 0 and pct <= -1 else
                                           "slower" if min(delta) > 0 and pct >= 1 else "mixed"}
        results[name] = {"stats": {k: {"ns": median(v), "tail": max(v)} for k, v in obs.items()},
                         "direct": comparisons}
    return results


def report(data):
    rows = summarize(data)
    for label in LABELS[:-1]:
        count = Counter(t["direct"][label]["direction"] for t in rows.values())
        print(label, dict(sorted(count.items())))
    for name, row in rows.items():
        pairs = row["direct"]
        bad = {k: sum(v > 0 for v in vals["changes"]) for k, vals in pairs.items()}
        good = {k: sum(v < 0 for v in vals["changes"]) for k, vals in pairs.items()}
        print(name, *(f'{row["stats"][k]["ns"]:.3f}' for k in LABELS),
              *(f'{pairs[k]["pct"]:+.3f}% ({good[k]}/8)' for k in LABELS[:-1]),
              "warnings", [k for k, v in bad.items() if v >= 7])


def main():
    cli = ArgumentParser(description=__doc__)
    actions = cli.add_subparsers(required=True, dest="stage")
    pre = actions.add_parser("prepare")
    pre.add_argument("cohort", choices=COHORTS)
    pre.add_argument("path", type=Path)
    pre.add_argument("--receipt", type=Path)
    for verb in ("measure", "report", "verify"):
        actions.add_parser(verb).add_argument("path", type=Path)
    args = cli.parse_args()
    path = args.path.resolve()
    if args.stage == "prepare":
        setup = prepare(path, args.cohort)
        if args.receipt:
            record = json.loads(args.receipt.read_bytes())
            summarize(record)
            require(setup == record["setup"], "changed reconstructed setup")
        print(args.cohort, len(validate(setup)), motion.sha_file(path/"inputs.json"))
    elif args.stage == "measure":
        measure(path)
    elif args.stage == "report":
        record = {"setup": json.loads((path/"inputs.json").read_bytes()),
                  "started": json.loads((path/"started.json").read_bytes()),
                  "records": [json.loads(s) for s in (path/"runs.jsonl").read_text().splitlines()]}
        report(record)
        save(path/"receipt.json", record)
    else:
        report(json.loads(path.read_bytes()))


if __name__ == "__main__":
    main()
