"""Shared, immutable controls for positive-branch layout comparisons."""
from argparse import ArgumentParser
from collections import Counter
import json
import os
from pathlib import Path
from random import Random
from statistics import median

from verification import blocks, piecewise_native, tangent_faults
from verification.root_flow import LOOPS, require
from . import band_motion as common, band_roots as old
from . import band_quartic_bench as previous, compact_roots as root, motion_parent as parent
from . import piecewise_roots as trial


class Comparison:
    def __init__(self, label, expected, image, plan, proof, extra, make_extra, fields, check_fields,
                 probe=old.SeedProbe, *, base=common.IMAGES["ra"], base_proof=common.PROOFS["ra"],
                 savings=None, per_site=False):
        self.label = label
        self.labels = ("stock", "v9", "ra", label)
        self.orders = tuple(tuple(label if k == "band" else k for k in row) for row in common.ORDERS)
        self.files = {k: common.SOURCES[k] for k in self.labels[:-1]} | {label: image}
        self.images = {k: common.IMAGES[k] for k in self.labels[:-1]} | {label: expected}
        self.plan = plan
        self.proof = proof
        self.cases = extra
        self.make_extra = make_extra
        self.fields = fields
        self.check_fields = check_fields
        self.probe = probe
        self.base, self.base_proof = base, base_proof
        self.savings = savings
        self.per_site = per_site

    def counts(self, images, details, groups):
        values = sorted({n for group, _ in groups.values() for n in group} | set(tangent_faults.witnesses()))
        keys = [self.label + "/" + k for k in LOOPS] if self.per_site else [self.label]
        result = {k: {} for k in (*self.labels[:-1], *keys)}
        for site, (reg, *_) in LOOPS.items():
            probes = {k: root.Probe(images[k], site, k) for k in self.labels[:2]}
            probes["ra"] = old.SeedProbe(images["ra"], site, details["ra"][site])
            probes[self.label] = self.probe(images[self.label], site, details[self.label][site])
            rng = Random(root.SEED)
            for n in values:
                state = blocks.registers(rng)
                state[reg] = n
                state["eflags"] |= rng.getrandbits(16) & (root.roots.STATUS | 0x400)
                answers = {}
                for key, probe in probes.items():
                    out, cost = probe.check(n, key, site, state)
                    answers[key] = out, tuple(probe.faults)
                    index = key + "/" + site if self.per_site and key == self.label else key
                    require(result[index].setdefault(n, cost) == cost, "site-dependent control cost", key)
                require(all(out == answers["stock"] for out in answers.values()), "register difference", site)
        for key in keys:
            if self.savings is None:
                require(result["ra"] == result[key], "division width or count changed")
            else:
                require(all(result[key][n][i] <= result["ra"][n][i]
                            for n in values for i in (0, 1)), "more divisions")
        return result, len(values)

    def roots(self, folder, images, details):
        groups, history = old.batches(images["stock"])
        groups.update(self.make_extra())
        costs, inputs = self.counts(images, details, groups)
        src, cases = root.table(groups, costs)
        for name, row in cases.items():
            if self.per_site:
                counts = row["divisions"]
                counts[self.label] = {site: counts.pop(self.label + "/" + site) for site in LOOPS}
            self.fields(row, groups[name][0])
        fixtures = {k: root.assemble(folder/k, k, images[k], src) for k in self.labels[:2]}
        for k in self.labels[2:]:
            fixtures[k] = piecewise_native.fixture(folder, k, self.files[k], images[k], details[k])
        meta = {"images": fixtures, "cases": cases, "history": history, "inputs_per_site": inputs}
        for k in self.labels:
            root.launch(folder, meta, k, 255)
        return meta

    def calls(self, folder, cohort, images, details):
        before = previous.controls(cohort)
        if cohort == "legacy":
            items = parent.proof.legacy(images["stock"], 512, 9281)
            evidence, _ = parent.proof.validate(images, items)
            require(parent.proof.damage(images[self.label], items) == dict(a=5, b=19, c=1), "negative control")
            groups = parent.make_groups(items, "legacy")
            replays = {"legacy": evidence}
        else:
            groups, result = parent.real_groups(images, common.CALLS, common.INPUTS)
            replays = {}
            for row, prior in zip(result["windows"], common.registered("live")["proof"]["windows"], strict=True):
                require(all(row[k] == prior[k] for k in ("call_window", "root_window", "separate_root_capture"))
                        and row["separate_root_capture"]["agrees"], "different root prefix")
                replays[f'tick{row["call_window"]["first"]}'] = row["proof"]
        data = parent.corpus(groups, common.TARGET)
        require(parent.sha(data.payload) == before["payload"], "different native inputs")
        (folder / "corpus.bin").write_bytes(data.payload)
        fixtures = {}
        for k in self.labels:
            extra = piecewise_native.extra(images[k], k, details[k])
            fixtures[k] = parent.compile_fixture(folder/k, self.files[k], extra)
            for i in range(len(self.orders)):
                parent.run_one(folder/k/"motion", data, i)
        return {"images": fixtures, "replays": replays, "groups": list(data.names),
                "payload": parent.sha(data.payload), "outputs": parent.sha(data.outputs),
                "checks": [list(t) for t in data.summaries], "runner_source": parent.sha_file(parent.NATIVE)}

    def binding(self, cohort):
        return {"cohort": cohort, "plan": parent.sha_file(self.plan), "proof": parent.sha_file(self.proof),
                "previous": parent.sha_file(previous.BASES[cohort]), "order": [list(r) for r in self.orders],
                "cpu": common.CPU}

    def validate(self, data):
        family = data["cohort"]
        require(all(data[k] == v for k, v in self.binding(family).items()), "registration changed")
        before = previous.controls(family)
        fixtures = data["images"]
        if family != "roots":
            require(all(fixtures[k] == before["fixtures"][k] for k in self.labels[:-1])
                    and {k: r["image_sha256"] for k, r in fixtures.items()} == self.images
                    and len({v["runner_sha256"] for v in fixtures.values()}) == 1, "different native control")
            require(all(data[k] == before[k] for k in ("payload", "outputs", "checks", "groups", "runner_source"))
                    and data["runner_source"] == parent.sha_file(parent.NATIVE), "changed calls")
            require(data["replays"] == {k: v | {"images": list(self.labels)} for k, v in before["replays"].items()},
                    "changed parent outcome")
            return dict(zip(data["groups"], (t[0] for t in data["checks"]), strict=True))
        require(all(fixtures[k]["regions"] == before["images"][k]["regions"] for k in self.labels[:-1])
                and {k: r["image"] for k, r in fixtures.items()} == self.images
                and len({v["runner"] for v in fixtures.values()}) == 1, "different root control")
        require(data["history"] == before["history"] and
                tuple(data["cases"]) == tuple(before["cases"]) + self.cases, "root cases")
        work = {}
        for name, row in data["cases"].items():
            for site in (tuple(LOOPS) if self.per_site else (None,)):
                costs = row["divisions"][self.label]
                if self.per_site:
                    costs = costs[site]
                    saved = self.savings(row, site)
                else:
                    saved = (0, 0) if self.savings is None else self.savings(row)
                expected = [n-d for n, d in zip(row["divisions"]["ra"], saved, strict=True)]
                require(min(saved) >= 0 and expected == costs, "changed divisions", site)
            if name in before["cases"]:
                old_row = before["cases"][name]
                require(all(row[k] == old_row[k] for k in ("size", "repeats", "values", "answers",
                                                            "checksum", "excluded")), "modified prior inputs")
            else:
                self.check_fields(name, row)
                require(row["repeats"] == (common.TARGET+row["size"]-1)//row["size"] and not row["excluded"],
                        "changed new inputs", name)
            for site in LOOPS:
                work[site+"/"+name] = row["size"]*row["repeats"]
        require(len(work) == 3*(len(before["cases"])+len(self.cases)), "missing task")
        return work

    def prepare(self, folder, cohort):
        folder.mkdir(mode=0o700, parents=True)
        images = {k: path.read_bytes() for k, path in self.files.items()}
        info = json.loads(self.proof.read_bytes())
        require({k: parent.sha(v) for k, v in images.items()} == self.images and info["candidate"] == self.images[self.label]
                and info["parent"] == self.base and
                info["parent_proof"] == parent.sha_file(self.base_proof), "input binding")
        details = common.layouts() | {self.label: info["layout"]["roots"]}
        trial_data = self.roots(folder, images, details) if cohort == "roots" else self.calls(folder, cohort, images, details)
        data = self.binding(cohort) | trial_data
        self.validate(data)
        previous.save(folder/"inputs.json", data)
        return data

    def measure(self, folder):
        data = json.loads((folder/"inputs.json").read_bytes())
        self.validate(data)
        full = data["cohort"] != "roots"
        if full:
            payload = parent.unpack((folder/"corpus.bin").read_bytes(), data["groups"])
            require(parent.sha(payload.payload) == data["payload"] and
                    parent.sha(payload.outputs) == data["outputs"], "changed corpus")
        for k, row in data["images"].items():
            path, field = ("motion", "binary_sha256") if full else ("fixture", "executable")
            require(parent.sha_file(folder/k/path) == row[field], "different binary")
        os.sched_setaffinity(0, {common.CPU})
        require(os.sched_getaffinity(0) == {common.CPU}, "affinity")
        previous.save(folder/"started.json", {"inputs": parent.sha_file(folder/"inputs.json"), "cpu": common.CPU})
        with (folder/"runs.jsonl").open("x") as f:
            for i, order in enumerate(self.orders):
                for k in order:
                    item = {"index": i, "label": k}
                    if full:
                        item["groups"] = parent.run_one(folder/k/"motion", payload, i, measured=True)
                    else:
                        item["ns"] = root.launch(folder, data, k, i)
                    f.write(json.dumps(item, separators=(",", ":"))+"\n")
                    f.flush()

    def summary(self, receipt):
        setup = receipt["setup"]
        work = self.validate(setup)
        serial = (json.dumps(setup, separators=(",", ":")) + "\n").encode()
        require(receipt["started"] == {"inputs": parent.sha(serial), "cpu": common.CPU}, "changed start")
        records = receipt["records"]
        if setup["cohort"] == "roots":
            stats = trial.observations({"records": records}, work, self.labels, self.orders,
                                       [(self.label, k) for k in self.labels[:-1]])
            return {name: (times, {k: pair for (_, k), pair in comparisons.items()})
                    for name, (times, comparisons) in stats.items()}
        require(len(records) == 32, "wrong process count")
        ns = {key: {k: [] for k in self.labels} for key in work}
        for t, row in enumerate(records):
            i, j = divmod(t, 4)
            label = self.orders[i][j]
            require(row["index"] == i and row["label"] == label and set(row["groups"]) == set(work),
                    "unexpected process or group")
            for at, key in enumerate(work):
                item = row["groups"][key]
                turn = (at-i//2*3) % len(work)
                if i % 2:
                    turn = len(work)-1-turn
                require(item["turn"] == turn and [item["calls"], item["check"]] == setup["checks"][at] and
                        type(item["ns"]) is int and item["ns"] > 0, "different work")
                ns[key][label].append(item["ns"]/work[key])
        result = {}
        for name, values in ns.items():
            pairs = {}
            for label in self.labels[:-1]:
                changes = [100*(a/b-1) for a, b in zip(values[self.label], values[label], strict=True)]
                pct = median(changes)
                pairs[label] = {"pct": pct, "changes": changes,
                                "direction": "faster" if max(changes)<0 and pct <= -1 else
                                             "slower" if min(changes)>0 and pct >= 1 else "mixed"}
            result[name] = ({k: {"ns": median(v), "tail": max(v)} for k, v in values.items()}, pairs)
        return result

    def report(self, data):
        rows = self.summary(data)
        for label in self.labels[:-1]:
            print(label, dict(sorted(Counter(x[label]["direction"] for _, x in rows.values()).items())))
        for name, (times, pairs) in rows.items():
            print(name, *(f'{times[k]["ns"]:.3f}' for k in self.labels),
                  *(f'{v["pct"]:+.3f}% ({sum(d < 0 for d in v["changes"])}/8)' for v in pairs.values()),
                  "warnings", [k for k, v in pairs.items() if sum(d>0 for d in v["changes"]) >= 7])

    def main(self):
        cli = ArgumentParser(description=__doc__)
        commands = cli.add_subparsers(required=True, dest="action")
        pre = commands.add_parser("prepare")
        pre.add_argument("cohort", choices=previous.COHORTS)
        pre.add_argument("path", type=Path)
        pre.add_argument("--receipt", type=Path)
        for verb in ("measure", "report", "verify"):
            commands.add_parser(verb).add_argument("path", type=Path)
        args = cli.parse_args()
        path = args.path.resolve()
        if args.action == "prepare":
            setup = self.prepare(path, args.cohort)
            if args.receipt:
                receipt = json.loads(args.receipt.read_bytes())
                self.summary(receipt)
                require(receipt["setup"] == setup, "reconstructed trial differs")
            print(args.cohort, len(self.validate(setup)), parent.sha_file(path/"inputs.json"))
        elif args.action == "measure":
            self.measure(path)
        elif args.action == "verify":
            self.report(json.loads(path.read_bytes()))
        else:
            receipt = {"setup": json.loads((path/"inputs.json").read_bytes()),
                       "started": json.loads((path/"started.json").read_bytes()),
                       "records": [json.loads(s) for s in (path/"runs.jsonl").read_text().splitlines()]}
            self.report(receipt)
            previous.save(path/"receipt.json", receipt)
