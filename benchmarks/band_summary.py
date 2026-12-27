"""Read archived native Motion comparisons, preserving each trial's controls and tests."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
from statistics import median

from verification.root_flow import LOOPS, require
from . import band_motion, band_quartic_bench, band_roots, motion_parent, signed_all
from .band_adjusted_bench import ADJUSTED
from .band_cubic_bench import CUBIC
from .band_exact3_bench import EXACT3
from .band_fallthrough_bench import FLOW
from .band_first_bench import FIRST


HERE = Path(__file__).resolve().parent
MATRICES = {v.label: v for v in (FLOW, FIRST, ADJUSTED, CUBIC, EXACT3)}
COHORTS = ("live", "legacy", "roots")
CONTROLS = ("stock", "v9", "ra")
INPUT_KEYS = ("size", "repeats", "values", "answers", "checksum", "excluded")
# SHA-256 over the three binary receipt digests in COHORTS order. Later trials
# bind their setup, but not their elapsed times, to their own registration.
RECEIPTS = {
    "ra": "4f8dbdd56934b3851455e732c911caf75eb3dda93f5445391096a6a7742e473a",
    "band": "24b1576a73e111c0204600a19f90e3108911548628639859793ea40a1d5e4772",
    "direct": "d17d08c55fa573389f908d02978ae5888e2870cb30b796a0b0e3c61913a641d9",
    "flow": "e4b7e7905c48e81f1409a304f15f3350a1001ad2bc43f9056ed842a567ad4b01",
    "first": "cb8200010cea4183971c6fd5798d0f8d5e033a02d8be2c1631364897954d841d",
    "adjusted": "0806d0959208b58c56884121d86bac1653fd8b26290ffcd431ce4255570ebb3c",
    "cubic": "93b5627e0bad6992bdafff9bfc80f65db16b960fe0c6635fab613c7e4d90c7f1",
    "exact3": "aecc34f17033e40104cbab7ded2a088d2a1291dcb52e72813a634e790a5adf08",
}
NAMES = tuple(RECEIPTS)
LAST = NAMES[-1]


def source(name, cohort):
    if name == "ra":
        return HERE / "signed_all_widths.json" if cohort == "roots" else band_motion.archive(cohort)
    if name == "band":
        return band_quartic_bench.BASES[cohort]
    stem = "direct4" if name == "direct" else name
    return HERE / f"band_{stem}_{cohort}.json"


def original(name, cohort, path, data):
    """Use each registration's reader before any secondary comparison."""
    if name in ("ra", "band"):
        if cohort == "roots":
            rows = (signed_all.width_summary if name == "ra" else band_roots.summary)(data)
            return {g: {r: p for (c, r), p in pairs.items() if c == name}
                    for g, (_, pairs) in rows.items()}
        rows = (motion_parent.verify_receipt(path) if name == "ra" else
                band_motion.verify(path)["result"])
        return {g: row[name] for g, row in rows.items()}
    if name == "direct":
        return {g: row[name] for g, row in band_quartic_bench.summarize(data).items()}
    return {g: pairs for g, (_, pairs) in MATRICES[name].summary(data).items()}


def check_cases(before, cases):
    require(list(cases)[:len(before)] == list(before), "input sets lost or reordered")
    for group, row in before.items():
        require(all(cases[group][k] == row[k] for k in INPUT_KEYS), "different workload", group)


def pair(times, candidate, reference, roots):
    a, b = times[candidate], times[reference]
    require(len(a) == len(b) == 8, "round count")
    changes = [100 * (x/y - 1) for x, y in zip(a, b, strict=True)]
    pct = median(changes)
    wins = sum(v < 0 for v in changes)
    losses = sum(v > 0 for v in changes)
    if roots:
        limit = max(100 * (max(xs)-min(xs)) / median(xs) for xs in (a, b))
        enough = abs(pct) > limit
    else:
        limit = 1
        enough = abs(pct) >= limit
    direction = ("faster" if enough and wins == 8 else
                 "slower" if enough and losses == 8 else "mixed")
    return dict(changes=changes, pct=pct, faster=wins, slower=losses, direction=direction, limit=limit)


def check_pair(expected, observed):
    if "clear" in expected:  # First two parent campaigns rounded after classification.
        require(expected == {"median_pct": round(observed["pct"], 5),
                             "min_pct": round(min(observed["changes"]), 5),
                             "max_pct": round(max(observed["changes"]), 5),
                             "faster": observed["faster"], "slower": observed["slower"],
                             "clear": observed["direction"]}, "archived parent score")
    else:
        require(all(expected[k] == observed[k] for k in ("pct", "changes", "direction")),
                "archived score")


def read(name, cohort, inputs):
    path = source(name, cohort)
    encoded = path.read_bytes()
    data = json.loads(encoded)
    setup = data.get("manifest", data.get("setup", data))
    roots = cohort == "roots"
    expected_cohort = "captured" if (name, cohort) == ("ra", "live") else cohort
    require(setup.get("cohort", "roots") == expected_cohort and
            data.get("started", setup)["cpu"] == band_motion.CPU, "wrong cohort or CPU", path)
    archived = original(name, cohort, path, data)
    fixtures = setup.get("images", setup.get("fixtures"))
    if roots:
        cases = setup["cases"]
        check_cases(inputs.get("cases", {}), cases)
        inputs["cases"] = cases
        work = {site + "/" + k: v["size"]*v["repeats"] for k, v in cases.items() for site in LOOPS}
        # The embedded workload changes between campaigns. Bind actual code regions.
        controls = {k: (fixtures[k]["image"], fixtures[k]["regions"]) for k in CONTROLS}
    else:
        work = {g: v[0] for g, v in zip(setup["groups"], setup.get("checks", setup.get("summary")),
                                        strict=True)}
        controls = ({k: fixtures[k] for k in CONTROLS}, work, setup.get("payload", setup.get("payload_sha256")),
                    setup.get("outputs", setup.get("outputs_sha256")))
    require(controls == inputs.setdefault(cohort, controls), "different controls", name, cohort)
    require(set(work) == set(archived), "coverage mismatch")
    records = data.get("raw", data.get("records"))
    times = {g: {k: [] for k in fixtures} for g in work}
    for i, row in enumerate(records):
        label = row.get("variant", row.get("image", row.get("label")))
        require(setup["order"][i//4][i%4] == label, "round mismatch")
        for group, count in work.items():
            elapsed = row["ns"][group] if roots else row["groups"][group]["ns"]
            require(type(elapsed) is int and elapsed > 0, "duration")
            # Original root pairs use whole repetition times. Motion divides first.
            times[group][label].append(elapsed if roots else elapsed/count)
    rows = {}
    for group, seq in times.items():
        scale = work[group] if roots else 1
        stats = {k: {"ns": median(v)/scale, "tail": max(v)/scale} for k, v in seq.items()}
        refs = ("stock", "v9", "rd" if name == "ra" else "ra")
        registered = {k: pair(seq, name, k, roots) for k in refs}
        require(registered.keys() == archived[group].keys(), "reference mismatch")
        for ref, result in registered.items():
            check_pair(archived[group][ref], result)
        # Same-round Ra diagnostics are secondary, never pooled with Ra's first series.
        control = {k: pair(seq, "ra", k, roots) for k in ("stock", "v9")}
        rows[group] = dict(stats=stats, registered=registered, control=control)
    return dict(file=path.name, sha256=motion_parent.sha(encoded), groups=rows)


def collect(through=LAST):
    inputs = {}
    result = {}
    for name in NAMES[:NAMES.index(through)+1]:
        rows = {c: read(name, c, inputs) for c in COHORTS}
        digests = b"".join(bytes.fromhex(rows[c]["sha256"]) for c in COHORTS)
        require(motion_parent.sha(digests) == RECEIPTS[name], "different archived times", name)
        result[name] = rows
    return result


def display(data, mode, warnings=False, task=None):
    common = set(data["ra"]["roots"]["groups"])
    found = False
    for name, cohorts in data.items():
        for family, receipt in cohorts.items():
            rows = receipt["groups"]
            by_ref = next(iter(rows.values()))[mode]
            candidate = "ra" if mode == "control" else name
            for ref in by_ref:
                title = f"{name} {family} {candidate}/{ref}"
                pairs = {g: row[mode][ref] for g, row in rows.items()}
                if not task:
                    scopes = {"all": pairs}
                    if family == "roots" and len(pairs) > len(common):
                        scopes["common"] = {g: p for g, p in pairs.items() if g in common}
                        scopes["extra"] = {g: p for g, p in pairs.items() if g not in common}
                    for scope, part in scopes.items():
                        counts = Counter(p["direction"] for p in part.values())
                        slow = sum(p["slower"] >= 7 for p in part.values())
                        print(title, scope, len(part), "faster", counts["faster"],
                              "mixed", counts["mixed"], "slower", counts["slower"], "7+ slower", slow)
                for g, p in pairs.items():
                    if task:
                        if task != g:
                            continue
                        found = True
                    elif not (g.endswith("_all") or p["direction"] == "slower"
                              or (warnings and p["slower"] >= 7)):
                        continue
                    print(title, g, f'{p["pct"]:+.4f}% {p["faster"]}W/{p["slower"]}L', p["direction"])
    require(not task or found, "unknown task", task)


def main():
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--through", choices=RECEIPTS, default=LAST)
    cli.add_argument("--control-ra", action="store_true")
    cli.add_argument("--warnings", action="store_true")
    cli.add_argument("--task")
    cli.add_argument("--json", action="store_true")
    args = cli.parse_args()
    data = collect(args.through)
    if args.json:
        print(json.dumps(data, allow_nan=False, separators=(",", ":")))
    else:
        display(data, "control" if args.control_ra else "registered", args.warnings, args.task)


if __name__ == "__main__":
    main()
