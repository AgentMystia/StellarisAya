"""Exhaust short-circuit prefixes for two synthetic event conditions.

Each input bit is the already computed answer to an external Boolean
condition. The game executes real constant leaves, logical parents, flag
operations and random draws in an isolated CPU guest. This neither queries
the platform nor executes any particular DLC's scripts.
"""
import argparse
import json
from pathlib import Path

from benchmarks.snapshots import digest, indexed
from patcher import ORIGINAL, RESEARCH
from . import decision_effects as effects, decision_effects_paths as paths
from . import random_contract as rng, random_event_fixture as sim


def classes(n, neutral):
    """A prefix ends at the first decisive child, or after n neutral ones."""
    for stop in range(n + 1):
        prefix = (neutral,) * stop
        if stop < n:
            prefix += (not neutral,)
        yield prefix, 1 << (n - len(prefix))


def exercise(guest, n):
    root = guest.options[0] + 0x160 + 0x78
    original = bytes(guest.uc.mem_read(root, 16))
    old = [guest.get(guest.get(root) + i*8) for i in range(guest.get(root + 12, 4))]
    gates = [guest.node(sim.ALWAYS, f"bit{i}") for i in range(n)]
    group = guest.node(sim.AND, "gate")
    guest.vector(group + 0x78, gates)
    guest.vector(root, [group, *old])
    extended = bytes(guest.uc.mem_read(root, 16))
    guest.saved = guest.cursor
    records = []
    for name, kind, neutral in (("and", sim.AND, True), ("or", sim.OR, False)):
        guest.write(group, sim.q(sim.BASE + kind))
        for prefix, multiplicity in classes(n, neutral):
            allowed = prefix[-1]
            visited = [(f"bit{i}", int(v)) for i, v in enumerate(prefix)]
            for fill in ((False, True) if multiplicity > 1 else (False,)):
                values = prefix + (fill,) * (n - len(prefix))
                for node, bit in zip(gates, values, strict=True):
                    guest.write(node + 0x210, bytes([bit]))
                for rows in (effects.initial(8), effects.initial(17, 10)):
                    guest.seed_rows(rows)
                    guest.write(root, extended)
                    first, log, _ = guest.one(effects.BASELINE, 100, 100, eligible=allowed)
                    seen = [(r[1], r[2]) for r in log
                            if r[0] == "predicate" and r[1].startswith("bit")]
                    # On failure the native fallback visits the condition again.
                    sim.check(seen == visited * (1 if allowed else 2), "child order", seen)
                    guest.write(root, original)
                    start = first["counter"], effects.BASELINE[1]
                    second, later, _ = guest.one(start, 0, 0, carry=True)
                    sim.check(second["before"] == first["after"], "flag carry")
                    sim.check(second["seed"] == first["next_i31"], "random carry")
                    records.append((name, prefix, fill, first, log, second, later))
    return records


def compare(stock, candidate, n, *, version="v19"):
    if (digest(stock), digest(candidate)) != (ORIGINAL, RESEARCH[version]):
        raise ValueError("unexpected executable images")
    with effects.Chain(stock) as original, effects.Chain(candidate) as trial:
        for image, guest, modified in ((stock, original, False), (candidate, trial, True)):
            rng.logic(image, guest, modified)
            paths.verify(image, guest, modified, stock)
        reference = exercise(original, n)
        result = exercise(trial, n)
        sim.check(reference == result, "event traces differ")
    traces = json.dumps(reference, separators=(",", ":"), sort_keys=True).encode()
    return dict(original=ORIGINAL, candidate=RESEARCH[version], bits=n, assignments_per_operator=2**n,
                classes_per_operator=n+1, operators=["and", "or"],
                event_pairs_per_image=len(reference), trace_sha256=digest(traces),
                scope=__doc__.strip())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("game", type=Path)
    parser.add_argument("saves", type=Path)
    parser.add_argument("--version", choices=("v19", "v20"), default="v19")
    args = parser.parse_args()
    required, = {s.dlcs for s in indexed(args.saves)}
    path = Path(__file__).resolve().parents[1] / "build" / args.version / "stellaris"
    report = compare(args.game.read_bytes(), path.read_bytes(), len(required), version=args.version)
    print(json.dumps(report, indent=1, sort_keys=True))
