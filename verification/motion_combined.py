"""Sharp nine-price conditions for completed Motion calls and their aligned prefixes."""
from argparse import ArgumentParser
import json

from patcher import ORIGINAL, angle_product
from . import motion_exact as exact, motion_frame as frame, motion_prices as prices, motion_total
from .root_flow import require


FILE = exact.HERE/"motion-combined.json"
STREAMS = exact.HERE/"motion-streams.json"
A0, A9, B2 = prices.TWO, prices.A, prices.B
W19, W21 = prices.SHORT, prices.LONG
BC02, BC20, BC22, BC29 = "B/0+C/2", "B/2+C/0", "B/2+C/2", "B/2+C/9"
F = prices.fee
FULL = {
    A0: F(D=4, M=4, X=1, S=1), A9: F(I=2, M=28, X=41),
    W19: F(J=20, D=40, M=80, X=80, U=16), W21: F(I=19, U=148),
    BC02: F(I=4, J=7, M=48, H=37, X=1), BC20: F(B=4, J=9, M=78, H=109, X=1),
    BC22: F(I=1, J=213, D=2, H=239, U=172), BC29: F(B=12, J=36, M=253, H=337, U=233),
}
PREFIX = {
    A0: FULL[A0], A9: FULL[A9], W19: FULL[W19], W21: F(B=10, H=9, U=244),
    BC02: F(I=4, J=7, H=37, X=1), BC22: F(I=38, J=95, M=494, H=386, X=1, U=289),
    B2: F(I=1, B=1, J=4, H=36, X=2, U=25),
}


def cover(paths, units):
    """Each helper costs one Wave. On entering a root replace its pair by that site's bound."""
    empty = dict(A=A0, B="B/0", C="C/0", D="Motion/bypass")
    wave = prices.ONE
    for unit in empty.values():
        require(tuple(units[unit]) == motion_total.add(units[wave], units[wave]), "wrong bypass", unit)
    roots = {s: sorted(k for k in units if k.startswith("Motion/" if s == "D" else s+"/")
                       and k != "Motion/bypass") for s in empty}
    require(set(units) == {wave, empty["D"]}.union(*roots.values()), "unclassified root")
    output = {}
    for path in sorted(paths):
        rows = {()}
        for event in path:
            if event in empty:
                site = event
            elif event == "x":
                rows = {r+(wave,) for r in rows}
            elif event == "y":
                require(all(r[-1] == wave for r in rows), "unmatched component")
                rows = {r[:-1]+(empty[site],) for r in rows}
            elif event != "e":
                require(event == site.lower() and all(r[-1] == empty[site] for r in rows), "unmatched root")
                rows = {r[:-1]+(k,) for r in rows for k in roots[site]}
        for row in sorted(rows):
            output["+".join(row) or "entry"] = motion_total.add(*(units[k] for k in row)) if row else prices.ZERO
    return output


def certificate(rows, tests):
    # The existing search tries half, one and two times a test. The prefix
    # after an empty B and C's first read needs three halves of A/0.
    triple = "B/0+Wave"
    proof = prices.stage({k: v for k, v in rows.items() if k != triple}, tests)
    if triple in rows:
        proof["implications"][triple] = dict(twice={A0: 3}, slack=prices.ZERO)
    prices.verify(rows, proof)
    return proof


def witnesses(rows, paths, streams, linked):
    results = {}
    for key, path in ((A0, "eAxy"), (A9, "eAxya"), (B2, "BxybCxy")):
        example = paths[path]
        field = "before_c" if key == B2 else "delta"
        require(tuple(example[field]) == rows[key], "parent price witness", key)
        results[key] = [frame.FILE.name, path, field]
    for key, case in ((W19, "wide19"), (W21, "wide21")):
        example = linked["parents"][case]
        require(tuple(example["detail"]) == rows[key] == motion_total.diff(example["stock"], example["candidate"])
                and [k for k, n in example["actual"]] == ["d"], "wide witness", key)
        results[key] = [exact.LINK.name, case, "detail"]
    for key, case in ((BC02, "zero/two"), (BC20, "two/zero"), (BC22, "two/two"), (BC29, "two/nine")):
        example = streams["results"][case]
        require(tuple(example["delta"]) == rows[key] and
                example["arguments"] == [int(c.split("/")[1]) for c in key.split("+")], "coupled witness", key)
        results[key] = [STREAMS.name, case, "delta"]
    require(results.keys() == FULL.keys() | PREFIX.keys(), "missing attainable price bound")
    return results


def build():
    prior = exact.read(prices.OUT)
    require(prior == json.loads(json.dumps(prices.build())), "changed unit classes")
    units = prior["domains"]["independent"]["rows"]
    report, streams, linked = map(exact.read, (frame.FILE, STREAMS, exact.LINK))
    for data in report, streams, linked:
        require((data["stock"], data["candidate"]) == (ORIGINAL, angle_product.PRODUCT), "different images")
    require(report["paths"] == sorted(report["witnesses"]) == list(frame.PATHS), "different paths")
    complete = cover(report["paths"], units)
    prefix = cover(frame.PREFIXES, units)
    require(complete.items() <= prefix.items() and len(complete) == 19 and len(prefix) == 27, "path cover")
    examples = witnesses(prefix, report["witnesses"], streams, linked)
    controls = {}
    for key, price in ((B2, F(B=4, J=8, X=323)), (prices.C, F(I=8, J=14, X=223))):
        full = max(prices.value(v, price) for v in complete.values())
        partial = max(prices.value(v, price) for v in prefix.values())
        single = prices.value(units[key], price)
        require(single == 2 and full == 0 and partial == (2 if key == B2 else 0), "isolated price control")
        controls[key] = dict(prices=price, isolated=single, complete=full, prefix=partial)
    return dict(sources={p.name: exact.build_hash(p) for p in (frame.FILE, STREAMS, prices.OUT, exact.LINK)},
                axes=prices.METRICS, rows=prefix, completed=sorted(complete), witnesses=examples, controls=controls,
                complete=certificate(complete, FULL), interruptible=certificate(prefix, PREFIX))


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--check", action="store_true")
    text = json.dumps(build(), sort_keys=True, indent=1)+"\n"
    if cli.parse_args().check:
        require(FILE.read_text() == text, "different composition")
    else:
        print(text, end="")
