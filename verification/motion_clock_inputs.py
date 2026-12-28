"""Cross-check v30d's two stock diplomatic clock histories without starting the game."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from struct import pack

from patcher import ORIGINAL, motion_local
from . import trade_arithmetic
from .root_flow import require
from .trade_decision import Decision

ARCHIVE = Path(__file__).resolve().parents[1]/"evidence/trade-predicates.json"


def requests(root, old, label):
    source = old["sources"][label]
    directory = root/source["source"]
    identity = json.loads((directory/"identity.json").read_bytes())
    require(identity["image"] == ORIGINAL and identity["save"] == old["save"],
            "not the original 2310 run")
    tape = (directory/"home/seconds.bin").read_bytes()
    log = (directory/"home/foreign.tsv").read_bytes()
    require(sha256(tape).hexdigest() == source["seconds"] and
            sha256(log).hexdigest() == source["log"], "different clock stream")
    rows = [tuple(map(int,line.split())) for line in log.splitlines()]
    require(tape == b"".join(pack("<q", t) for _,t,_,_ in rows) and
            len(rows) == source["calls"] == {"N":50, "O":53}[label], "clock order")
    prior = old["runs"]["A"+label]
    gates = (root/prior["tag"]/"home/predicates.tsv").read_bytes()
    fields = [list(map(int,line.split())) for line in gates.splitlines()]
    require(prior["product"] == ORIGINAL and sha256(gates).hexdigest() == prior["raw"] and
            fields == old["fields"][label], "different observed decisions")
    return rows, fields


def audit(stock, trial, runs):
    arithmetic = trade_arithmetic.audit({"A":stock, "L":trial})
    models = [Decision(p.read_bytes()) for p in (stock, trial)]
    require([m.identity for m in models] == [ORIGINAL, motion_local.PRODUCT], "changed images")
    old = json.loads(ARCHIVE.read_bytes())
    results, special = {}, {}
    for label in ("N","O"):
        rows, fields = requests(runs, old, label)
        answers = []
        for event, gate in zip(rows, fields, strict=True):
            tick, seconds, source, target = event
            k, a, b, n, threshold, q, rem, accepted, count, stream = gate
            require((tick,source,target) == (k,a,b) and not stream and source != target,
                    "request mismatch")
            left, right = (m.observe(seconds,a,b,n,threshold) for m in models)
            require(left == right and (left["draw"],left["remainder"],left["passed"],left["next_count"])
                    == (q*n+rem,rem,accepted,count), "changed outcome", label, len(answers)+1)
            answers.append(left)
        index = 26
        special[label] = (rows[index], fields[index][:5])
        results[label] = dict(calls=len(rows), accepted=sum(a["passed"] for a in answers),
                              source=old["sources"][label]["seconds"], request_27=answers[index])
    # Use exactly the same two country identifiers, modulus, cutoff and
    # code on both sides. Only the answer to the time request changes.
    (event_n, context), (event_o, other) = special.values()
    require(context == other == [1028,16777223,167772230,3500,20] and event_n[1] != event_o[1],
            "time-independent inputs differ")
    require([(r["request_27"]["remainder"],r["request_27"]["passed"]) for r in results.values()]
            == [(12, True), (799, False)], "missing clock sensitivity")
    return dict(inputs=results, arithmetic=arithmetic)


if __name__ == "__main__":
    args = ArgumentParser(description=__doc__)
    for key in ("stock", "trial", "runs"):
        args.add_argument(key, type=Path)
    options = args.parse_args()
    print(json.dumps(audit(**vars(options)), sort_keys=True, indent=1))
