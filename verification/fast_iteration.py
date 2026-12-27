"""A one-command offline failure loop tied to the original files.

Candidates are compared as data. Only the original, the pinned build and a
known one-byte negative control are eligible for the tiny instruction replay.
The result never promotes a build. See benchmarks/iteration-plan.zh-CN.md.
"""
from argparse import ArgumentParser
import json
from pathlib import Path
from time import perf_counter_ns

from . import change_scope as scope, stock_closure as closure
from .change_scope import require, sha


def ranges(data):
    return {name:(int(row["start"],16),int(row["stop"],16))
            for name,row in data["layout"]["regions"].items()}


def ordered_probe(stock, image):
    from . import flag_threshold as gate, flag_remainder as rem, blocks
    # This is the actual linked J image, not a reconstructed or compiled substitute.
    reference = rem.probe(stock,257,1)
    linked = rem.probe(image,257,1)
    require(reference == linked and reference[0] is None, "changed first-fault state")
    address = gate.POP-2
    require(image[address] == 0x72, "wrong product branch")
    trial = bytearray(image)
    trial[address]=0x77
    bad = rem.probe(bytes(trial),257,1)
    require(bad[0] == gate.POP and bad[2]["rax"] == 0xffffff00 and
            reference[1][:1] == bad[1][:1] and len(reference[1])==2 and len(bad[1])==1,
            "missed the extra fault")
    query = gate.prefix(bytes(trial),"LC",True)["queries"]["visible"]
    negative = dict(length=257,readable=1,original_fault=hex(reference[2]["rip"]-blocks.B),
                    altered=hex(bad[0]),eax=hex(bad[2]["rax"]),query=query)
    expected = json.loads((scope.ROOT/"evidence/flag-threshold-carry.json").read_bytes())["wrong"]
    require(negative==expected and query["status"]=="sat", "failed negative witness")
    return dict(negative=negative, reads=[len(v[1]) for v in (reference,linked,bad)],
                stock_and_linked=sha(repr(reference).encode()), mutation_offset=hex(address),
                first_different_event=2, candidate="rejected")


def invalidations(image, receipt):
    from . import stock_layout as layout
    domains = ranges(receipt)
    def at(name):
        return domains[name][0]
    # Each case is applied to the same baseline and discarded.
    cases = {
        "same":([],False,[]),
        "data":([int(receipt["controls"]["data"]["at"],16)],True,[]),
        "edge":([at("wave")-1],True,[]),
        "root":([at("root_d")],False,["roots"]),
        "borrow":([0x2D7F2FF],False,["country"]),
        "two":([at("wave"),at("word_update")],False,["kernel","wave"]),
        "recovery":([at("unwind_records")],True,[]),
        "gap":([layout.GAP[0]],True,[]),
        "root_alignment":([layout.ROOT_ALIGNMENT[0]],True,[]),
        "size":([],True,[])}
    trial = bytearray(image)
    checks = {}
    for key,(offsets,full,groups) in cases.items():
        for address in offsets:
            trial[address] ^= (5 if key=="borrow" else 1)
        if key=="size":
            trial.append(0)
        result = scope.impact(image,trial,domains,gaps=layout.PADDING)
        require(result["unknown_or_layout"] == full and
                result["local"] == (list(scope.ORIGINAL_FAMILIES) if full else groups) and
                result["same_image"] == (key=="same") and
                result["bytes"] == len(offsets)+int(key=="size") and
                not result["can_inherit_complete_receipt"], "invalidated wrong domain")
        checks[key] = result
        if key=="size":
            trial.pop()
        for address in offsets:
            trial[address] ^= (5 if key=="borrow" else 1)
    require(image==trial,"changed baseline")
    return checks


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("stock",type=Path)
    p.add_argument("product",type=Path)
    p.add_argument("edits",type=Path,nargs="*",help="ELF files to inspect as data only")
    p.add_argument("--receipt",type=Path,default=closure.DEFAULT)
    p.add_argument("--expect",required=True)
    p.add_argument("--exercise",action="store_true",help="reproduce and reject the recorded negative control")
    args=p.parse_args()
    if not args.edits and not args.exercise:
        p.error("supply an edit or --exercise")
    start = perf_counter_ns()
    stock,image = args.stock.read_bytes(),args.product.read_bytes()
    receipt = closure.replay(stock,image,args.receipt.read_bytes(),args.expect)
    from . import stock_layout as layout
    ready = perf_counter_ns()
    data = dict(pinned=args.expect, changed=[], scope=scope.SCOPE)
    times = dict(ready=ready-start, comparisons=[])
    status = 0
    for path in args.edits:
        begin = perf_counter_ns()
        trial = path.read_bytes()
        changes = scope.impact(image,trial,ranges(receipt),gaps=layout.PADDING)
        data["changed"].append(dict(candidate=sha(trial), **changes))
        if not changes["same_image"]:
            status = 2
        times["comparisons"].append(perf_counter_ns()-begin)
    if args.exercise:
        begin = perf_counter_ns()
        data["fault"] = ordered_probe(stock,image)
        times["fault"] = perf_counter_ns()-begin
        begin = perf_counter_ns()
        data["controls"] = invalidations(image,receipt)
        times["controls"] = perf_counter_ns()-begin
    print(json.dumps(dict(results=data, nanoseconds=times),sort_keys=True))
    return status


if __name__=="__main__":
    raise SystemExit(main())
