"""Bind Motion's normal-entry paths to two linked images and original call witnesses."""
from argparse import ArgumentParser
from collections import deque
from hashlib import sha256
from pathlib import Path
import json

from capstone import CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM

from benchmarks import band_trig as angles, band_trig_check as args, trig_routes_check as routes
from benchmarks import trig_fourth2_trace as live
from patcher import ORIGINAL, angle_product, build
from . import motion_exact as exact, motion_parent as parent, motion_streams as streams, motion_total
from .motion_linked import Recorder
from .register_machine import DIS
from .root_flow import START, END, require


GATES = {pc: site.upper() for site, pc in live.old.GATES.items()}
STEPS = {v[1]: (k, v[-1]) for k, v in routes.SITES.items()}
PATHS = ("BxyCxy", "BxyCxyc", "BxybCxy", "BxybCxyc", "Dxy", "Dxyd", "eAxy", "eAxya")
PREFIXES = {s[:i] for s in PATHS for i in range(len(s)+1)}
FILE = exact.HERE/"motion-frame.json"


def inspect(image, overlay=None):
    """Explore both directions of each jump, with no data-dependent pruning."""
    todo = deque([(START, "")])
    seen, paths = set(), set()
    edges, calls, code, labels = {}, {}, {}, {}
    while todo:
        pc, history = todo.popleft()
        require(START <= pc < END, "outside frame", hex(pc))
        if (pc, history) in seen:
            continue
        seen.add((pc, history))
        if pc not in edges:
            label = GATES.get(pc, "")
            if pc in STEPS:
                label, join = STEPS[pc]
                successors = (join,)
                code[pc] = None
            else:
                data = (overlay or {}).get(pc, image[pc:pc+15])
                ins = next(DIS.disasm(data, pc, count=1))
                code[pc] = bytes(ins.bytes)
                successors = (pc+ins.size,)
                if ins.group(CS_GRP_JUMP) or ins.group(CS_GRP_CALL):
                    require(ins.operands[0].type == X86_OP_IMM, "computed branch", hex(pc))
                    dest = ins.operands[0].imm
                    if ins.group(CS_GRP_JUMP):
                        successors = (dest,) + (() if ins.mnemonic == "jmp" else successors)
                    else:
                        require(not START <= dest < END, "interior call", hex(pc))
                        calls[pc] = dest
                        if dest in (args.SINE, args.COSINE):
                            label += "x" if dest == args.SINE else "y"
                elif ins.group(CS_GRP_RET):
                    require(ins.mnemonic == "ret", "unexpected return")
                    successors = ()
            edges[pc], labels[pc] = successors, label
        now = history + labels[pc]
        require(now in PREFIXES, "invalid prefix", hex(pc), now)
        if not edges[pc]:
            paths.add(now)
        todo.extend((after, now) for after in edges[pc])
    require(sorted(paths) == list(PATHS), "unexpected return histories", paths)
    return dict(code=code, edges=edges, calls=calls, labels=labels, paths=sorted(paths), states=len(seen))


def compare(old, new):
    for field in ("edges", "calls", "labels", "code", "paths", "states"):
        require(old[field] == new[field], "different frame", field)


def negative(image, frame):
    """Decode altered target operands without using the product digest or template checks."""
    cases = {
        "same_paths": (0x1c2b8c4, routes.GATE_E, "different frame"),
        "skip_sine": (0x1c2b8c4, routes.GATE_D+8, "invalid prefix"),
        "repeat_pair": (0x1c2b8fc, routes.GATE_D, "invalid prefix"),
        "wrong_helper": (routes.GATE_D+3, args.COSINE, "invalid prefix"),
    }
    results = {}
    for name, (pc, dest, error) in cases.items():
        raw = bytearray(frame["code"][pc])
        op, = DIS.disasm(bytes(raw), pc)
        pos, size = op.imm_offset, op.imm_size
        require(size in (1, 4) and op.operands[0].imm != dest, "invalid control")
        raw[pos:pos+size] = (dest-pc-len(raw)).to_bytes(size, "little", signed=True)
        try:
            compare(frame, inspect(image, {pc: bytes(raw)}))
        except ValueError as exc:
            require(exc.args[0] == error, "unexpected control rejection", exc.args)
            results[name] = dict(pc=hex(pc), target=hex(dest), rejection=exc.args)
        else:
            raise ValueError("accepted changed edge", name)
    return results


def check_inputs(image, frame):
    regions, jumps = args.sites(image)
    routes.inputs_d(image)
    routes.inputs_e(image)
    for cosine in (False, True):
        args.fold(image, cosine)
    # A parent transfer cannot bypass either read, the zero test or a square.
    protected = {pc for name, (a, b) in regions.items()
                 for pc in range(a+(name != "b_product"), b+(name != "b"))}
    protected.update(range(routes.GATE_D+1, routes.GATE_E))
    protected.update(range(routes.MUL_D, routes.SITES["d"][1]+1))
    protected.update(range(routes.GATE_E+1, 0x1c2b970))
    protected.add(routes.SITES["e"][1])
    jumps.update({0x1c2b8fc: routes.MUL_D, 0x1c2b905: routes.MUL_D, 0x1c2b96a: routes.SITES["e"][1]})
    incoming = {}
    for pc, destinations in frame["edges"].items():
        raw = frame["code"][pc]
        if raw and destinations and destinations[0] in protected and destinations[0] != pc+len(raw):
            incoming[pc] = destinations[0]
    require(incoming == jumps, "unexpected input entry", incoming)
    for pc, n in routes.READONLY.items():
        require(int.from_bytes(image[pc:pc+8], "little") == n, "wrong read-only constant")
    return {hex(pc): hex(dest) for pc, dest in sorted(incoming.items())}


def walk(frame, visits):
    """Match each actual parent step, including call destinations and returns."""
    require(visits[0] == START, "wrong caller entry")
    i, path = 0, ""
    while True:
        pc = visits[i]
        path += frame["labels"][pc]
        edges = frame["edges"][pc]
        if not edges:
            require(i+1 == len(visits) and path in PATHS, "wrong return")
            return path
        if pc in frame["calls"]:
            require(visits[i+1] == frame["calls"][pc], "different call target")
        if pc in STEPS or pc in frame["calls"]:
            i = visits.index(edges[0], i+1)
        else:
            i += 1
            require(visits[i] in edges, "invalid transition", hex(pc))


def witnesses(stock, image, frame):
    """One completed original and M invocation for every abstract path."""
    cases = parent.legacy(stock, 64, 9281)
    result = {}
    for paired in (False, True):
        classes = (streams.Reference, streams.Product) if paired else (live.old.Complete, live.D2)
        engines = [classes[0](stock, "O", None), classes[1](image, "W", None)]
        recorders = [Recorder(stock), Recorder(image)]
        for vm, rec in zip(engines, recorders, strict=True):
            rec.bind(vm.vm)
        for path in (p for p in PATHS if p.startswith("B") == paired):
            site = "b" if paired else "a" if "A" in path else "d"
            index = {"a": 5, "b": 1, "d": 0}[site]
            gates = "bc" if paired else site
            inputs = [streams.VECTORS["zero" if k not in path else "two" if k == "b" else "nine"]
                      for k in gates]
            expected = [(k, angles.pair(*words)) for k, words in zip(gates, inputs, strict=True)
                        if k in path]
            outcomes = []
            for vm, rec in zip(engines, recorders, strict=True):
                rec.visits.clear()
                out = (vm.dual(cases[index], *inputs) if paired else
                       vm.execute(cases[index], site, inputs[0]))
                require(walk(frame, rec.visits) == path, "unattained path", path)
                seq = [(k, n) for k, n, _, _ in vm.events_five]
                require([(k, n) for k, n in seq if k != "e"] == expected, "different input sequence")
                outcomes.append((out, seq))
            a, b = engines
            require(outcomes[0] == outcomes[1] and a.snapshots == b.snapshots and
                    a.events == b.events, "different witness observations", path)
            out, seq = outcomes[0]
            row = dict(template=index, inputs=inputs, roots=seq, output=out["output"],
                       events=len(a.events), history=sha256(repr(a.events).encode()).hexdigest(),
                       delta=motion_total.diff(*(rec.counts() for rec in recorders)))
            if paired:
                before_c = [rec.counts(rec.visits[:rec.visits.index(args.GATES["c"])]) for rec in recorders]
                row["before_c"] = motion_total.diff(*before_c)
                require(row["before_c"] == streams.row("b", angles.pair(*inputs[0])), "B cost")
            result[path] = row
    return result


def audit(stock, image):
    require(__debug__ and build.digest(stock) == ORIGINAL and build.digest(image) == angle_product.PRODUCT,
            "program")
    proof = exact.HERE/"proof-v28m.json"
    report = exact.read(proof)
    require((report["stock"], report["product"]) == (ORIGINAL, angle_product.PRODUCT), "cut proofs")
    frames = report["roots"]["frames"]
    prior = frames["frames"][hex(START)]
    require(prior["end"] == hex(END) and not prior["landing_pads"] and
            all(frames["guarded_entries"]["root_"+k] == hex(routes.SITES[k][1]) for k in "abcd"),
            "wrong root guards")
    # E shares the original termination argument. Its two pieces are disjoint from D.
    routes.loops(stock)
    _, entry, small, _, _, exit_pc = routes.SITES["e"]
    for lo, hi in ((entry, routes.SITES["d"][2]), (small, exit_pc)):
        require(stock[lo:hi] == image[lo:hi], "changed E")
    lo, hi = args.HELPERS["quarter_wave"]
    for first, last in ((lo, angle_product.START), (angle_product.STOP, hi),
                        args.HELPERS["sine_word"], args.HELPERS["cosine_word"]):
        require(stock[first:last] == image[first:last], "changed angle wrapper", hex(first))
    old, new = inspect(stock), inspect(image)
    compare(old, new)
    inputs = check_inputs(stock, old)
    require(inputs == check_inputs(image, new), "different operand templates")
    require(sorted(map(hex, old["calls"])) == prior["calls"], "different call set")
    ordered = [(pc, raw.hex() if raw else None, old["edges"][pc], old["calls"].get(pc), old["labels"][pc])
               for pc, raw in sorted(old["code"].items())]
    return dict(stock=ORIGINAL, candidate=angle_product.PRODUCT, proof=exact.build_hash(proof),
                frame=[hex(START), hex(END)], graph=parent.fingerprint(ordered),
                instructions=len(ordered), states=old["states"], edges=sum(map(len, old["edges"].values())),
                calls={hex(pc): hex(dest) for pc, dest in old["calls"].items()},
                labels={hex(pc): tag for pc, tag in old["labels"].items() if tag},
                joins={k: [hex(pc), hex(join)] for pc, (k, join) in STEPS.items()},
                input_branches=inputs, paths=old["paths"], controls=negative(image, new),
                witnesses=witnesses(stock, image, old))


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stock", type=Path)
    cli.add_argument("image", type=Path)
    params = cli.parse_args()
    print(json.dumps(audit(params.stock.read_bytes(), params.image.read_bytes()), sort_keys=True, indent=1))
