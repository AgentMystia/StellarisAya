"""Two country WORD scans with distinct short-loop dependencies and the original POPs."""
from argparse import ArgumentParser
import json
from pathlib import Path
from struct import pack_into
from tempfile import TemporaryDirectory
from unittest.mock import patch

from patcher import ORIGINAL, build
from . import flag_remainder as rem, flag_signed as signed
from .flag_remainder import HEAD, SHORT, HIT, MISS, HELPER, CLEAR, EMPTY, POP, END, TAIL, RESTORE
from .register_machine import Arena, State, code_at, compare, smt, conjunction as both, inv
from .register_machine import mismatches, summary, walk, word, DIS
from .countdown import add
from .page_scan_paths import eq, less
from .root_flow import require, take


WIDTH = {"HC": rem.WIDTH, "LC": signed.SIZE}
BASE = {"HC": "Z8", "LC": "J"}
CERT = Path(__file__).resolve().parents[1]/"evidence/flag-threshold.json"


def fixture(z8, key, wrong=False):
    if key == "HC":
        # Keep the L16 branch destinations, LEA, XCHG and the linked page helper.
        data = bytearray(rem.fixture(z8, "L16", "add" if wrong else None))
        data[SHORT+2:SHORT+5] = bytes.fromhex("84ed 75")  # test ch,ch / jne
        return bytes(data)
    require(key == "LC", "unknown transfer")
    # Like J, the signed short edge is legal only with the page-tail fix.
    data = bytearray(signed.fixture(z8, "J"))
    data[EMPTY+1] = CLEAR-EMPTY-2
    data[SHORT:POP] = bytes.fromhex("ffc0 38c1 7ff4 29c8 7513 90")
    if wrong:
        data[SHORT+4] = 0x77  # JA instead of JG
    data[TAIL:CLEAR] = bytes.fromhex("01c8 39c1")+rem.edge(b"\xe9", TAIL+4, HELPER)
    data[CLEAR:END] = bytes.fromhex("31c0 eb")+bytes([(POP-END) % 256])
    # Retarget all miss exits, including the extra signed page-tail exit.
    count = 0
    for op in code_at(bytes(data), (HELPER, HELPER+rem.WIDTH), (signed.MORE, HELPER+signed.SIZE)).values():
        if op.mnemonic.startswith("j") and op.operands[0].imm == MISS:
            require(op.imm_size == 4, "miss encoding")
            pack_into("<i", data, op.address+op.imm_offset, CLEAR-op.address-op.size)
            count += 1
    require(count == 4 and len(data) == len(z8), "incomplete miss redirect")
    return bytes(data)


class Gate(rem.Remain):
    def copy(self):
        return Gate(dict(self.gpr), dict(self.flags), self.shift)

    def condition(self, op):
        if op in ("jg", "ja"):
            return signed.Flag.condition(self, op)
        return super().condition(op)

    def execute(self, a, op):
        if bytes(op.bytes) == b"\x84\xed":
            require(op.op_str == "ch, ch", "high count byte")
            self.flags = compare(smt.extract(self.reg("rcx"), 8, 8), word(0, 8), 8)
            del self.flags["af"]
        elif bytes(op.bytes) == b"\x38\xc1":
            require(op.op_str == "cl, al", "signed count byte")
            self.flags = compare(smt.extract(self.reg("rcx"), 8), smt.extract(self.reg("rax"), 8), 8)
        else:
            super().execute(a, op)


def prefix(blob, key, wrong=False):
    require(take(DIS, blob, HEAD-16, "mov ecx, dword ptr [rax + 0x1c]", "test ecx, ecx",
                 f"jle {CLEAR:#x}", "mov rdx, qword ptr [rax + 0x10]", "xor eax, eax") == RESTORE,
            "positive count and zero cursor")
    require(take(DIS, blob, HEAD, "cmp word ptr [rdx + rax*2], bx", f"je {HIT:#x}") == SHORT,
            "unchanged first word")
    code = code_at(blob, (RESTORE, HEAD), (HEAD+4, POP), (TAIL, END))
    with Arena() as a:
        a.defs.append("(declare-const fetched (_ BitVec 16))")
        p, e = "rax", "rcx"
        q = add(p, word(1))
        domain = both(less(p, e), less(e, word(1 << 31)))
        flags = compare("fetched", smt.extract("rbx", 16), 16)
        hit, done = flags["zf"], eq(q, e)
        more = both(inv(hit), inv(done))
        short = (eq(smt.extract(e, 8, 8), word(0, 8)) if key == "HC" else
                 f"(bvsgt {smt.extract(e, 8)} {smt.extract(q, 8)})")

        def state(cursor, status):
            return Gate(State.entry().gpr | dict(rax=cursor), status)

        exits = {HIT: (hit, state(p, compare(word(0), word(0)))),
                 POP: (both(inv(hit), done), state(word(0), rem.zeros())),
                 HEAD: (both(more, short), state(q, compare(e, q) if key == "HC" else {})),
                 HELPER: (both(more, inv(short)), state(q, compare(e, q)))}
        paths = walk(a, code, HEAD+4, set(exits), state(p, flags))
        a.check("visible", both(domain, mismatches(paths, exits)), "sat" if wrong else "unsat")
        if not wrong:
            if key == "LC":
                # Beyond the initial short prefix, the signed tail proof guarantees
                # the next direct read is in the already accessed page.
                exits[HEAD] = both(more, short), state(q, compare(e, q))
                a.check("initial_flags", both(domain, less(p, word(127)), mismatches(paths, exits)))
                a.check("preserve_range", both(domain, less(p, word(127)), short, inv(less(q, word(127)))))
            else:
                a.check("all_short", both(domain, less(e, word(256)), inv(short)))
                a.check("high_byte_zero", both(eq(e, word(65536)), short), "sat")
            first = state(word(0), State.entry().flags)
            initial = walk(a, code, RESTORE, {HEAD}, first)
            a.check("first", both(less(e, word(1 << 31)), mismatches(initial, {HEAD: ("true", first)})))
            clear = walk(a, code, CLEAR, {POP}, state(p, State.entry().flags))
            a.check("empty", mismatches(clear, {POP: ("true", state(word(0), rem.zeros()))}))
            for path in paths:
                if path.stop == POP and CLEAR not in path.trace:
                    a.check("auxiliary_zero", both(domain, path.condition, path.state.flags["af"]))
            reached = {pc for path in paths+initial+clear for pc in path.trace}
            require(reached == set(code), "unchecked instruction", set(code)-reached)
        return dict(queries=a.answers, paths=summary(paths))


def inherit(stock, z8, blob, key):
    if key == "HC":
        return rem.connecting(stock, z8, blob)
    parent = signed.fixture(z8, "J")
    require(stock[rem.START:EMPTY] == blob[rem.START:EMPTY] and
            stock[EMPTY+2:SHORT] == blob[EMPTY+2:SHORT] and stock[POP:TAIL] == blob[POP:TAIL]
            and stock[MISS:POP] == blob[CLEAR:CLEAR+2], "caller mismatch")
    spans = (HELPER, HELPER+rem.WIDTH), (signed.MORE, HELPER+signed.SIZE)
    before, after = [code_at(image, *spans) for image in (parent, blob)]
    require(before.keys() == after.keys(), "different helper boundaries")
    exits = []
    for pc, op in before.items():
        trial = after[pc]
        if op.bytes == trial.bytes:
            continue
        require(op.mnemonic.startswith("j") and op.mnemonic == trial.mnemonic and
                op.operands[0].imm == MISS and trial.operands[0].imm == CLEAR and
                op.bytes[:-4] == trial.bytes[:-4], "different signed tail", hex(pc))
        exits.append(hex(pc))
    queries = signed.symbolic(parent)
    prior = json.loads(CERT.with_name("flag-signed.json").read_bytes())
    require(len(exits) == 4 and queries == prior["variants"]["J"]["queries"], "signed page proof")
    return dict(exits=exits, join=queries)


def verify(stock, z8):
    require(__debug__ and build.digest(stock) == ORIGINAL and build.digest(z8) == rem.PARENT, "images")
    prior = json.loads(CERT.with_name("flag-remainder.json").read_bytes())
    inherited = signed.previous.prove(z8, rem.WIDTH, 8)["queries"]
    require(inherited == prior["inherited"], "Z8 proof")
    result = dict(stock=ORIGINAL, parent=rem.PARENT, inherited=inherited, variants={})
    with TemporaryDirectory() as tmp, patch.object(rem.native, "SOURCE", signed.SOURCE):
        folder = Path(tmp)
        original, reference = rem.native.process(folder/"stock", stock, 0)
        require(reference["output"] == prior["faults"]["output"] and len(original) == 10720, "reference")
        result["faults"] = reference | dict(count=len(original))
        for key, width in WIDTH.items():
            blob = fixture(z8, key)
            bad = fixture(z8, key, True)
            n = 9 if key == "HC" else 255
            a, b, c = (rem.probe(program, n, 1) for program in (stock, blob, bad))
            require(a == b and a[:2] == c[:2] and a[0] is None and
                    [k for k, v in a[2].items() if c[2][k] != v] == ["eflags"], "negative control", key)
            control = dict(length=n, readable=1, flags=[hex(t[2]["eflags"]) for t in (a, c)],
                           query=prefix(bad, key, True)["queries"]["visible"])
            proof = prefix(blob, key)
            link = inherit(stock, z8, blob, key)
            with patch.object(rem.native, "HEAD", RESTORE):
                rows, signals = rem.native.process(folder/key, blob, width)
            require(rows == original, "different fault state", key)
            exits = rem.exits(folder/(key+"pop"), blob, width)
            events = rem.events(stock, blob)
            result["variants"][key] = dict(proof=proof, link=link, signals=signals, events=events,
                exits=exits, control=control, predicate=build.digest(blob[rem.START:END]),
                helper=build.digest(blob[HELPER:HELPER+width]))
            print(key, events, control, flush=True)
    return result


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("out", type=Path)
    cli.add_argument("--stock", type=Path, default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--z8", type=Path, default=Path("../build/aya-equivalence/flag-set1/Z8/stellaris"))
    args = cli.parse_args()
    receipt = verify(args.stock.read_bytes(), args.z8.read_bytes())
    with args.out.open("x") as out:
        print(json.dumps(receipt, sort_keys=True, indent=1), file=out)
