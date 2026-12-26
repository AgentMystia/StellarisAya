"""Do the ordinary prefixes of possible method entries read incoming status flags?

Start every frame and executable relative target with all six bits different.
A call can return any subset unchanged. Follow its direct target too. Indirect
transfers require the same entry contract at the actual target. Stop at SYSCALL
and propagate the remaining obligations back to their possible roots.
"""
from collections import Counter, defaultdict
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

if __package__:
    from . import flag_consumers as fc
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import flag_consumers as fc

require = fc.require
ZF, CF, SF, OF, PF, AF = 1, 2, 4, 8, 16, 32
ALL = ZF | CF | SF | OF | PF | AF
NAMES = ("ZF", "CF", "SF", "OF", "PF", "AF")
USE = {"e": ZF, "ne": ZF, "b": CF, "ae": CF, "a": ZF | CF, "be": ZF | CF,
       "g": ZF | SF | OF, "le": ZF | SF | OF, "ge": SF | OF, "l": SF | OF,
       "s": SF, "ns": SF, "o": OF, "no": OF, "p": PF, "np": PF}
READS = {prefix+cond: bits for cond, bits in USE.items() for prefix in ("j", "cmov", "set")}
# Explicitly list every accepted instruction class. For operations that may
# replace flags but don't use them, preserving the incoming set is conservative.
PASS = set("""
addps addsd addss andnpd andnps andpd andps bswap call cdq cdqe cmpeqss cmpleps
cmpless cmpltps cmpltsd cmpltss cmpneqps cmpneqss cqo cvtdq2pd cvtdq2ps cvtpd2ps
cvtsd2ss cvtsi2sd cvtsi2ss cvtss2sd cvttpd2dq cvttps2dq cvttsd2si cvttss2si cwde
div divps divsd divss emms endbr64 hlt idiv int3 jmp ldmxcsr lea maxsd maxss minps
minsd minss mov movabs movapd movaps movd movdqa movdqu movhlps movhps movlhps
movlps movmskpd movmskps movq movsd movss movsx movsxd movupd movups movzx
mulps mulsd mulss nop not orpd orps packssdw packuswb paddd paddq paddw pand
pandn packsswb prefetcht0 punpcklqdq pause pcmpeqb pcmpeqd pcmpeqw pcmpgtd pextrw pmovmskb pop por pshufd
pshuflw pslld psrad psrld psubd psubq psubusw punpcklbw punpckldq punpcklwd
push pxor rcpps ret rol rsqrtss shufps sqrtps sqrtsd sqrtss stmxcsr subpd subps
subsd subss ud2 unpckhpd unpcklps xchg xorpd xorps
""".split())
KEEP = {op: ALL for op in PASS | READS.keys()}
KEEP.update({op:0 for op in ("cmp", "add", "sub", "neg", "xadd", "ucomisd", "ucomiss",
                              "lock add", "lock xadd", "lock sub", "lock cmpxchg")})
KEEP.update({op:AF for op in ("or", "test", "xor", "and", "lock and")})
KEEP.update({"inc":CF, "dec":CF, "bt":ALL^CF, "bsr":ALL^ZF, "bsf":ALL^ZF, "mul":ALL^(CF|OF),
             "imul":ALL^(CF|OF)})


FRESH = {"call":ALL, "div":ALL, "idiv":ALL, "rol":OF,
         "bt":ALL^CF, "bsr":ALL^ZF, "bsf":ALL^ZF,
         "mul":ALL^(CF|OF), "imul":ALL^(CF|OF),
         **{op:AF for op in ("or","test","xor","and","lock and")}}


def advance(op, args, mask, width=8, *, robust=False):
    # A zero mask is an equality cut. The continuation may then couple
    # all later choices. Do not turn unrelated nondeterminism into an
    # apparent dependence on the caller's flags.
    if READS.get(op, 0) & mask:
        raise ValueError("live status read", op, args, mask)
    if op in ("shl", "shr", "sar"):
        amount = args.rsplit(", ", 1)[1]
        if amount == "cl":
            return ALL if robust and mask else mask
        count = int(amount, 0)
        # Only rely on nonzero immediate shifts strictly within the operand.
        if 0 < count < width:
            return (ALL if robust and mask else mask) & (AF | OF | CF)
        return ALL if robust and mask else mask
    require(op in KEEP, "unclassified instruction", op, args)
    return (mask & KEEP[op]) | (FRESH.get(op, 0) if robust and mask else 0)


def names(mask):
    return [s for i,s in enumerate(NAMES) if mask & (1 << i)]


def scope(data):
    elf = ELFFile(io.BytesIO(data))
    frames = {p for p, _ in fc.unwind.index(elf)}
    code = []
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_flags"] & 1:
            start = seg["p_vaddr"]
            require(start == seg["p_offset"], "code mapping")
            code.append((start, start+seg["p_filesz"]))
    rel = {t for _, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if k == 8 and any(a <= t < b for a,b in code)}
    require(len(rel) == 84401 and rel-frames == {0x968C00, 0x968C40}, "relative entries")
    return frames, rel, code


def walk(data, roots, code, *, robust=False):
    # Encode the vertex in one integer. Only joins need extra incoming edges.
    prev, joins = {}, defaultdict(set)
    work = [(p, ALL, None) for p in roots]
    boundary, indirect = set(), Counter()
    conditions, ends, reached = Counter(), Counter(), set()
    while work:
        at, mask, pred = work.pop()
        while mask:
            end = next((hi for lo, hi in code if lo <= at < hi), None)
            require(end is not None, "out of image", hex(at))
            start = at
            for pc, n, op, args in fc.dis.disasm_lite(data[at:min(end,at+192)], at):
                vertex = (pc << 6) | mask
                if vertex in prev:
                    if pred is not None and pred != prev[vertex]:
                        joins[vertex].add(pred)
                    mask = 0
                    break
                prev[vertex] = pred
                pred = vertex
                at = pc+n
                if op == "syscall":
                    boundary.add(vertex)
                    mask = 0
                    break
                if op in READS:
                    conditions[op] += 1
                try:
                    width = 8
                    if op in ("shl", "shr", "sar"):
                        width = 8*fc.code_at(data, pc).operands[0].size
                    mask = advance(op, args, mask, width, robust=robust)
                except ValueError as exc:
                    raise ValueError(hex(pc), *exc.args) from exc
                if not mask:
                    ends[op] += 1
                    break
                if op == "call" or op.startswith("j"):
                    if args.startswith("0x") or args.isdigit():
                        dest = int(args, 0)
                        work.append((dest, mask, vertex))
                    else:
                        require(op in ("call", "jmp"), "indirect edge", hex(pc))
                        require(fc.code_at(data, pc).operands[0].type != fc.X86_OP_IMM,
                                "missed direct edge", hex(pc))
                        indirect[op] += 1
                if op in ("ret", "ud2", "hlt", "int3", "jmp"):
                    mask = 0
                    break
            require(not mask or start < at, "decoder stalled", hex(at))
    # A join can have both a root seed and incoming edges. Recover all roots,
    # including a caller already analysed before the dispatch was discovered.
    exposed = {}
    for leaf in sorted(boundary):
        reached.clear()
        pending = [leaf]
        while pending:
            q = pending.pop()
            if q in reached:
                continue
            reached.add(q)
            if prev[q] is not None:
                pending.append(prev[q])
            pending.extend(joins.get(q, ()))
        incoming = sorted(p >> 6 for p in reached if p & ALL == ALL and p >> 6 in roots)
        require(incoming, "unrooted syscall boundary")
        exposed[hex(leaf >> 6)+"/"+str(leaf & ALL)] = dict(flags=names(leaf & ALL),
                                                         entries=list(map(hex, incoming)))
    return dict(states=len(prev), indirect=dict(sorted(indirect.items())),
                condition_checks=dict(sorted(conditions.items())), killed=dict(sorted(ends.items())),
                boundaries=exposed)


def local(data):
    # For the two copy sites, either call may preserve arbitrary incoming
    # flags. The following comparison overwrites them on ordinary return.
    for pc, end in ((0x115FB81, 0x115FBA4), (0x1167AA1, 0x1167AC4)):
        nxt = fc.take(fc.dis, data, pc, "mov rax, qword ptr [rdi]", "call qword ptr [rax + 8]",
                      "mov rbp, rax", "mov rdi, qword ptr [r12 + 0x838]", "mov rax, qword ptr [rdi]",
                      "call qword ptr [rax]", "mov qword ptr [r12 + 0x838], rbp",
                      "mov rdi, qword ptr [rsp + 0x10]")
        require(nxt == end, "copy rejoin")
        fc.take(fc.dis, data, end, "cmp rdi, qword ptr [r12 + 0x9b8]")
    fc.take(fc.dis, data, 0x14400AA, "mov rbp, qword ptr [rsp + 8]", "mov r14d, eax",
            "mov rax, qword ptr [rbp]", "mov rdi, rbp", "call qword ptr [rax + 0x270]",
            "mov edi, 0x1150", "add rdi, qword ptr [r13 + 0x50]")


def analyze(data, ranges, *, robust=False):
    local(data)
    frames, rel, code = ranges
    reached = walk(data, frames | rel, code, robust=robust)
    possible = {q for b in reached["boundaries"].values() for q in b["entries"]}
    return dict(image=sha256(data).hexdigest(), frames=len(frames), relative=len(rel),
                roots=len(frames | rel), outside_frames=list(map(hex, sorted(rel-frames))),
                exposed=len(possible), exposed_relative=sorted(q for q in possible if int(q,16) in rel),
                **reached)


def successors(data, sites):
    """Bind both post-decision continuations even for old 'dead' cases."""
    starts = set()
    require(len(sites)==16,"comparison set")
    for at,row in sites.items():
        pc = int(at,16)
        i = fc.code_at(data,pc)
        require(i.mnemonic=="cmp" and i.op_str==row["comparison"],"changed comparison",at)
        while True:
            pc += i.size
            i = fc.code_at(data,pc)
            if i.mnemonic not in ("mov","lea"):
                break
        require(hex(pc)==row["use"] and i.mnemonic==row["operation"] and i.mnemonic in READS,
                "changed flag user",at)
        destinations = {pc+i.size}
        if i.mnemonic.startswith("j"):
            require(i.operands[0].type==fc.X86_OP_IMM,"unexpected conditional target",at)
            destinations.add(i.operands[0].imm)
        require(set(map(hex,destinations))==row["kills"].keys()|row["opaque"].keys(),
                "different continuations",at)
        starts.update(destinations)
    require(len(starts)==29,"continuation count")
    return starts


def verify(stock, product, *, robust=False):
    first, second = scope(stock), scope(product)
    require(first[1] == second[1] and first[0] <= second[0], "different target set")
    a, b = analyze(stock, first, robust=robust), analyze(product, second, robust=robust)
    require(a["exposed"] == b["exposed"] == 9 and not a["exposed_relative"] and
            not b["exposed_relative"], "changed relative obligations")
    folder = Path(__file__).resolve().parents[1]/("evidence" if __package__ else "results")
    predicates = json.loads((folder/"fixed-predicates.json").read_text())
    require(predicates["images"] == [a["image"], b["image"]], "different predicates")
    opaque = {call for row in predicates["sites"].values() for call in row["opaque"].values()}
    require(opaque == {"0x115fb84", "0x1167aa4", "0x14400b9"}, "changed call sites")
    require(predicates["summary"]["clear_outside"] == {"same":13, "opaque":3},
            "changed local result")
    require((a["frames"], b["frames"]) == (147531,147565), "frame counts")
    require(a["boundaries"] == b["boundaries"], "different system call frontiers")
    covered = sha256(b"".join(struct.pack("<Q", q) for q in sorted(first[1]))).hexdigest()
    if robust:
        starts = successors(stock,predicates["sites"])
        require(starts==successors(product,predicates["sites"]),"different caller entries")
        check = walk(stock,starts,first[2],robust=True)
        require(check==walk(product,starts,second[2],robust=True) and not check["boundaries"],
                "different or exposed caller prefixes")
        return dict(stock=a, v9=b, relative_targets_sha256=covered,
                    successors=list(map(hex,sorted(starts))), continuations=check,
                    scope="Six arithmetic flags may differ at entry and on return from any call. "
                          "Allow fresh undefined arithmetic flags while any difference survives. "
                          "Other state and ordinary non-flag effects must pair, including undefined "
                          "register results. After equality the same continuation can be chosen. "
                          "Requires every indirect target to be covered without syscall exposure "
                          "or to satisfy the same contract. No treatment of faults, signals, "
                          "unwinding, syscall paths, unverified external or nonstandard entries.")
    return dict(stock=a, v9=b, relative_targets_sha256=covered, local_cuts=["0x115fba4","0x1167ac4","0x14400c4"],
                scope="Incoming arithmetic flags only. Ordinary returning execution on matching "
                      "data. Each indirect transfer must enter a covered root without a reachable "
                      "syscall frontier or obey the same flag contract. External methods, lazy "
                      "binding, unlisted entries, faults, signals, unwinding and syscall paths are "
                      "not discharged. Undefined outputs are paired equally or retain the same bit.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock",type=Path)
    parser.add_argument("v9",type=Path)
    parser.add_argument("--robust",action="store_true",help="admit fresh undefined and returned flags")
    args = parser.parse_args()
    print(json.dumps(verify(args.stock.read_bytes(),args.v9.read_bytes(),robust=args.robust),indent=2))
