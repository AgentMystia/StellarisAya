"""Inventory explicit memory writes of each linked replacement.

Check actual addressing modes, widths and the number of reachable store
instructions. This is separate from dynamic write counts and value checks.
Stack effects of push, pop, CALL and RET are constrained by frames.walk.
"""
from collections import Counter

from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_MEM, X86_OP_REG


# Only integer and SSE2 data operations, internal branches and prefetch.
# Reject unmodeled implicit effects (including REP stores and system calls).
OPS = frozenset("""
    add and bsf bsr cmp imul inc lea mov movabs movaps movd movdqu movhlps
    movmskps movq movsxd movups movzx nop or packssdw packsswb pcmpeqd
    pcmpeqw pmovmskb por prefetcht0 pshufd pshuflw punpcklqdq shl shr
    shufps sub test xor
""".split())


def reference_row(register):
    return [
        (8,register), (8,register+" + 8"), (8,register+" + 0x10"),
        (4,register+" + 0x18"), (1,register+" + 0x1c"),
        (4,"r13 + 0x14"), (8,"rsp + 0x10"),
    ]


SIZES = [(4,"rbp + 0x1c"),(4,"rbp + 0x44")]
STORES = {
    "extract": [(4,"rsp + 0xc")],
    "append": SIZES + [(4,"rdi + rsi*4"),(16,"rdi + rcx"),(16,"rsp + 0x10")],
    # One size update per vector/scalar arm. Both arms start at the same
    # record address. Only the vector arm writes the next three rows.
    "filter": SIZES * 2 + [
        (4,"r8 + rdx*4"), (16,"r8 + rdx*4"), (16,"r9 + r13"), (16,"r9 + r13"),
        (16,"r9 + r13 + 0x10"), (16,"r9 + r13 + 0x20"), (16,"r9 + r13 + 0x30"),
    ],
    "link": reference_row("rdi"),
    "retain": reference_row("r9"),
    "mark_merge": [(4,"rax + rcx + 0xa8")],
    "mark_scale": [(4,"rax + rcx + 0xa8")],
    "visibility": [(8,"rsp + 0x10")],
    "merge_append": [
        (4,"rdi + rsi*4"),(4,"r12 + 0x1c"),(4,"r12 + 0x44"),
        (8,"rdi + rsi"),(8,"rdi + rsi + 8"),
    ],
}


def store(ins, *, leaf=False, call_site=False):
    op = ins.mnemonic
    if op == "nop":
        return None
    if leaf and op in ("push","pop","ret"):
        if op=="ret" and not ins.operands:
            return None
        if op!="ret" and ins.operands[0].type==X86_OP_REG:
            return None
    if op=="call" and call_site:
        return None
    if ins.group(CS_GRP_JUMP) and op.startswith("j"):
        return None
    if op not in OPS:
        raise ValueError((hex(ins.address),op,"unclassified instruction"))
    for operand in ins.operands:
        if operand.type==X86_OP_MEM and operand.mem.segment:
            raise ValueError((hex(ins.address),"segmented memory"))
    # Some disassemblers mark the destination of MOVUPS as a read. Use
    # Intel operand order and the opcode rather than the access flag.
    if not ins.operands or ins.operands[0].type!=X86_OP_MEM:
        return None
    if op in ("test","cmp","prefetcht0"):
        return None
    if op not in ("mov","movaps","movups","or"):
        raise ValueError((hex(ins.address),op,"unexpected store form"))
    return ins.operands[0].size, ins.op_str.split("[",1)[1].split("]",1)[0]


def verify(name, seen, *, strict=False, ordered=False, v11=False, native_snapshot=False):
    actual = Counter(x for x in seen if x is not None)
    expected = Counter(STORES.get(name, ()))
    if name == "append" and native_snapshot:
        del expected[(16,"rsp + 0x10")]
    if strict and name == "merge_append":
        del expected[(8,"rdi + rsi + 8")]
        expected.update([(4,"rdi + rsi + 8"),(4,"rdi + rsi + 0xc")])
    if (ordered or v11) and name == "filter":
        # The v11 fast copy is the scalar ordered loop with hoisted pointers:
        # one key, one key length, one record and one record length store.
        expected = Counter(SIZES+[(4,"r8 + rdx*4"),(16,"r9")])
    if actual!=expected:
        raise ValueError((name,"unexpected writes",actual-expected,"missing writes",expected-actual))
    return sum(actual.values())
