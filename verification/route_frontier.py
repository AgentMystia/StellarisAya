"""Replay the two 2200 discriminants against the actual unmodified and J images."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from struct import unpack_from

import capstone
from elftools.elf.elffile import ELFFile

from patcher import unwind
from . import fixed_predicates, fleet_sequence as order
from .stock_closure import identities
from .change_scope import require, sha

PRODUCER = 0x1A9763C
ROUTINES = {0x191BD20:0x191D009,0x194F060:0x194F0B3,0x194F0C0:0x194FF44,
            0x194C650:0x194C8FB,0x1A975E0:0x1A976CA,0x1A8ACF0:0x1A8B033,
            0x193B630:0x193BB07,0x193BB10:0x193BCE2}
EXPECT = {
    PRODUCER-3:"call qword ptr [rax + 0x20]",
    0x191BD2A:"sub rsp, 0x158", 0x191CABC:"call 0x194f060",
    0x191CAB4:"lea rsi, [rsp + 0x58]", 0x191CAAC:"lea rdi, [rsp + 0x90]",
    0x191CAC1:"cmp dword ptr [rsp + 0xa4], 0",
    0x194F0D4:"mov qword ptr [rbp - 0x58], rcx",
    0x194F888:"mov edx, dword ptr [rcx + 0x10]",0x194F895:"call 0x194c650",
    0x194F9DB:"mov edx, dword ptr [rcx + 0x10]",0x194F9E8:"call 0x194c650",
    0x194C66D:"test edx, edx",0x194C66F:"jle 0x194c687",
    0x194F519:"mov qword ptr [rax + rdx*8], r13",
    0x194F578:"mov qword ptr [rax + rdx*8], r13",
    0x193BB81:"lea rdx, [rcx*8]"}


def semantics():
    """Unsigned low fields are external to the conditional address implication."""
    s = fixed_predicates.Solver()
    word = "((_ extract 31 0) x)"
    # TEST clears OF. JLE is ZF or SF != OF.
    predicate = f"(and (distinct {word} #x00000000) (= ((_ extract 31 31) x) #b0))"
    page = "(bvand ((_ extract 31 0) x) #xfffff000)"
    address = f"(bvadd {page} #x{PRODUCER:08x})"
    replaced = f"(bvor (bvand {address} #xffffff00) (bvand ((_ extract 31 0) y) #x000000ff))"
    def positive(v):
        return f"(bvsgt {v} #x00000000)"
    statements = {
        "test_jle":f"(distinct {predicate} {positive(word)})",
        "known_nonzero":f"(= {replaced} #x00000000)",
        "low_byte_any":f"(distinct {positive(address)} {positive(replaced)})",
        "wrong_unsigned":f"(distinct {predicate} (bvugt {word} #x00000000))",
        "wrong_other_source":f"(and (= ((_ extract 7 0) y) #x07) (distinct {positive(address)} {positive('((_ extract 31 0) y)')}))"}
    result = {}
    try:
        for k,expression in statements.items():
            status = s.result(expression)
            require(status == ("sat" if k.startswith("wrong_") else "unsat"), "signed route model")
            result[k] = dict(status=status, expression=sha(expression.encode()))
    finally:
        s.close()
    return result


def bound(blob):
    directory = dict(unwind.index(ELFFile(BytesIO(blob))))
    result, ops = {}, {}
    dis = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for a,b in ROUTINES.items():
        require(unpack_from("<I",blob,directory[a]+12)[0] == b-a, "route FDE extent")
        result[hex(a)] = dict(end=hex(b), body=sha(blob[a:b]))
        pos = a
        for pc,size,mnemonic,operands in dis.disasm_lite(blob[a:b],a):
            require(pc==pos, "route decode position")
            ops[pc] = mnemonic + " " + operands
            pos += size
        require(pos==b, "route decode")
    for pc,op in EXPECT.items():
        require(ops[pc] == op, "changed route discriminator or width")
    require([ops[pc] for pc in sorted(ops) if 0x191BD20<=pc<0x191BD2A] ==
            ["push "+r for r in ("rbp","r15","r14","r13","r12","rbx")], "plan stack")
    require(6*8 + 0x158 - 0x58 - 0x10 == 0x120, "query slot")
    return result


def verify(stock, product):
    ids = identities(stock,product)
    routines = bound(stock)
    require(routines == bound(product) and all(stock[a:b]==product[a:b] for a,b in ROUTINES.items()),
            "changed route or assignment routine")
    values = sorted({*(1<<k for k in range(32)),*(order.LIMIT-(1<<k) for k in range(32)),
                     *range(512),*range(order.LIMIT-511,order.LIMIT+1)})
    left, right = [order.run(data,values) for data in (stock,product)]
    require(left==right, "assignment replay changed")
    return dict(images=ids,intervals=routines,route=semantics(),assignment=order.formula(),
                tested_inputs=len(values),each=left,
                scope="matched inputs at the signed branch and the ordered assignment only")


if __name__=="__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("product", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.stock.read_bytes(),args.product.read_bytes()),sort_keys=True,indent=1))
