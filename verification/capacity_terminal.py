"""Leave exhaustion in-line, including each count's actual empty-input continuation."""
from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM
from struct import pack

from . import capacity_order as cap, capacity_order_paths as prior
from .root_flow import require


DD_ZERO, DD_EMPTY = 0x14e7ac3, 0x14e7b07
DE_ZERO, DE_ADD = 0x14e7c76, 0x14e7c78
DE_SKIP, DE_CALL = 0x14e7c02, 0x14e7c7f
LAST_ZERO = 0x14e7f5d
RELAY = dict(dd=0x14e7af8, de=0x14e7cd2, last=0x14e7f58)
DONE = dict(dd=0x14e7b5d, de=DE_ZERO, last=0x14e7f66)
rel, jump = cap.rel, cap.jump


def reroute(op,dest):
    require(op.imm_size in (1,4) and op.imm_offset+op.imm_size==op.size, "not relative")
    return bytes(op.bytes[:op.imm_offset])+pack("<b" if op.imm_size==1 else "<i",dest-op.address-op.size)


def fragment(raw):
    cap.changes(raw)
    start,stop = 0x14e72b0,0x14e7f68
    old = {}
    prior.decode(old,raw[start:stop],start)
    def incoming(code):
        return {pc:op.operands[0].imm for pc,op in code.items()
                if op.group(CS_GRP_JUMP) and op.operands[0].type==X86_OP_IMM}
    edits = {}
    for name,s in cap.SITES.items():
        a,relay = s.head+13,RELAY[name]
        full = raw[a:a+3]
        if name=="last":
            # A zero high byte includes all short tables. Full-width CMP
            # supplies the status even when DH repeats after 16384 entries.
            body = bytes.fromhex("84f6")+rel(a+2,relay,0x75)+full+rel(a+7,s.head,0x75)
        else:
            body = s.low+rel(a+2,s.head,0x7f)+full+rel(a+7,relay,0x75)
        if name!="de":
            body += rel(a+9,s.miss)
        require(len(body)==(9 if name=="de" else 11),"branch bytes")
        edits[a] = body
        edits[relay] = jump(relay,s.dest)

    # LEA and both constant moves leave the signed length TEST intact.
    # Only positive counts load the pointer and clear the cursor.
    edits[0x14e7ab2] = rel(0x14e7ab2,DD_ZERO,0x7e)
    edits[0x14e7abb] = bytes.fromhex("488d048500000000")
    edits[DD_ZERO] = (raw[0x14e7ac4:0x14e7ad4]+rel(0x14e7ad3,DD_EMPTY-3,0x7e)
                      +raw[0x14e7abf:0x14e7ac4]+raw[0x14e7c3a:0x14e7c40])
    edits[0x14e7afd] = bytes.fromhex("0f1f8000000000 4531ff")

    # The entry to the sum moves by four bytes. Its zero and nonzero cases
    # still meet the original skip path or the same recursive CALL.
    edits[0x14e7c3a] = rel(0x14e7c3a,0x14e7c40)+b"\x31\xed"+rel(0x14e7c3e,DE_ADD)
    edits[0x14e7c4f] = rel(0x14e7c4f,DE_ZERO,0x7e)
    edits[DE_ZERO] = raw[cap.MISS_DE:0x14e7c77]+rel(DE_ADD+3,DE_SKIP,0x74)+rel(DE_ADD+5,0x14e7cd7)
    edits[0x14e7cd7] = raw[0x14e7c79:DE_CALL]+rel(0x14e7cdd,DE_CALL)+b"\x90"
    targets = incoming(old)
    joins = [pc for pc,dest in targets.items() if dest==cap.JOIN_DE]
    require(joins and all(0x14e7ce0<=pc<0x14e7d28 for pc in joins),"unexpected sum entry",joins)
    for pc in joins:
        edits[pc] = reroute(old[pc],DE_ADD)

    # The negative DD case has already loaded RAX. Reuse its identical
    # TEST and branch pair without moving any memory access or its flags.
    edits[0x14e7edf] = rel(0x14e7edf,LAST_ZERO,0x7e)
    edits[0x14e7f53] = jump(0x14e7f53,0x14e7b6c)
    edits[LAST_ZERO] = b"\x31\xc0"+rel(LAST_ZERO+2,0x14e7f66)
    image = cap.page(raw,edits)
    changed = {a+i for a,payload in edits.items() for i in range(len(payload))}
    bypass = {pc:dest for pc,dest in targets.items() if dest in changed and pc not in edits}
    require(not bypass,"missed branch to altered instruction",bypass)
    linked = {}
    prior.decode(linked,image[start-cap.ORIGIN:stop-cap.ORIGIN],start)
    def observable(code):
        return {pc:bytes(op.bytes) for pc,op in code.items() if op.mnemonic=="call" or
                (op.mnemonic not in ("nop","lea") and any(x.type==X86_OP_MEM for x in op.operands))}
    accesses = observable(old)
    require(accesses==observable(linked), "changed memory instruction or call")
    require(linked[0x14e7ab0].mnemonic=="test" and linked[0x14e7ab0].op_str=="eax, eax" and
            linked[0x14e7ab4].mnemonic=="mov" and linked[0x14e7ab4].size==7,
            "length flags before positive path")
    for pc,new in ((0x14e7ab2,DD_ZERO),(0x14e7c4f,DE_ZERO),(0x14e7edf,LAST_ZERO)):
        require(linked[pc].mnemonic==old[pc].mnemonic=="jle" and linked[pc].operands[0].imm==new,
                "wrong signed length branch")
    for pc,dest in incoming(linked).items():
        if start<=dest<stop:
            require(dest in linked, "mid-instruction edge", hex(pc),hex(dest))
    for pc in joins:
        require(incoming(linked)[pc]==DE_ADD and old[pc].mnemonic==linked[pc].mnemonic,"sum relocation")
    return image,dict(joins=[hex(pc) for pc in joins],instructions=len(linked),unchanged=len(accesses),
                      edits={hex(pc):len(v) for pc,v in sorted(edits.items())})
