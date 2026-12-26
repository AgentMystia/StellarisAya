"""Bind the integer descent proof to all three coordinate loops in both ELFs.

Assume normal entry to the containing function, valid frame unwinding,
and ABI calls returning to their own continuations. The checked loops
themselves have no loads, stores, calls, or floating-point instructions.
"""
from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM


START,END = 0x1C2B850,0x1C2D38C
# n, compare, small-input case, signed divide, loop header, exit
LOOPS = {
    "root_a": ("rdi",0x1C2C6FD,0x1C2C744,0x1C2C710,0x1C2C72D,0x1C2C74C),
    "root_b": ("rcx",0x1C2BB5E,0x1C2BCE0,0x1C2BB80,0x1C2BBA1,0x1C2BCE9),
    "root_c": ("rcx",0x1C2CC5B,0x1C2CCB4,0x1C2CC80,0x1C2CC9D,0x1C2CCC4),
}


def require(value,*context):
    if not value:
        raise ValueError(*context)


def take(dis,image,pc,*expected):
    seq = list(dis.disasm(image[pc:pc+15*len(expected)],pc,count=len(expected)))
    require(len(seq)==len(expected),"short root sequence",hex(pc))
    for i,op in zip(seq,expected,strict=True):
        actual = (i.mnemonic+" "+i.op_str).strip()
        require(actual==op,"root instruction",hex(i.address),actual,op)
    return seq[-1].address+seq[-1].size


def check_entry(dis,image,elf,unwind,sites,redirects):
    addr,info = unwind._info(elf)
    offset = dict(unwind.index(elf))[START]
    frame = info._parse_entry_at(offset-addr)
    require(frame["initial_location"]==START and START+frame["address_range"]==END,
            "coordinate frame extent")
    code = {i.address:i for i in dis.disasm(image[START:END],START)}
    last = code[max(code)]
    require(last.address+last.size==END,"truncated coordinate frame")
    # A path jumping past CMP/JB could reach DIV with n=1. Check all
    # direct transfers, even those not reached by a particular fixture.
    for pc,i in code.items():
        if not i.group(CS_GRP_JUMP) and i.mnemonic!="call":
            continue
        if i.operands[0].type!=X86_OP_IMM:
            require(i.mnemonic=="call","indirect jump in coordinate frame",hex(pc))
            continue
        dest = i.operands[0].imm
        if i.mnemonic!="call":
            require(dest in code or redirects.get(pc)==dest,"unexpected root transfer",hex(pc))
        for name,(_,guard,*_) in LOOPS.items():
            require(not guard<dest<sites[name][2],"entry bypasses n >= 2",name,hex(pc))
    return len(code)


def verify(dis,stock,release,original,actual,unwind,sites):
    redirects = {}
    for name,(n,guard,small,wide,loop,exit_pc) in LOOPS.items():
        feature,pc,end,hit,miss = sites[name]
        require(feature=="roots" and end==hit==miss,"seed continuation",name)
        require(take(dis,stock,pc,f"mov rdx, {n}","shr rdx, 1")==end,"native seed")
        reg = "ebx" if name=="root_a" else "r10d"
        extra = ("lea r11, [rip + 0x1eca9a4]",) if name=="root_c" else ()
        short_extra = ("lea r11, [rip + 0x1eca954]",) if name=="root_c" else ()
        for image in stock,release:
            require(take(dis,image,guard,f"cmp {n}, 2",f"jb {small:#x}")==pc,"root guard")
            require(take(dis,image,small,f"mov rsi, {n}",f"mov {reg}, 0xb504f333",
                         *short_extra)==exit_pc,"zero or one bypass")
            take(dis,image,end,f"mov {reg}, 0xb504f333",*extra,f"jmp {loop:#x}")
            # The input survives. RSI and RAX are defined before use.
            # Both divisions reach the same addition and comparison.
            total = take(dis,image,wide,f"mov rax, {n}","cqo","idiv rsi")
            require(take(dis,image,total,"add rax, rsi","mov rdx, rax","shr rdx, 0x3f",
                         "add rdx, rax","sar rdx, 1","cmp rdx, rsi",
                         f"jge {exit_pc:#x}")==loop,"descent branch")
            take(dis,image,loop,"mov rsi, rdx",f"mov rax, {n}","or rax, rdx","shr rax, 0x20",
                 f"jne {wide:#x}",f"mov eax, e{n[1:]}","xor edx, edx","div esi",
                 f"jmp {total:#x}")
            take(dis,image,exit_pc,"test rsi, rsi")
        jump = next(dis.disasm(release[pc:end],pc))
        require(jump.mnemonic=="jmp" and jump.operands[0].type==X86_OP_IMM,"seed redirect")
        start = redirects[pc] = jump.operands[0].imm
        fallback = start+0x2c
        require(take(dis,release,start,f"mov rdx, {n}","test rdx, rdx",f"jle {fallback:#x}",
                     "mov rsi, rcx","bsr rcx, rdx","shr ecx, 1","inc ecx","mov eax, 1",
                     "shl rax, cl","shr rdx, cl","add rdx, rax","shr rdx, 1",
                     "mov rcx, rsi",f"jmp {end:#x}")==fallback,"fallback boundary")
        take(dis,release,fallback,"shr rdx, 1",f"jmp {end:#x}")
    left = check_entry(dis,stock,original,unwind,sites,{})
    right = check_entry(dis,release,actual,unwind,sites,redirects)
    return dict(loops=len(LOOPS),original_instructions=left,release_instructions=right)
