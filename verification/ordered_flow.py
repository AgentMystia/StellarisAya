"""Link the ordered lookup proof to the installed helper and its consumer.

The short-list filter may reject a real name match. Its result is only
equivalent *in the enclosing loop*. Check the membership test, purity of
the validity methods (contracts.py), and what survives the next iteration.
"""
from capstone.x86_const import X86_OP_MEM

if __package__:
    from .root_flow import require,take
else:
    from root_flow import require,take


def pointer_mask(dis,data,base=0x3829880):
    B=base-0x3829880
    """Propagate low/high dword provenance, independent of load and POR order."""
    values = {}
    for ins in dis.disasm(data[(0x3829930+B):(0x3829964+B)],(0x3829930+B)):
        left,right = ins.operands
        dest = ins.reg_name(left.reg)
        require(dest in ("xmm0","xmm1","xmm3"),"unexpected pointer scratch")
        if ins.mnemonic=="movdqu":
            mem = right.mem
            require(right.type==X86_OP_MEM and right.size==16 and not mem.segment and
                    ins.reg_name(mem.base)=="rdi" and ins.reg_name(mem.index)=="rax"
                    and mem.scale==8 and mem.disp in (-64,-48,-32,-16),"pointer window")
            values[dest] = ("raw",{(64+mem.disp)//8})
        elif ins.mnemonic=="pcmpeqd":
            require(ins.reg_name(right.reg)=="xmm2" and values[dest][0]=="raw","needle")
            values[dest] = ("match",values[dest][1])
        else:
            src = ins.reg_name(right.reg)
            require(ins.mnemonic=="por" and values[dest][0]==values[src][0]=="match",
                    "lane reduction")
            values[dest] = ("match",values[dest][1]|values[src][1])
    require(ins.address+ins.size==(0x3829964+B) and values["xmm0"]==("match",{0,2,4,6}),
            "incomplete pointer coverage")
    # Each load gives two low halves in lanes zero and two.  Nonzero
    # mask resumes at the *start* of the block, not at the next block.
    take(dis,data,(0x3829964+B),"movmskps r8d, xmm0","and r8d, 5",f"jne {(0x382999d+B):#x}")


def helper(dis,data,base=0x3829880):
    B=base-0x3829880
    def path(start,end,*ops):
        require(take(dis,data,start,*ops)==end,"unexpected helper boundary",hex(start))
    path((0x3829880+B),(0x38298B5+B),
         "mov eax, dword ptr [r8 + 0x29c]","test eax, eax",f"je {(0x3829af2+B):#x}",
         "push rbp","mov r11, rdx","push rbx","cmp eax, 4",f"ja {(0x3829a6b+B):#x}",
         "mov rbx, qword ptr [r8 + 0x290]","lea rax, [rax + rax*4]","mov r10d, esi",
         "add rbx, 8","lea rbp, [rbx + rax*8]",f"jmp {(0x38298cd+B):#x}")
    path((0x38298C0+B),(0x38298E3+B),
         "add rbx, 0x28","cmp rbp, rbx",f"je {(0x3829a63+B):#x}",
         "mov rsi, qword ptr [rbx]","test rsi, rsi",f"je {(0x38298c0+B):#x}",
         "cmp r10, 0x3f",f"jbe {(0x3829915+B):#x}","mov rdx, r10","xor r9d, r9d",f"jmp {(0x3829910+B):#x}")
    # An address comparison may prove presence. Exhausting an unsorted
    # probe can never prove absence. Always restart the linear scan at 0.
    path((0x38298F0+B),(0x3829922+B),
         "lea rax, [rdx + r9]","shr rax, 1","mov r8, qword ptr [rdi + rax*8]",
         "cmp rsi, r8",f"je {(0x38299a3+B):#x}","cmp r8, rsi",f"jb {(0x3829ae9+B):#x}","mov rdx, rax",
         "cmp r9, rdx",f"jb {(0x38298f0+B):#x}","movq xmm2, rsi","xor eax, eax",
         "punpcklqdq xmm2, xmm2",f"jmp {(0x382996e+B):#x}")
    path((0x3829AE9+B),(0x3829AF5+B),"lea r9, [rax + 1]",f"jmp {(0x3829910+B):#x}","xor eax, eax","ret")
    pointer_mask(dis,data,base)
    path((0x382996E+B),(0x3829989+B),
         "mov rdx, rax","lea rax, [rax + 8]","cmp r10, rax",f"jae {(0x3829930+B):#x}",
         "cmp rdx, r10",f"jae {(0x38298c0+B):#x}","cmp rsi, qword ptr [rdi + rdx*8]",f"je {(0x38299a3+B):#x}")
    path((0x3829990+B),(0x38299B1+B),
         "add rdx, 1","cmp r10, rdx",f"je {(0x38298c0+B):#x}","cmp rsi, qword ptr [rdi + rdx*8]",
         f"jne {(0x3829990+B):#x}","cmp rcx, qword ptr [rsi + 0x28]",f"jne {(0x38298c0+B):#x}",
         "xor eax, eax",f"jmp {(0x38299f8+B):#x}")
    # RBX denotes the current candidate. A failed byte comparison resumes
    # at exactly RBX + 1, including candidates in the middle of a block.
    path((0x38299C0+B),(0x3829A13+B),
         "mov rdx, qword ptr [rdi + rax*8 - 0x20]","cmp rcx, qword ptr [rdx + 0x28]",
         f"je {(0x3829a20+B):#x}","mov rdx, qword ptr [rdi + rax*8 - 0x18]",
         "cmp rcx, qword ptr [rdx + 0x28]",f"je {(0x3829ad0+B):#x}",
         "mov rdx, qword ptr [rdi + rax*8 - 0x10]","cmp qword ptr [rdx + 0x28], rcx",
         f"je {(0x3829ae0+B):#x}","mov rdx, qword ptr [rdi + rax*8 - 8]","add rbx, 3",
         "cmp qword ptr [rdx + 0x28], rcx",f"je {(0x3829a20+B):#x}","mov rbx, rax","add rax, 4",
         "cmp r10, rax",f"jae {(0x38299c0+B):#x}","cmp rbx, r10",f"je {(0x3829a63+B):#x}",
         "mov rdx, qword ptr [rdi + rbx*8]","cmp rcx, qword ptr [rdx + 0x28]",f"jne {(0x3829a5a+B):#x}")
    path((0x3829AD0+B),(0x3829AD9+B),"add rbx, 1",f"jmp {(0x3829a20+B):#x}")
    path((0x3829AE0+B),(0x3829AE9+B),"add rbx, 2",f"jmp {(0x3829a20+B):#x}")
    path((0x3829A20+B),(0x3829A37+B),"test rcx, rcx",f"je {(0x3829a65+B):#x}","mov rax, qword ptr [rdx + 0x20]",
         "mov r8, rcx","mov rsi, r11","cmp rcx, 7",f"ja {(0x3829a52+B):#x}",f"jmp {(0x3829a85+B):#x}")
    path((0x3829A40+B),(0x3829A79+B),
         "sub r8, 8","add rax, 8","add rsi, 8","cmp r8, 7",f"jbe {(0x3829a80+B):#x}",
         "mov r9, qword ptr [rsi]","cmp qword ptr [rax], r9",f"je {(0x3829a40+B):#x}",
         "lea rax, [rbx + 1]","cmp rax, r10",f"jb {(0x38299f8+B):#x}",
         "xor edx, edx","mov rax, rdx","pop rbx","pop rbp","ret",
         "mov r10d, esi","test r10, r10",f"jne {(0x38299ad+B):#x}",f"jmp {(0x3829a63+B):#x}")
    path((0x3829A80+B),(0x3829A8A+B),"test r8, r8",f"je {(0x3829a65+B):#x}","xor r9d, r9d",f"jmp {(0x3829aa9+B):#x}")
    path((0x3829AA0+B),(0x3829AC3+B),
         "add r9, 1","cmp r8, r9",f"je {(0x3829a65+B):#x}","movzx ebp, byte ptr [rsi + r9]",
         "cmp byte ptr [rax + r9], bpl",f"je {(0x3829aa0+B):#x}","lea rax, [rbx + 1]",
         "cmp rax, r10",f"jb {(0x38299f8+B):#x}",f"jmp {(0x3829a63+B):#x}")
    # The fall-through to compare crosses padding. A hidden redirect or
    # a store here would invalidate the candidate-order invariant.
    for lo,hi in (((0x3829989+B),(0x3829990+B)),((0x3829A13+B),(0x3829A20+B))):
        pad = list(dis.disasm(data[lo:hi],lo))
        require(pad and all(i.mnemonic=="nop" for i in pad) and
                pad[-1].address+pad[-1].size==hi,"non-neutral lookup padding")


def consumer(dis,data):
    # Same adjusted owner and row layout on both paths. At a match EDX
    # is -index mod 2^32. It cannot equal 1 for an index < INT_MAX.
    take(dis,data,0x107614D,"add qword ptr [rsp + 0x18], 0x40",
         "mov dword ptr [rsp + 0x10], edx","mov qword ptr [rsp + 0x50], rax")
    take(dis,data,0x1076160,"mov qword ptr [rsp + 0x58], rcx","mov al, byte ptr [rcx]",
         "mov byte ptr [rsp + 0xf], al","lea rdi, [rsp + 0xf]","call 0xb35b00",
         "mov dword ptr [rsp + 0x14], eax","lea rdi, [rsp + 0x14]","call 0xb32940",
         "mov rbx, rax","lea rbp, [rsp + 0x20]","mov rdi, rbp",
         "lea rsi, [rip + 0x2821eb7]","call 0x34b0220","mov rdi, rbp","mov rsi, rbx",
         "call 0x34b1c80")
    # Neither address passed by the outer loop exposes the high bytes
    # of the result slot to an opaque helper.
    take(dis,data,0xB35B00,"movsx rcx, byte ptr [rdi]","mov eax, 0x165","cmp rcx, 3",
         "ja 0xb35b19","lea rax, [rip + 0x2d3157a]","mov eax, dword ptr [rax + rcx*4]","ret")
    take(dis,data,0xB32940,"mov edi, dword ptr [rdi]","jmp 0x354a610")
    take(dis,data,0x10761A5,"mov rax, qword ptr [rip + 0x3a4ed7c]",
         "mov ebx, dword ptr [rax + 0x4c]","test ebx, ebx","jle 0x1076240")
    take(dis,data,0x1A3D020,"add rdi, 0x288","jmp 0x11ef520")
    take(dis,data,0x11EF520,"mov eax, dword ptr [rdi + 0x14]","test eax, eax",
         "jle 0x11ef552","mov rcx, qword ptr [rdi + 8]","neg rax","add rcx, 8",
         "xor edx, edx","nop word ptr cs:[rax + rax]","nop","cmp qword ptr [rcx], rsi",
         "je 0x11ef555","add rdx, -1","add rcx, 0x28","cmp rax, rdx","jne 0x11ef540",
         "xor eax, eax","ret","cmp edx, 1","setne al","ret")
    # The null and disabled cases can suppress the native membership
    # call. An unsuccessful call zero-extends one byte into a private
    # four-byte slot. That slot is read in full only after a success.
    take(dis,data,0x1076230,"cmp byte ptr [r14 + 0x71], 1","jne 0x1076247",
         "nop word ptr [rax + rax]","mov r14, qword ptr [rip + 0x3a4cd29]",
         "mov rax, qword ptr [r14]","mov rdi, r14","call qword ptr [rax + 0x10]",
         "mov bl, 1","test al, al","je 0x107627b","mov rdi, qword ptr [rsp + 0x18]",
         "mov rsi, r14","call 0x1a3d020","mov ebx, eax","xor bl, 1",
         "movzx ecx, byte ptr [rsp + 0x10]","movzx edx, byte ptr [rsp + 0xf]",
         "test al, al","cmove edx, ecx","mov dword ptr [rsp + 0x10], edx",
         "mov rsi, qword ptr [rsp + 0x30]","lea rax, [rsp + 0x40]","cmp rsi, rax",
         "je 0x107629d","mov rdx, qword ptr [rsp + 0x40]","add rdx, 1",
         "lea rdi, [rsp + 0x20]","call 0x34a1470","test bl, bl","je 0x10762bc",
         "mov rcx, qword ptr [rsp + 0x58]","add rcx, 1","mov rax, qword ptr [rsp + 0x50]",
         "cmp rcx, rax","jne 0x1076160","mov cl, 4","jmp 0x10762c2",
         "mov eax, dword ptr [rsp + 0x10]","mov ecx, eax","mov eax, ecx","add rsp, 0x68",
         "pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")
    take(dis,data,0x118E730,"cmp byte ptr [rdi + 0x71], 0","sete al","ret")
    take(dis,data,0xA34FE0,"xor eax, eax","ret")


def first(image, dis):
    """Address of the linked C++ leaf, read from the patched rarity call."""
    call = next(dis.disasm(image[0x10761CC:0x10761D1], 0x10761CC))
    require(call.mnemonic == "call", "rarity leaf call")
    return call.operands[0].imm


def verify(dis,stock,release,elf,base=0x3829880):
    # The unchecked external operation is the ABI byte comparison, not
    # an application callback. It must be pure and implement bcmp.
    jump = next(dis.disasm(stock[0x8023E0:0x8023F0],0x8023E0))
    require((jump.mnemonic,jump.op_str)==("jmp","qword ptr [rip + 0x3fc4e0a]"),"bcmp PLT")
    rel = elf.get_section_by_name(".rela.plt")
    syms = elf.get_section(rel["sh_link"])
    refs = [(r["r_info_type"],syms.get_symbol(r["r_info_sym"]).name)
            for r in rel.iter_relocations() if r["r_offset"]==jump.address+jump.size+jump.disp]
    require(refs==[(7,"bcmp")],"byte comparison symbol")
    take(dis,stock,0x10761B7,"mov r13, qword ptr [rax + 0x40]","mov rax, qword ptr [rsp + 0x30]",
         "mov qword ptr [rsp + 0x60], rax","mov rbp, qword ptr [rsp + 0x38]",
         "xor r12d, r12d","jmp 0x1076200","nop","cmp r15, -0x7fffffff",
         "mov rax, 0xffffffff80000000","cmovl r15, rax","cmp r15, 0x7fffffff",
         "mov eax, 0x7fffffff","cmovge r15d, eax","test r15d, r15d","je 0x1076230",
         "add r12, 1","cmp rbx, r12","je 0x1076240","mov r14, qword ptr [r13 + r12*8]",
         "mov rdx, qword ptr [r14 + 0x28]","mov r15, rdx","sub r15, rbp","cmova rdx, rbp",
         "test rdx, rdx","je 0x10761d0","mov rdi, qword ptr [r14 + 0x20]",
         "mov rsi, qword ptr [rsp + 0x60]","call 0x8023e0","test eax, eax",
         "jne 0x10761f7","jmp 0x10761d0")
    take(dis,release,0x10761B7,"mov rdi, qword ptr [rax + 0x40]","mov esi, ebx",
         "mov rdx, qword ptr [rsp + 0x30]","mov rcx, qword ptr [rsp + 0x38]",
         "mov r8, qword ptr [rsp + 0x18]",f"call {base:#x}","test rax, rax",
         "je 0x1076240","mov r14, rax","jmp 0x1076230")
    require(stock[0x1076110:0x10761B7]==release[0x1076110:0x10761B7],"outer key loop")
    for data in stock,release:
        consumer(dis,data)
    helper(dis,release,base)
