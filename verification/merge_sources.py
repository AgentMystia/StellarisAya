"""Relate direct calls to the two marker sites, masks and named sources.

Only normal machine-code entries, stable definitions and live source
rows are in scope. A recognized static slot names the source object.
Its contents and aliases are separate premises, never inferred from a
hardcoded list of row IDs. Keep direct calls to the scalar helper separate.
"""
from bisect import bisect_right
from collections import defaultdict,deque
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys

from capstone import CS_AC_WRITE, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if __package__:
    from . import append_alias,search
    from .contracts import register,units,access
    from .flag_consumers import dis,transfers,unwind
    from .root_flow import require,take
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import append_alias,search
    from contracts import register,units,access
    from flag_consumers import dis,transfers,unwind
    from root_flow import require,take


MERGE,SCALE,END = 0xA37C90,0xA37FC0,0xA381B7
REGISTRY = 0x4AC4F28
MASK = 0xffffffff
CATEGORIES = (0x50000,0x100,0x100)
SAVED = set("rbp rbx r12 r13 r14 r15 rsp".split())
SWITCH = {0x146B456:(0x146B43A,3,4,"rcx"),
          0x146B695:(0x146B679,2,5,"rcx"),
          0x146BF25:(0x146BF09,2,5,"rdx")}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def code(data,lo,hi):
    result = {i.address:i for i in dis.disasm(data[lo:hi],lo)}
    require(result and max(result)+result[max(result)].size==hi,"partial frame",hex(lo))
    return result


def names(data):
    # Each lookup receives the address of its own pointer-sized slot.
    # The first equal name wins. An invalid first match or a miss selects
    # the fallback. No match is assumed for a modified database.
    at = take(dis,data,0x118D3D0,"push rbp","push r15","push r14","push r13","push r12",
              "push rbx","sub rsp, 0x1e8","mov rbx, rdi","add rdi, 0x468","xor edx, edx",
              "xor ecx, ecx","xor r8d, r8d","call 0xb322d0")
    out = {}
    while at<0x118DEDB:
        slot,key = list(dis.disasm(data[at:at+16],at,count=2))
        require(key.operands[1].type==X86_OP_MEM and key.operands[1].mem.base==X86_REG_RIP,
                "not a name literal",hex(at))
        at = take(dis,data,at,f"lea rsi, [rbx + {slot.disp:#x}]",
                  f"lea rdx, [rip + {key.disp:#x}]","mov rdi, rbx","call 0x118d1b0")
        ptr = key.address+key.size+key.disp
        name = data[ptr:data.index(b"\0",ptr)]
        require(slot.disp not in out and re.fullmatch(rb"[a-z0-9_]+",name),"slot or key",hex(at))
        out[slot.disp] = name.decode("ascii")
    require(at==0x118DEDB and set(out)==set(range(0x70,0x468,8))
            and len(set(out.values()))==127,"static slots")
    take(dis,data,0x118D1B0,"push rbp","push r15","push r14","push r13","push r12","push rbx",
         "sub rsp, 0x1a8","mov r14, rdx","mov rbp, rsi","mov rbx, rdi","lea rdi, [rsp + 0x18]",
         "mov rsi, rdx","call 0x34b0220","mov eax, dword ptr [rbx + 0x4c]",
         "mov qword ptr [rsp + 0x10], rax","test eax, eax","jle 0x118d277",
         "mov qword ptr [rsp], rbp","mov qword ptr [rsp + 8], r14",
         "mov rbp, qword ptr [rbx + 0x40]","mov r13, qword ptr [rsp + 0x28]",
         "mov r14, qword ptr [rsp + 0x30]","xor r15d, r15d","jmp 0x118d242")
    take(dis,data,0x118D210,"cmp r12, -0x7fffffff","mov rax, 0xffffffff80000000","cmovl r12, rax",
         "cmp r12, 0x7fffffff","mov eax, 0x7fffffff","cmovge r12d, eax","test r12d, r12d",
         "je 0x118d27e","add r15, 1","cmp qword ptr [rsp + 0x10], r15","je 0x118d26c",
         "mov rbx, qword ptr [rbp + r15*8]","mov rdx, qword ptr [rbx + 0x28]",
         "mov r12, rdx","sub r12, r14","cmova rdx, r14","test rdx, rdx","je 0x118d210",
         "mov rdi, qword ptr [rbx + 0x20]","mov rsi, r13","call 0x8023e0","test eax, eax",
         "jne 0x118d237","jmp 0x118d210","mov r14, qword ptr [rsp + 8]","mov rbp, qword ptr [rsp]",
         "jmp 0x118d28d","mov r13, qword ptr [rsp + 0x28]","jmp 0x118d28d",
         "cmp byte ptr [rbx + 0x71], 1","mov r14, qword ptr [rsp + 8]",
         "mov rbp, qword ptr [rsp]","jne 0x118d294","mov rbx, qword ptr [rip + 0x3935cdc]",
         "mov qword ptr [rbp], rbx")
    return out


def graph(data,c,readonly):
    edges,parents = defaultdict(set),defaultdict(set)
    switches = {}
    lo,hi = min(c),max(c)+c[max(c)].size
    for pc,i in c.items():
        if i.group(CS_GRP_JUMP):
            target = i.operands[0]
            if target.type==X86_OP_IMM:
                if lo<=target.imm<hi:
                    edges[pc].add(target.imm)
                else:
                    require(i.mnemonic=="jmp","external conditional",hex(pc))
            else:
                require(pc in SWITCH,"unexpected computed jump",hex(pc))
                start,bias,n,dest = SWITCH[pc]
                lea = pc-14
                offset = c[lea].disp
                end = take(dis,data,start,f"add r12d, -{bias}",f"cmp r12d, {n-1}","ja 0x146c165",
                      f"lea rax, [rip + {offset:#x}]",f"movsxd {dest}, dword ptr [rax + r12*4]",
                      f"add {dest}, rax",f"jmp {dest}")
                table = lea+c[lea].size+offset
                require(end==pc+i.size and any(a<=table and table+4*n<=b for a,b in readonly),
                        "unprotected dispatch",hex(pc))
                switches[pc] = tuple(table+x for x in struct.unpack_from(f"<{n}i",data,table))
                edges[pc].update(switches[pc])
        if not i.group(CS_GRP_RET) and i.mnemonic!="jmp" and pc+i.size<hi:
            edges[pc].add(pc+i.size)
        for q in edges[pc]:
            require(q in c,"non-instruction target",hex(pc),hex(q))
            parents[q].add(pc)
    for tail in switches:
        for pc in c:
            if SWITCH[tail][0]<pc<=tail:
                require(len(parents[pc])==1 and all(q+c[q].size==pc for q in parents[pc]),
                        "bypassed table guard",hex(pc))
    return edges,switches


def shifted(value,n):
    if value is None or value[0]=="int":
        return None
    tag,base = value
    if n==0:
        return value
    if tag=="slot":
        return ("source",base) if n==0x78 else None
    if tag=="source":
        return None
    return tag,base+n


def location(i,m,state):
    if m.segment or m.index or i.addr_size!=8:
        return None
    if m.base==X86_REG_RIP:
        return "global",i.address+i.size+m.disp
    return shifted(state.get(i.reg_name(m.base)),m.disp)


def value(i,op,state):
    if op.type==X86_OP_IMM:
        return "int",op.imm&MASK
    if op.type==X86_OP_REG:
        if op.size<4:
            return None
        x = state.get(register(i.reg_name(op.reg)))
        return x if x and (op.size==8 or x[0]=="int") else None
    if op.type!=X86_OP_MEM or op.size!=8:
        return None
    addr = location(i,op.mem,state)
    if addr==("global",REGISTRY):
        return "registry",0
    if addr and addr[0]=="registry" and addr[1] in range(0x70,0x468,8):
        return "slot",frozenset({addr[1]})
    if addr and addr[0]=="stack":
        return state.get(addr[1])
    return None


def transfer(i,state):
    # Keyed stack slots are exact eight-byte private spills relative to
    # the entry RSP. Forget them at an unbounded indexed frame write.
    if i.mnemonic=="call":
        return {k:v for k,v in state.items() if k in SAVED or isinstance(k,int)}
    out = dict(state)
    for reg in i.regs_access()[1]:
        out.pop(register(i.reg_name(reg)),None)
    if i.mnemonic=="nop":
        return state
    if i.mnemonic in ("push","pop"):
        if "rsp" in state:
            push = i.mnemonic=="push"
            sp = shifted(state["rsp"],-8 if push else 8)
            require(sp and sp[0]=="stack" and i.operands[0].size==8,"unexpected stack operand")
            out["rsp"] = sp
            if push:
                for k in list(out):
                    if isinstance(k,int) and abs(k-sp[1])<8:
                        del out[k]
        return out
    for op in i.operands:
        if op.type!=X86_OP_MEM or not op.access&CS_AC_WRITE:
            continue
        addr = location(i,op.mem,state)
        if addr and addr[0]=="stack":
            for k in list(out):
                if isinstance(k,int) and k<addr[1]+op.size and addr[1]<k+8:
                    del out[k]
        elif op.mem.index and state.get(i.reg_name(op.mem.base),("",))[0]=="stack":
            out = {k:v for k,v in out.items() if not isinstance(k,int)}
    if len(i.operands)!=2:
        return out
    dest,src = i.operands
    if dest.type==X86_OP_MEM and dest.size==8 and i.mnemonic=="mov":
        addr = location(i,dest.mem,state)
        x = value(i,src,state)
        if addr and addr[0]=="stack" and x and x[0] in ("registry","slot","source"):
            out[addr[1]] = x
        return out
    if dest.type!=X86_OP_REG or dest.size not in (4,8):
        return out
    reg = register(i.reg_name(dest.reg))
    x = None
    if i.mnemonic in ("mov","movabs"):
        x = value(i,src,state)
    elif i.mnemonic=="lea" and dest.size==8:
        x = location(i,src.mem,state)
    elif i.mnemonic=="xor" and src.type==X86_OP_REG and src.reg==dest.reg:
        x = ("int",0)
    elif i.mnemonic in ("add","sub") and src.type==X86_OP_IMM and dest.size==8:
        x = shifted(state.get(reg),src.imm if i.mnemonic=="add" else -src.imm)
    if x and (dest.size==8 or x[0]=="int"):
        out[reg] = x
    return out


def join(left,right):
    # If every incoming edge supplies a named object, retain all choices.
    result = {}
    for k in left.keys() & right.keys():
        a,b = left[k],right[k]
        if a==b:
            result[k] = a
        elif a[0]==b[0] and a[0] in ("slot","source"):
            result[k] = (a[0],a[1]|b[1])
    return result


def reaching(c,edges):
    pending = deque([min(c)])
    states = {min(c):{"rsp":("stack",0)}}
    while pending:
        pc = pending.popleft()
        after = transfer(c[pc],states[pc])
        for dest in sorted(edges[pc]):
            incoming = states.get(dest)
            if incoming is not None:
                merged = join(incoming,after)
                if incoming==merged:
                    continue
            else:
                merged = after
            states[dest] = merged
            pending.append(dest)
    return states


def gates(stock,product):
    # Both lookup loops and the unit append share these frames with the
    # markers. Bind their established contracts before using the common
    # scalar control flow. Reject any difference outside the five edits.
    sites = append_alias.patch.SITES
    scalar = append_alias.scalar(stock,product,"merge")
    for site,lo,hi in (("combine",MERGE,SCALE),("scale",SCALE,END)):
        loop = search.verify(dis,stock,product,sites[site])
        search.verify_entry(dis.disasm(stock[lo:hi],lo),sites[site][1],loop)
    intervals = [(0xA37D20,0xA37D25),(0xA37D66,0xA37D71),(0xA37DD0,0xA37DD5),
                 (0xA38010,0xA38019),(0xA380F9,0xA38104)]
    require([sites[k][1:3] for k in ("merge_append","mark_merge","combine","scale","mark_scale")]
            ==intervals,"merge layout")
    start = MERGE
    for lo,hi in intervals:
        require(stock[start:lo]==product[start:lo],"changed merge path",hex(start))
        start = hi
    require(stock[start:END]==product[start:END],"changed marker exit")
    for pc,new in ((0xA37D66,0x5910F00),(0xA380F9,0x5910F40)):
        end = pc+11
        order = "rax + rcx" if pc==0xA37D66 else "rcx + rax"
        take(dis,stock,pc,f"or dword ptr [{order} + 0xa8], 0x20000000")
        require(take(dis,product,pc,f"jmp {new:#x}",*(["nop"]*6))==end,"marker length")
        take(dis,product,new,"test dword ptr [rax + rcx + 0xa8], 0x20000000",
             f"jne {end:#x}","or dword ptr [rax + rcx + 0xa8], 0x20000000",f"jmp {end:#x}")
    take(dis,stock,MERGE,"push rbp","push r15","push r14","push r13","push r12","push rbx",
         "sub rsp, 0x58","mov r13d, r9d","mov ebp, r8d","mov qword ptr [rsp + 0x30], rcx",
         "mov r14, rdx","mov rbx, rsi","mov r12, rdi","mov rax, qword ptr [rsi]",
         "mov rdi, rsi","call qword ptr [rax + 0x48]","test al, al","jne 0xa37f5a",
         "movsxd r15, dword ptr [rbx + 0x44]","test r15, r15","je 0xa37f5a",
         "mov qword ptr [rsp + 0x40], r14","and ebp, dword ptr [r12 + 0xac]",
         "mov qword ptr [rsp + 0x38], rbx","mov r14, qword ptr [rbx + 0x38]","shl r15, 4",
         "mov rax, qword ptr [rip + 0x3d8f847]","cmp qword ptr [rsp + 0x30], 0x186a0",
         "jne 0xa37df1","add r15, r14","lea rcx, [r12 + 8]","mov qword ptr [rsp + 0x50], rcx",
         "lea rcx, [r12 + 0x30]","mov qword ptr [rsp + 0x48], rcx","xor r8d, r8d","jmp 0xa37d7e")
    take(dis,stock,0xA37D20,"mov rdi, qword ptr [rsp + 0x50]","lea rbx, [rsp + 0x18]",
         "mov rdx, rbx","call 0xa2b210","mov rax, qword ptr [r14]",
         "mov qword ptr [rsp + 0x28], rax","mov esi, dword ptr [r12 + 0x44]",
         "mov rdi, qword ptr [rsp + 0x48]","mov rdx, rbx","lea rcx, [rsp + 0x28]",
         "call 0xa381c0","mov r8b, 1","movsxd rcx, dword ptr [r14 + 8]",
         "mov rax, qword ptr [rip + 0x3d8f7d9]","imul rcx, rcx, 0xb0")
    take(dis,stock,0xA37D71,"add r14, 0x10","cmp r14, r15","je 0xa37e41",
         "movsxd rcx, dword ptr [r14 + 8]","imul rdx, rcx, 0xb0",
         "mov edx, dword ptr [rax + rdx + 0x9c]","test edx, ebp","je 0xa37d71",
         "mov esi, edx","and esi, r13d","jne 0xa37d71","mov r8b, 1",
         "test dword ptr [r12 + 0xac], edx","je 0xa37d71","mov dword ptr [rsp + 0x18], ecx",
         "mov esi, dword ptr [r12 + 0x1c]","test esi, esi","jle 0xa37d20",
         "mov rdi, qword ptr [r12 + 0x10]","lea rbx, [rsi*4]","xor edx, edx",
         "nop dword ptr [rax + rax]","cmp dword ptr [rdi + rdx], ecx","je 0xa37de3",
         "add rdx, 4","cmp rbx, rdx","jne 0xa37dd0","jmp 0xa37d20",
         "mov rcx, qword ptr [r12 + 0x38]","mov rsi, qword ptr [r14]",
         "add qword ptr [rcx + rdx*4], rsi","jmp 0xa37d71","xor r8d, r8d","jmp 0xa37e0a")
    take(dis,stock,0xA37E00,"add r14, 0x10","add r15, -0x10","je 0xa37e41",
         "movsxd rcx, dword ptr [r14 + 8]","imul rcx, rcx, 0xb0",
         "mov ecx, dword ptr [rax + rcx + 0x9c]","test ecx, ebp","je 0xa37e00",
         "and ecx, r13d","jne 0xa37e00","mov rdi, r12","mov rsi, r14",
         "mov rdx, qword ptr [rsp + 0x30]","call 0xa37fc0","mov r8b, 1",
         "mov rax, qword ptr [rip + 0x3d8f6f9]","jmp 0xa37e00")
    take(dis,stock,SCALE,"push r15","push r14","push rbx","sub rsp, 0x10",
         "mov r15, rdx","mov r14, rsi","movsxd rax, dword ptr [rsi + 8]",
         "mov rcx, qword ptr [rip + 0x3d8f55e]","imul rdx, rax, 0xb0",
         "mov esi, dword ptr [rdi + 0xac]","test dword ptr [rcx + rdx + 0x9c], esi",
         "je 0xa381ad","mov rbx, rdi","mov dword ptr [rsp + 4], eax",
         "mov esi, dword ptr [rdi + 0x1c]","test esi, esi","jle 0xa38022",
         "mov rcx, qword ptr [rbx + 0x10]","lea rdx, [rsi*4]","xor edi, edi",
         "cmp dword ptr [rcx + rdi], eax","je 0xa38109","add rdi, 4","cmp rdx, rdi",
         "jne 0xa38010","lea rdi, [rbx + 8]","lea rdx, [rsp + 4]","call 0xa2b210")
    take(dis,stock,0xA380E2,"call 0xa381c0","movsxd rax, dword ptr [r14 + 8]",
         "mov rcx, qword ptr [rip + 0x3d8f446]","imul rax, rax, 0xb0")
    take(dis,stock,0xA381AD,"add rsp, 0x10","pop rbx","pop r14","pop r15","ret")
    for i in code(stock,0xA38030,0xA380E2).values():
        require(not access(i)[1]&units("r14") and i.mnemonic!="call","changed source",hex(i.address))
        if i.group(CS_GRP_JUMP):
            require(i.operands[0].type==X86_OP_IMM and 0xA38030<=i.operands[0].imm<=0xA380E2,
                    "changed scalar branch")
    # An existing key updates its amount and returns without marking.
    for a,b in ((0xA37E41,SCALE),(0xA38109,END)):
        for i in code(stock,a,b).values():
            if i.group(CS_GRP_JUMP):
                require(i.operands[0].type==X86_OP_IMM and a<=i.operands[0].imm<b,
                        "reentry into marker loop")
    return scalar


def incoming(data):
    elf = ELFFile(io.BytesIO(data))
    index = unwind.index(elf)
    addr,info = unwind._info(elf)
    frames,readonly = defaultdict(dict),[]
    for seg in elf.iter_segments():
        if seg["p_type"]!="PT_LOAD":
            continue
        base = seg["p_vaddr"]
        if not seg["p_flags"]&2 and base==seg["p_offset"]:
            readonly.append((base,base+seg["p_filesz"]))
        if not seg["p_flags"]&1:
            continue
        require(base==seg["p_offset"],"different executable mapping")
        for pc,t,op in transfers(seg.data(),base,{MERGE,SCALE}):
            if pc==0xA37F9A:
                require(op=="0x7c" and t==SCALE,"unreviewed edge")
                take(dis,data,0xA37F98,"mov rdi, qword ptr [rsp + 0x18]")
                require(pc not in code(data,MERGE,SCALE),"aligned transfer")
                continue
            require(op=="e8","unknown call to merge",hex(pc),op)
            lo,off = index[bisect_right(index,(pc,1<<48))-1]
            frame = info._parse_entry_at(off-addr)
            hi = lo+frame["address_range"]
            require(frame["initial_location"]==lo and lo<=pc<hi,"missing caller",hex(pc))
            frames[(lo,hi)][pc] = t
    for section in (".rela.dyn",".rela.plt"):
        for dest,_,v in struct.iter_unpack("<QQq",elf.get_section_by_name(section).data()):
            require(v not in (MERGE,SCALE),"relocated function pointer")
            require(not 0x38BC990-8<dest<0x38BC9C8,"relocated switch")
    return frames,readonly


def denied(include,exclude):
    # Unknown include could contain any bit. Unknown exclude could be 0.
    return tuple(597+j for j,cat in enumerate(CATEGORIES)
                 if (include is not None and not cat&include) or (exclude is not None and cat&exclude))


def summarize(data,frames,readonly):
    named = names(data)
    sites,scaled = {},{}
    masks,choices,blocks = {},{},{}
    positions = 0
    for (lo,hi),rows in sorted(frames.items()):
        c = code(data,lo,hi)
        for pc,target in rows.items():
            require(pc in c and c[pc].mnemonic=="call" and c[pc].op_str==hex(target),
                    "invalid direct call",hex(pc))
            if target==SCALE:
                scaled[hex(pc)] = hex(lo)
        if MERGE not in rows.values():
            continue
        edges,tables = graph(data,c,readonly)
        blocks.update({hex(k):list(map(hex,v)) for k,v in tables.items()})
        before = reaching(c,edges)
        positions += len(before)
        for pc,target in sorted(rows.items()):
            if target!=MERGE:
                continue
            require(pc in before,"unreached merge",hex(pc))
            state = before[pc]
            def number(reg):
                x = state.get(reg)
                return x[1] if x and x[0]=="int" else None
            include,exclude = number("r8"),number("r9")
            blocked = denied(include,exclude)
            if blocked:
                masks[hex(pc)] = list(blocked)
            source = state.get("rsi")
            if source and source[0]=="source":
                choices[hex(pc)] = [hex(x) for x in sorted(source[1])]
            sites[hex(pc)] = [hex(lo),include,exclude]
    require(len(sites)==637 and len(scaled)==54 and scaled["0xa37e30"]==hex(MERGE),
            "direct caller census")
    return dict(bulk=len(sites),frames=len({x[0] for x in sites.values()}),positions=positions,
                scalar=len(scaled),scalar_frames=len(set(scaled.values())),bulk_callers=sites,
                scalar_callers=scaled,blocked_by_masks=masks,static_sources=choices,
                slots={hex(k):v for k,v in sorted(named.items())},switches=blocks)


def verify(stock,product):
    scalar = gates(stock,product)
    a,ar = incoming(stock)
    b,br = incoming(product)
    require(a==b,"different merge callers")
    left = summarize(stock,a,ar)
    require(summarize(product,b,br)==left,"different source classification")
    return dict(images=[digest(x) for x in (stock,product)],merge_append=scalar,**left,
                scope="Aligned direct calls to the two entries, ordinary returns, SysV saved registers, "
                "stable table and paired live source records across append, no alias to private spills. "
                "Category constants 0x50000, 0x100, 0x100 at IDs 597 through 599. Named slots additionally "
                "require a successful eligible first exact match and unchanged registration. No assumption "
                "that another caller of the scalar helper passed the bulk masks, or that a slot is empty.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])),indent=2))
