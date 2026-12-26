"""Trace the +16 virtual receiver from galactic-object lookups.

Ordinary frame entry, SysV saved registers and private nonaliased spills.
An ID match does not imply a type: registry membership, completed object
initialization and stable lifetime are explicit premises.
"""
from collections import defaultdict
import io
import json
from pathlib import Path
import struct
import sys

from capstone import CS_AC_WRITE, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

if __package__:
    from . import postcall as p
    from .flag_consumers import dis, transfers, unwind
    from .root_flow import require, take
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import postcall as p
    from flag_consumers import dis, transfers, unwind
    from root_flow import require, take


# First instruction, fallback, pointer register, successful join.
ROOTS = ((0x1B5B98B,0x1B5B9D7,"rdx",0x1B5B9C6),
         (0x1B5C62B,0x1B5C660,"rcx",0x1B5C667),
         (0x1B62093,0x1B620D0,"r15",0x1B620D7))
# Private slot, input receiver, outgoing (call site, destination, argument).
PATHS = {
    0x1B5B4A0:(("rbp",-0x70),None,((0x1B5BC52,0x1B66C90,"rdi"),(0x1B5BD16,0x1B66C90,"rdi"))),
    0x1B5C130:(("rbp",-0x48),None,((0x1B5C917,0x1B66C90,"rdi"),(0x1B5CA27,0x1B66C90,"rdi"))),
    0x1B61C00:(None,None,((0x1B620E9,0x1B69140,"rsi"),)),
    0x1B69140:(("rsp",16),"rsi",((0x1B691AC,0x1B69860,"rdi"),(0x1B692A5,0x1B69860,"rdi"))),
    0x1B66C90:(None,"rdi",((0x1B66D0A,0x14F4B90,"rsi"),(0x1B66D20,0x14F4A90,"rsi"))),
    0x1B69860:(None,"rdi",((0x1B698DA,0x14F4B90,"rsi"),(0x1B698F0,0x14F4A90,"rsi"))),
}
TAILS = {0x1B691AC}
for lo,tail,call,slot in ((0x1B66D30,0x1B66D97,0x1B66E81,0),(0x1B685E0,0x1B68647,0x1B68731,0),
                           (0x1B677D0,0x1B6787D,0x1B679AC,16),(0x1B68F00,0x1B68FAD,0x1B690DC,16),
                           (0x1B69C90,0x1B69D3D,0x1B69E6C,16)):
    TAILS.add(tail)
    PATHS[lo] = (("rsp",slot),"rsi",((tail,0x1B66C90,"rdi"),(call,0x1B66C90,"rdi")))
PATHS[0x1B5D950] = (("rsp",8),"rsi",((0x1B5DA32,0x1B66C90,"rdi"),))
for lo,start,miss,reg,call,fn in (
    (0x1B5CEE0,0x1B5D1FD,0x1B5D230,"rbx",0x1B5D329,0x1B5D950),
    (0x1B5CEE0,0x1B5D457,0x1B5D490,"rbx",0x1B5D584,0x1B5D950),
    (0x1B5F0A0,0x1B5F647,0x1B5F680,"rbx",0x1B5F694,0x1B66D30),
    (0x1B5F9C0,0x1B5FF67,0x1B5FFA0,"rbx",0x1B5FFB8,0x1B677D0),
    (0x1B623D0,0x1B62873,0x1B628B0,"r12",0x1B628CD,0x1B69C90),
    *((q,c-0x52,c-0x15,"r14",c,0x1B685E0) for q,c in
      ((0x1B60C40,0x1B61135),(0x1B62C70,0x1B63185),(0x1B64C60,0x1B65165),(0x1B65C50,0x1B66135))),
    *((q,c-0x56,c-0x19,"r15",c,0x1B68F00) for q,c in
      ((0x1B61420,0x1B61909),(0x1B63470,0x1B63989),(0x1B65450,0x1B65959),(0x1B66460,0x1B66959)))):
    ROOTS += ((start,miss,reg,miss+7),)
    PATHS[lo] = (None,None,PATHS.get(lo,(None,None,()))[2]+((call,fn,"rsi"),))


def lookup(data,code,root):
    start,fallback,reg,join = root
    # All paths have the same database, row stride, full ID check
    # and sentinel. The first frame has two separate fallback loads.
    split = reg=="rdx"
    bad = 0x1B5B9BF if split else fallback
    end = take(dis,data,start,f"mov rcx, qword ptr [rip + {0x4AC2270-start-7:#x}]",
        "test rcx, rcx",f"je {fallback:#x}",
        *(("mov eax, dword ptr [rbp + 8]",) if start==0x1B5D1FD else ()),
        *(("mov eax, dword ptr [rsi + 0x78]",) if start==0x1B5D457 else ()),
        "mov edx, eax","and edx, 0xffffff",
        "cmp edx, dword ptr [rcx + 0x20]",f"jae {fallback:#x}",
        "mov rcx, qword ptr [rcx + 0x18]","shl rdx, 4",
        f"mov {reg}, qword ptr [rcx + rdx + 8]",f"test {reg}, {reg}",
        *(("mov rcx, qword ptr [rbp - 0x48]",) if split else ()),
        f"je {bad:#x}",f"cmp dword ptr [{reg} + 8], eax",f"je {join:#x}")
    while end<bad:
        require(code[end].mnemonic=="nop","lookup padding")
        end += code[end].size
    require(end==bad,"lookup miss")
    def miss(q):
        return take(dis,data,q,f"mov {reg}, qword ptr [rip + {0x4AC2278-q-7:#x}]")
    require(miss(bad)==join,"fallback join")
    roots = {join:reg}
    if split:
        roots[miss(fallback)] = reg
    for pc,i in code.items():
        if i.group(CS_GRP_JUMP) and not start<=pc<bad:
            require(not start<i.operands[0].imm<=max(roots),"bypassed lookup",hex(pc))
    return roots


def previous(i,want,slot):
    """A demand for the precise object pointer before the next instruction."""
    if i.mnemonic=="call":
        require(want==slot or p.units(want)<=p.SAVED,"volatile receiver",hex(i.address))
        return want
    writes = {p.register(i.reg_name(r)) for r in i.regs_access()[1]}
    if want==slot:
        base,disp = slot
        require(base not in writes,"changed frame base",hex(i.address))
        for op in i.operands:
            if op.type!=X86_OP_MEM or i.reg_name(op.mem.base)!=base or not op.access&CS_AC_WRITE:
                continue
            require(not op.mem.index,"indexed spill")
            if op.mem.disp+op.size<=disp or op.mem.disp>=disp+8:
                continue
            require(i.mnemonic=="mov" and op.size==8 and op.mem.disp==disp and
                    i.operands[1].type==X86_OP_REG,"replaced spill",hex(i.address))
            return i.reg_name(i.operands[1].reg)
        return want
    if want not in writes:
        return want
    require(i.mnemonic=="mov" and i.operands[0].type==X86_OP_REG and
            i.reg_name(i.operands[0].reg)==want,"receiver write",hex(i.address))
    src = i.operands[1]
    if src.type==X86_OP_REG:
        return i.reg_name(src.reg)
    require(src.type==X86_OP_MEM and not src.mem.index and
            (i.reg_name(src.mem.base),src.mem.disp)==slot,"untracked receiver",hex(i.address))
    return slot


def frame(data,lo,hi):
    slot,entry,edges = PATHS[lo]
    code = {i.address:i for i in dis.disasm(data[lo:hi],lo)}
    require(max(code)+code[max(code)].size==hi,"frame boundary")
    pending,pred,seen = [lo],defaultdict(set),set()
    while pending:
        q = pending.pop()
        if q in seen:
            continue
        seen.add(q)
        i = code[q]
        if i.group(CS_GRP_JUMP):
            require(i.operands[0].type==X86_OP_IMM,"indirect entry")
            target = i.operands[0].imm
            if target in code:
                pred[target].add(q)
                pending.append(target)
            else:
                require(q in TAILS,"unknown branch",hex(q))
        if not i.group(CS_GRP_RET) and i.mnemonic!="jmp":
            pred[q+i.size].add(q)
            pending.append(q+i.size)
    roots = {lo:entry} if entry else {q:v for x in ROOTS if x[0] in code
                                     for q,v in lookup(data,code,x).items()}
    for q,dest,arg in edges:
        take(dis,data,q,("jmp " if q in TAILS else "call ")+hex(dest))
        require(q in seen and PATHS.get(dest,(None,"rsi"))[1]==arg,"receiver edge",hex(q))
        # Follow all reachable predecessors. A cycle without a new definition
        # preserves the demand. Every finite path begins at a verified root.
        work,visits,hit = [(q,arg)],set(),set()
        while work:
            pc,want = work.pop()
            if (pc,want) in visits:
                continue
            visits.add((pc,want))
            if roots.get(pc)==want:
                hit.add(pc)
                continue
            require(pc!=lo and pred[pc],"unbound receiver",hex(pc))
            work.extend((at,previous(code[at],want,slot)) for at in pred[pc])
        require(hit,"no producer")
    return list(map(hex,roots))


def paths(data):
    elf = ELFFile(io.BytesIO(data))
    idx = dict(unwind.index(elf))
    addr,info = unwind._info(elf)
    out = {}
    for lo in PATHS:
        f = info._parse_entry_at(idx[lo]-addr)
        require(f["initial_location"]==lo,"wrong frame")
        out[hex(lo)] = frame(data,lo,lo+f["address_range"])
    return out


def padding(data,start):
    # The sole push of incoming RAX is alignment padding. All normal
    # exits must discard it without any load or exposure of RSP.
    seen,work,exits = set(),[start+0x13],set()
    while work:
        q = work.pop()
        if q in seen:
            continue
        seen.add(q)
        i = next(dis.disasm(data[q:q+15],q,count=1))
        if i.mnemonic=="add" and i.op_str=="rsp, 8":
            end = take(dis,data,q,"add rsp, 8","pop rbx","pop r14")
            take(dis,data,end,"jmp 0x1762120" if end==0x14F4BE6 else "ret")
            exits.add(end)
            continue
        if i.mnemonic=="call":
            take(dis,data,q,"call 0x1754610")
        else:
            uses,defs = p.access(i)
            require(not (uses|defs)&p.units("rsp") and not i.group(CS_GRP_RET),"padding exposed",hex(q))
        if i.group(CS_GRP_JUMP):
            require(i.operands[0].type==X86_OP_IMM,"unknown padding path")
            work.append(i.operands[0].imm)
        if i.mnemonic!="jmp":
            work.append(q+i.size)
    require(len(exits)==3,"padding exits")


def objects(data):
    elf = ELFFile(io.BytesIO(data))
    seg, = (s for s in elf.iter_segments() if s["p_type"]=="PT_GNU_RELRO")
    lo,hi = seg["p_vaddr"],seg["p_vaddr"]+seg["p_memsz"]
    bias = lo-seg["p_offset"]
    dyn = elf.get_section_by_name(".dynsym")
    rel,sym = {},{}
    base,null = 0x45B6F10,0x44F2598
    for pc,k,t in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data()):
        if k==8:
            rel[pc] = t
        elif k&0xffffffff==1 and t==16 and pc in (base,null):
            sym[pc] = dyn.get_symbol(k>>32).name
    require(sym=={base:"_ZTVN10__cxxabiv121__vmi_class_type_infoE",
                  null:"_ZTVN10__cxxabiv120__si_class_type_infoE"} and rel[null+16]==base
            and data.startswith(b"15CGalacticObject\0",rel[base+8])
            and data.startswith(b"14TPdxNullObjectI15CGalacticObjectE\0",rel[null+8]),"RTTI")
    for t,table,fn in ((base,0x45B6D38,0x1771340),(null,0x44F23D8,0xA2F550)):
        # Classify every relative reference to either type. Four secondary
        # subobjects are excluded by the exact offset-zero pointer provenance.
        offsets = (0,-16,-24,-40,-56)
        refs = {q+8:struct.unpack_from("<q",data,q-bias-8)[0] for q,v in rel.items()
                if v==t and q!=null+16}
        require(tuple(refs.values())==offsets and refs.get(table)==0 and
                lo<=table-16<table+24<=hi and rel[table+16]==fn,"primary tables")
    take(dis,data,0x174E290,"push rbp","push r15","push r14","push r13","push r12","push rbx",
         "sub rsp, 0xf8","mov rbx, rdi","lea rax, [rip + 0x2e68d2d]","mov qword ptr [rdi], rax",
         "mov dword ptr [rdi + 8], 0xffffffff","lea rax, [rip + 0x304e3c4]","add rax, 0x10",
         "mov qword ptr [rdi + 0x10], rax","add rdi, 0x18","mov esi, 3","call 0x1068cd0",
         "mov dword ptr [rbx + 0x30], 4","lea rax, [rip + 0x2e68a58]","mov qword ptr [rbx], rax")
    take(dis,data,0xA07E69,"mov rbx, qword ptr [rip + 0x40ba408]","mov edx, 0x15d0",
         "mov rdi, rbx","xor esi, esi","call 0x8002b0","mov rdi, rbx","call 0x174e290",
         "lea rax, [rip + 0x3aea54a]","mov qword ptr [rbx], rax")
    # The live RAX high bits at RET on a true result come from the vptr.
    # Neither leaf reads RCX or memory outside its return address.
    take(dis,data,0x1771340,"mov al, 1","ret")
    take(dis,data,0xA2F550,"xor eax, eax","ret")
    for start in (0x14F4A90,0x14F4B90):
        take(dis,data,start,"push r14","push rbx","push rax","mov rbx, rsi","mov r14, rdi",
             "mov rax, qword ptr [rsi]","mov rdi, rsi","call qword ptr [rax + 0x10]","test al, al")
        padding(data,start)


def incoming(data):
    entries = {q for q,(_,arg,_) in PATHS.items() if arg}
    actual = {e for s in ELFFile(io.BytesIO(data)).iter_segments()
              if s["p_type"]=="PT_LOAD" and s["p_flags"]&1
              for e in transfers(s.data(),s["p_vaddr"],entries)}
    expected = {(q,fn,"e9" if q in TAILS else "e8")
                for _,_,edges in PATHS.values() for q,fn,_ in edges if fn in entries}
    require(actual==expected,"other direct entries",actual^expected)
    return len(actual)


def verify(stock,product):
    report = paths(stock)
    require(paths(product)==report,"receiver sources")
    for data in (stock,product):
        objects(data)
    require(incoming(stock)==incoming(product),"different direct callers")
    return dict(roots=report,registry="0x4ac2270",sentinel="0x4ac2278",lookups=len(ROOTS),
                transfers={hex(q):[hex(fn),arg] for _,_,edges in PATHS.values() for q,fn,arg in edges},
                dispatch=["0x14f4aa0","0x14f4ba0"],
                primary={"0x45b6d38":["CGalacticObject","0x1771340","AL=1, upper bits from vptr"],
                         "0x44f23d8":["TPdxNullObject<CGalacticObject>","0xa2f550","RAX=0"]},
                conclusion="No RCX input to either leaf. Incoming RAX is overwritten by the vptr before dispatch. All six ordinary exits discard the private padding without reading it.",
                scope="Listed paths only. Assume stable typed registry with fully initialized primary pointers, valid lifetimes, "
                      "ordinary frame entry, ABI calls and private nonaliased spills. No claim for other entries, aliased slots or EH.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])),indent=2))
