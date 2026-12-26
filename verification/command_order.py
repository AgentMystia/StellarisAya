"""Bound command reentry at a daily task wait and after a normal daily return.

Assume ordinary SysV returns, private stack slots, stable task records,
and the active receiver binding at the application update.  Other ways
of invoking the parser or running scripts remain outside this argument.
"""
from collections import defaultdict
import io
import struct

from capstone import CS_AC_WRITE
from capstone.x86_const import X86_OP_MEM, X86_REG_RBP, X86_REG_RSP
from elftools.elf.elffile import ELFFile
from . import clear_order as order, effect_flow
from .clear_order import ATTACH, DAILY, DIS, JOINS, POLL, check, expect, graph, patch, reach, register


DAY_RETURN = 0xBAF1B7
PUMP = 0x2EB6090
APP = 0xB81A30
UPDATE = 0xB81A57
DISPATCH = 0xB822D0
HANDLERS = {
    0x47D4C60:("create_ideology",0x1DCD4A0,0x1DCD94A,0xD50390),
    0x47D4D90:("adopt_ideology",0x1DCE8C0,0x1DCE9C3,0xD50390),
    0x47D4FF0:("change_ideology_custodian",0x1DCFEF0,0x1DD0188,0xD50390),
    0x47D5088:("reveal_ideologies",0x1DD04C0,0x1DD0644,0xD4F320),
}


def decode(data,pc):
    return next(DIS.disasm(data[pc:pc+15],pc,count=1))


def writes(ins,reg):
    return any(register(ins.reg_name(r))==reg for r in ins.regs_access()[1])


def direct_writes(ins,reg,lo,hi):
    for op in ins.operands:
        if op.type==X86_OP_MEM and op.access & CS_AC_WRITE and op.mem.base==reg:
            if op.mem.index or (op.mem.disp<hi and lo<op.mem.disp+op.size):
                return True
    return False


def unique_path(code,prev,start,stop):
    positions = [p for p in code if start<=p<=stop]
    check(positions and positions[0]==start and positions[-1]==stop,"missing instruction")
    for a,b in zip(positions,positions[1:]):
        check(prev[b]=={a},("extra entry",hex(b)))


def pump_gate(data):
    """ESI = 0 masks both the simulation update and the pending console call."""
    expect(data,0x2EB6980,"call 0x353e9d0","mov rdi, rbx","mov esi, 1","call 0x2eb6090")
    expect(data,0x9FEA89,"mov rdi, rbx","xor esi, esi","pop rbx","jmp 0x2eb6090")
    expect(data,0x9FFCB9,"mov rdi, rbx","xor esi, esi","pop rbx","jmp 0x2eb6090")
    order.reentry(data)
    # The frame argument is stored in a local dword. Prove its low byte
    # survives until the update dispatch even through calls and loops.
    code,edges,prev = graph(data,APP,0xB82D1B)
    unique_path(code,prev,APP,0xB81A4D)
    expect(data,0xB822C4,"movzx r15d, byte ptr [rsp + 0xc4]","mov esi, r15d","call 0x344f7a0")
    unique_path(code,prev,0xB822C4,DISPATCH)
    check({p for p in code if code[p]=="call 0x344f7a0"}=={DISPATCH},"second dispatch")
    scope = reach(0xB81A4B,edges)&reach(DISPATCH,prev)
    check(0xB81A4B in scope,"unreachable dispatch")
    for pc in scope:
        i = decode(data,pc)
        check(i.mnemonic=="call" or not writes(i,"rsp"),("stack drift",hex(pc)))
        check(not direct_writes(i,X86_REG_RSP,0xc4,0xc5),("pump argument overwritten",hex(pc)))
        if i.mnemonic!="call":
            check(not any(i.reg_name(r)=="rsp" for r in i.regs_access()[0])
                  or any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RSP for o in i.operands),
                  ("escaped frame",hex(pc)))
            check(i.mnemonic!="lea" or "rsp" not in i.op_str,"escaped pump argument")
    check(DISPATCH in reach(UPDATE,edges) and UPDATE not in reach(0xB81A69,edges),
          "invalid zero pump path")

    # Check the whole wrapper. It can still run ordinary UI callbacks
    # before consulting SIL saved in the callee-preserved R14.
    expect(data,0x344F7A0,"cmp byte ptr [rip + 0x139a0ba], 0","je 0x344f7b2",
           "movzx esi, sil","jmp 0x3451bd0","ret")
    expect(data,0x3451BD0,"push rbp","push r14","push rbx","sub rsp, 0x10",
           "movsd qword ptr [rsp + 8], xmm0","mov r14d, esi","mov rbx, rdi",
           "mov rdi, qword ptr [rdi + 0x30]","test rdi, rdi","je 0x3451bf2","call 0x346ff50",
           "cmp dword ptr [rbx + 0x2c], 0","jle 0x3451c30","mov rdi, rbx","call 0x3451c60",
           "cmp dword ptr [rbx + 0x2c], 0","jle 0x3451c30","xor ebp, ebp","nop dword ptr [rax + rax]",
           "mov rax, qword ptr [rbx + 0x20]","mov rdi, qword ptr [rax + rbp*8]",
           "movsd xmm0, qword ptr [rsp + 8]","call 0x3458bc0","add rbp, 1",
           "movsxd rax, dword ptr [rbx + 0x2c]","cmp rbp, rax","jl 0x3451c10",
           "test r14b, r14b","je 0x3451c51","lea rax, [rip + 0x20c664c]",
           "mov rdi, qword ptr [rax]","test rdi, rdi","je 0x3451c51",
           "add rsp, 0x10","pop rbx","pop r14","pop rbp","jmp 0x3454dd0",
           "add rsp, 0x10","pop rbx","pop r14","pop rbp","ret")
    expect(data,0x3454DD0,"push rbx","cmp qword ptr [rdi + 0x20], 0","je 0x3454ded",
           "lea rbx, [rdi + 8]","mov rsi, rbx","call 0x3454870","mov rdi, rbx",
           "pop rbx","jmp 0x34b3730","pop rbx","ret")
    return dict(stored_argument_positions=len(scope),outer="0x2eb698d",
                zero_entries=["0x9fea8f","0x9ffcbf","0xb86bc4"],tail_guard="0x3451c30",
                pending_dispatch="0x3454ddf",pre_guard_callbacks=["0x346ff50","0x3451c60","0x3458bc0"])


def batches(data,code,edges,prev):
    """Track both frame slots, including out-of-line blocks beyond the RET."""
    leaving = reach(DAILY,edges)
    scope = leaving & reach(DAY_RETURN,prev)
    check({pc for pc in leaving if code[pc]=="ret"}=={DAY_RETURN},"other normal exit")
    expect(data,DAILY,"push rbp","mov rbp, rsp")
    expect(data,0xBAF1B6,"pop rbp","ret")
    unique_path(code,prev,0xBAF1B6,DAY_RETURN)
    slots = {0x1490,0x270}
    starts = {p for p in scope if code[p]==ATTACH}
    waits,active_pumps = defaultdict(set),set()
    frame = {}
    for pc in scope:
        i = decode(data,pc)
        if pc not in (DAILY+1,0xBAF1B6):
            check(not writes(i,"rbp"),("frame pointer",hex(pc)))
        frame[pc] = {r for r in ("rdi","r12","r14") if writes(i,r)}
    # The abstract state records exactly which RBP-relative slot is in
    # each argument register. A successful poll discharges only its slot.
    pending = [(DAILY,None,())]
    seen = set()
    while pending:
        pc,active,items = pending.pop()
        if pc not in scope or (pc,active,items) in seen:
            continue
        seen.add((pc,active,items))
        ptrs = dict(items)
        op = code[pc]
        if pc in (order.COUNTRY,DAY_RETURN):
            check(active is None,("unjoined batch",hex(pc)))
        if op==ATTACH:
            check(active is None and ptrs.get("rdi") in slots,("unknown batch",hex(pc)))
            active = (pc,ptrs["rdi"])
        elif op in JOINS or op==POLL:
            check(active and ptrs.get("rdi")==active[1],("wrong join slot",hex(pc)))
            waits[active].add(pc)
            if op==POLL:
                test = pc+decode(data,pc).size
                branch = expect(data,test,"test al, al")
                check(prev[test]=={pc} and prev[branch]=={test} and code[branch].startswith("jne "),
                      "poll result")
                target = int(code[branch].split()[1],16)
                fall, = edges[branch]-{target}
                check(target in scope and fall in scope,"non-returning poll")
                ptrs.pop("rdi")
                values = tuple(sorted(ptrs.items()))
                pending.extend(((target,None,values),(fall,active,values)))
                continue
            active = None
        elif active and op=="call 0xb86b70":
            active_pumps.add(pc)
        if op.startswith("call "):
            ptrs.pop("rdi",None)
        else:
            for r in frame[pc]:
                ptrs.pop(r,None)
            if op.startswith("lea ") and op.partition(", ")[2] in (order.SLOT,"[rbp - 0x270]"):
                reg = op.split()[1].rstrip(",")
                if reg in ("rdi","r12","r14"):
                    ptrs[reg] = 0x1490 if op.endswith(order.SLOT) else 0x270
            elif op in ("mov rdi, r12","mov rdi, r14") and op[-3:] in ptrs:
                ptrs["rdi"] = ptrs[op[-3:]]
        pending.extend((x,active,tuple(sorted(ptrs.items()))) for x in edges[pc])
    check(len(waits)==len(starts)==34 and {a for a,s in waits}==starts,"batch coverage")
    check(len(active_pumps)==8,"unexpected waiting pumps")
    return dict(positions=len(scope),active_pumps=list(map(hex,sorted(active_pumps))),
                joins={hex(a):dict(slot=hex(s),wait=list(map(hex,sorted(w))))
                       for (a,s),w in sorted(waits.items())})


def preserved_slots(data,code,edges,prev):
    """Follow the 23 saved first handles through the variadic-looking call.

    The helper passes each non-null handle to A00310 in reverse order.
    The first 22 waits use CALL and the last uses a tail JMP. No claim is
    made about additional elements of each source vector.
    """
    slots = list(range(0x490,0x3D8,-8))
    start,call = 0xBA09EC,0xBA0AAC
    save = {}
    # These handles come from slot zero of temporary vectors. Never infer
    # that a vector has only one live element from this use of its head.
    for pc in code:
        if 0xB9DAA6<=pc<start:
            i = decode(data,pc)
            if direct_writes(i,X86_REG_RBP,-0x490,-0x3d8):
                offset = -i.operands[0].mem.disp
                check(offset in slots and offset not in save,"additional handle write")
                expect(data,pc-10,"mov rsi, qword ptr [rbp - 0x1490]","mov rax, qword ptr [rsi]",
                       f"mov qword ptr [rbp - {offset:#x}], rax","test rax, rax")
                unique_path(code,prev,pc-10,pc)
                save[offset] = pc
    check(sorted(save,reverse=True)==slots,"incomplete handle set")
    # A normal path through any save must reach the common wait and
    # cannot reach the country update or return with outstanding handles.
    scope = reach(DAILY,edges)&reach(DAY_RETURN,prev)
    saves = {p:k for k,p in save.items()}
    pending = [(DAILY,0)]
    seen = set()
    while pending:
        pc,number = pending.pop()
        if pc not in scope or (pc,number) in seen:
            continue
        seen.add((pc,number))
        if pc in saves:
            check(number<len(slots) and slots[number]==saves[pc],"missing handle")
            number += 1
        if pc==call:
            check(number==len(slots),"partial handle submission")
            number = 0
        if number:
            check(0xB9DAB0<=pc<call and pc!=order.COUNTRY,"bypassed handle wait")
        pending.extend((q,number) for q in edges[pc])
    check((call,len(slots)) in seen,"no handle wait")
    unique_path(code,prev,start,call)
    expect(data,call,"call 0xc8d120")
    # Recover caller stack and register arguments. Offsets are positive
    # distances below its RBP. RDI is the temporary vector address.
    args,stack = {},[]
    for i in DIS.disasm(data[start:call],start):
        if i.mnemonic=="push":
            stack.append(args[i.op_str])
            continue
        check(i.mnemonic=="lea" and i.operands[0].size==8 and
              i.operands[1].mem.base==X86_REG_RBP and not i.operands[1].mem.index,
              "unexpected handle argument")
        args[i.reg_name(i.operands[0].reg)] = -i.operands[1].mem.disp
    regs = {r:args[r] for r in ("rdi","rsi","rdx","rcx","r8","r9")}
    check(list(regs.values())==[0x1490,*slots[:5]] and stack==slots[5:][::-1],"handle arguments")
    saved = {8+8*k:value for k,value in enumerate(reversed(stack))}
    head = 0xC8D120
    pushes = ("rbp","r15","r14","r13","r12","rbx")
    pc = expect(data,head,*("push "+r for r in pushes),"sub rsp, 0x88")
    frame = len(pushes)*8+0x88
    loads = []
    while pc<0xC8D38B:
        i = decode(data,pc)
        if i.mnemonic=="test":
            check(i.op_str=="rdi, rdi" and isinstance(regs.get("rdi"),tuple),"missing wait argument")
            jump = decode(data,pc+i.size)
            end = expect(data,jump.address+jump.size,"call 0xa00310")
            check(jump.mnemonic=="je" and jump.op_str==hex(end),"skipped live wait")
            loads.append(regs["rdi"][0])
            regs = {r:value for r,value in regs.items() if r in pushes}
            pc = end
            continue
        check(i.mnemonic=="mov" and all(o.size==8 for o in i.operands),"unknown wait transfer")
        dest,source = i.operands
        if source.type==X86_OP_MEM:
            mem = source.mem
            check(not mem.index and not mem.segment,"unexpected load")
            if mem.base==X86_REG_RSP:
                value = saved[mem.disp-frame]
            else:
                check(not mem.disp,"interior handle")
                value = (regs[i.reg_name(mem.base)],)
            regs[i.reg_name(dest.reg)] = value
        else:
            mem = dest.mem
            check(dest.type==X86_OP_MEM and mem.base==X86_REG_RSP and not mem.index and
                  not mem.segment and 0<=mem.disp<=0x80,"unexpected local")
            saved[mem.disp-frame] = regs[i.reg_name(source.reg)]
        pc += i.size
    pops = tuple("pop "+r for r in reversed(pushes))
    check(pc==0xC8D38B and isinstance(regs["rdi"],tuple),"tail handle")
    loads.append(regs["rdi"][0])
    expect(data,pc,"add rsp, 0x88","test rdi, rdi","je 0xc8d3a6",*pops,
           "jmp 0xa00310",*pops,"ret")
    check(loads==slots[::-1],"handle order")
    return dict(saved_heads=[hex(save[slot]) for slot in slots],wait="0xc8d120",
                reverse_arguments=[hex(slot) for slot in loads],calls=22,tail=1)


def bindings(data,elf,end):
    """Check actual descriptor relocations and ordinary command paths."""
    relocs = {}
    required = {address-n for address in HANDLERS for n in (0,0x30)}
    required.add(0x47D4C40)
    for addr,kind,target in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data()):
        if addr in required or target in {r[1] for r in HANDLERS.values()}:
            check(addr in required and kind==8 and addr not in relocs and
                  struct.unpack_from("<Q",data,addr-4096)[0]==target,"descriptor relocation")
            relocs[addr] = target
    check(required==relocs.keys(),"missing descriptors")
    def string(at,text):
        start = relocs[at]
        check(data[start:start+len(text)+1]==text.encode()+b"\0","wrong command name")
    string(0x47D4C40,"ideology")
    output = {}
    for slot,(name,entry,site,callee) in HANDLERS.items():
        string(slot-0x30,name)
        check(relocs[slot]==entry,"wrong command target")
        code,edges,_ = graph(data,entry,end(entry))
        check(site in reach(entry,edges) and code[site]=="call "+hex(callee),"command clear route")
        output[name] = dict(name_slot=hex(slot-0x30),handler=hex(entry),call=hex(site),target=hex(callee))
    # The adapter copies the callback from +0x38 into +0x48 and installs
    # a wrapper in +0x38. Trace the receiver and arguments at dispatch.
    expect(data,0x3506447,"lea rcx, [rip + 0xa2]","mov qword ptr [rsi + 0x38], rcx",
           "mov qword ptr [rsi + 0x40], 0","mov rcx, qword ptr [rdi + 0x38]",
           "mov qword ptr [rsi + 0x48], rcx")
    expect(data,0x34549FF,"call 0x3482ed0")
    expect(data,0x348333B,"mov rcx, qword ptr [rsp + 0x68]","lea rax, [rcx + r14]",
           "add rax, 0x38","mov rdx, qword ptr [rcx + r14 + 0x48]",
           "lea rsi, [rsp + 0x40]","mov rdi, r12","call qword ptr [rax]")
    expect(data,0x35064F0,"push rbx","mov rbx, rdi","call rdx","mov rax, rbx","pop rbx","ret")
    for entry,pc in ((0x3454870,0x34549FF),(0x3482ED0,0x3483355)):
        _,edges,_ = graph(data,entry,end(entry))
        check(pc in reach(entry,edges),"no ordinary dispatch")
    return output


def script_inputs(data,elf,end):
    """Bind script-side table entries independently of the pending command."""
    computed = {}
    for entry,(stop,*_) in effect_flow.BODIES.items():
        check(end(entry)==stop,"effect frame bound")
        computed[hex(entry)] = effect_flow.analyze(data,elf,entry)
    virtual = {0x46ED920:0x29F93B0,0x46EED98:0x29FDCE0,
               0x46EF048:0x2A000A0,0x45C3B10:0x1831580,0x479CD70+96:0x3574480}
    found = [(p,k,d) for p,k,d in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
             if p in virtual]
    check(sorted(found)==sorted((p,8,t) for p,t in virtual.items()),"script table relocations")
    expect(data,0x29F999D,"add rsp, 8","pop rbx","pop r12","pop r13","pop r14","pop r15",
           "pop rbp","jmp 0x172b5d0")
    expect(data,0x18316DC,"call 0x172b5d0")
    expect(data,0x172B5C0,"mov ecx, 0xffffffff","jmp 0x172b5d0")
    expect(data,0x172B895,"call qword ptr [rax + 0x90]","test al, al","je 0x172b840",
           "mov esi, dword ptr [rsp + 8]","mov rdi, rbx","call 0xd4f320")
    expect(data,0x1DD0639,"cmp byte ptr [rdi + 4], 0xff","jne 0x1dd0649",
           "mov rdi, r15","mov esi, ebx","call 0xd4f320")
    expect(data,0xD50569,"cmp byte ptr [rdx + 4], 0xff","jne 0xd50579",
           "mov rdi, r15","mov esi, ebp","call 0xd4f320")
    expect(data,0x3574B18,"movzx esi, r14b","call 0x344f7a0")
    # The same guard occurs locally before both script calls and the
    # three console callbacks targeting D50390. This is a logical guard.
    # Do not infer a worker join from its Boolean answer.
    gates = ((0x1DCD4A0,0x1DCD937,0x1DCD94A,0x1DCDA39),
             (0x1DCE8C0,0x1DCE9B0,0x1DCE9C3,0x1DCEC04),
             (0x1DCFEF0,0x1DD0176,0x1DD0188,0x1DD036D),
             (0x2A000A0,0x2A001B0,0x2A001C1,0x2A00210),
             (0x29FDCE0,0x29FEFEE,0x29FEFFE,0x29FF003))
    checked = {}
    for entry,guard,call,skip in gates:
        args = expect(data,guard,"call 0x1331ef0","test al, al",f"je {skip:#x}")
        moves = list(DIS.disasm(data[args:call],args))
        check(len(moves)==2 and all(i.mnemonic=="mov" for i in moves)
              and moves[-1].address+moves[-1].size==call,"effect argument setup")
        expect(data,call,"call 0xd50390")
        if entry in effect_flow.BODIES:
            check(computed[hex(entry)]["goal"]==hex(call),"unconfirmed computed body")
        else:
            code,edges,prev = graph(data,entry,end(entry))
            check(call in reach(entry,edges),"unreachable adoption")
            unique_path(code,prev,guard,call)
        checked[hex(call)] = dict(guard=hex(guard),verified_predecessors=True)
    return dict(vtable_entries={hex(p):hex(t) for p,t in virtual.items()},
                adoption_gates=checked,proposal_calls=["0x29f99ab","0x18316dc","0x172b5c5"],
                proposal_clear="0x172b8a6",computed_jump_bodies=computed)


PARSER_ENTRIES = (0x2EB6090,0x344F7A0,0x3451BD0,0x3454DD0,0x3454870,0x3482ED0)


def alternatives(inputs):
    """Report other direct parser entries, including paths outside the pump."""
    paths = {hex(target):inputs[target] for target in PARSER_ENTRIES}
    check(set(paths["0x2eb6090"])=={"0x9fea8f","0x9ffcbf","0xb86bc4","0x2eb698d"},
          "unreviewed pump caller")
    check(paths["0x3451bd0"]==["0x344f7ad"] and paths["0x3454dd0"]==["0x3451c4c"],
          "new direct entry to console")
    return paths


def update_route(data,elf,end):
    """Connect the tick call to the daily barrier, including the tail jump.

    This is a checked ordinary route for one virtual receiver. It does
    not require every frame to advance a day, or every queued command
    to have the turn-tick type.
    """
    expect(data,0x9FE560,"push rbx","mov rbx, rdi","call 0x9fe590")
    expect(data,0x9FE6A5,"mov rdi, rbx","call 0x2f07530")
    expect(data,0x2F07580,"mov eax, dword ptr [rbx + 0x50]","mov r14b, 1","add eax, -2",
           "cmp eax, 0xf","ja 0x2f07683","lea rcx, [rip + 0xb6eb5f]",
           "movsxd rax, dword ptr [rcx + rax*4]","add rax, rcx","jmp rax",
           "cmp byte ptr [rbx + 0xa0b], 0","je 0x2f0764f")
    table = 0x2F07599+decode(data,0x2F07592).disp
    cases = [table+x for x in struct.unpack_from("<16i",data,table)]
    expect(data,0x2F0764F,"cmp byte ptr [rbx + 0xa13], 0","jne 0x2f077bb",
           "mov rdi, qword ptr [rbx + 0x60]","mov rax, qword ptr [rdi]","xor esi, esi",
           "call qword ptr [rax + 0x38]","mov rdi, rbx","call 0x2f07f20","jmp 0x2f076f0")
    # Use the first legal case to witness one ordinary path. Resolve
    # every table target and reject external entry to the index sequence.
    start,stop = 0x2F07530,end(0x2F07530)
    code = {}
    edges,prev = defaultdict(set),defaultdict(set)
    for pc,size,op,arg in DIS.disasm_lite(data[start:stop],start):
        code[pc] = op
        if pc==0x2F075A0:
            edges[pc].update(cases)
        elif op.startswith("j"):
            check(arg.startswith("0x"),"unrecognized turn branch")
            edges[pc].add(int(arg,16))
        if op not in ("ret","jmp","ud2","int3") and pc+size<stop:
            edges[pc].add(pc+size)
        for dest in edges[pc]:
            prev[dest].add(pc)
    check(cases[0]==0x2F075A2 and prev.keys()<=code.keys(),"turn jump table")
    unique_path(code,prev,0x2F07580,0x2F075A0)
    check(0x2F0766B in reach(start,edges)&reach(0x2F077C9,prev) and
          code[0x2F077C9]=="ret","turn return")
    expect(data,0x2F0853D,"mov rax, qword ptr [r12]","mov rdi, r12","call qword ptr [rax + 0x50]")
    slots = [(p,k,t) for p,k,t in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
             if p==0x45685D8+0x50]
    check(slots==[(0x4568628,8,0x11F3E40)],"turn callback slot")
    expect(data,0x11F3EFE,"lea rax, [rip + 0x38db793]","mov rdi, qword ptr [rax]",
           "add rbx, 0x20","mov rsi, rbx","add rsp, 8","pop rbx","pop r12","pop r13",
           "pop r14","pop r15","pop rbp","jmp 0xb99610")
    # The callback has no RET of its own. The B99610 return therefore
    # takes the caller back to 2F08547.
    entry = 0x11F3E40
    body = {pc:(op,arg) for pc,_,op,arg in DIS.disasm_lite(data[entry:end(entry)],entry)}
    exits = []
    for pc,(op,arg) in body.items():
        if op.startswith("j"):
            check(arg.startswith("0x"),"indirect turn target")
            if int(arg,16) not in body:
                exits.append(pc)
        check(op!="ret","alternate turn return")
    check(exits==[0x11F3F1D],"turn tail exit")
    expect(data,0xB99C5E,"call 0xb9c3f0")
    for a,site in ((0x9FE590,0x9FE6A8),(0x2F07F20,0x2F08544),(0xB99610,0xB99C5E)):
        code,edges,prev = graph(data,a,end(a))
        normal, = [p for p in reach(a,edges) if code[p]=="ret"]
        check(site in reach(a,edges)&reach(normal,prev),"missing normal tick edge")
    return dict(tick_slot="0x4568628",tail="0x11f3f1d",daily_call="0xb99c5e",
                switch_cases=[i+2 for i,p in enumerate(cases) if p==0x2F075A2])


def analyze(data):
    elf = ELFFile(io.BytesIO(data))
    addr,info = patch.unwind._info(elf)
    index = dict(patch.unwind.index(elf))
    def end(pc):
        f = info._parse_entry_at(index[pc]-addr)
        check(f["initial_location"]==pc,"frame")
        return pc+f["address_range"]
    # Recheck the underlying wait, completion, and receiver contracts.
    inputs = order.direct_inputs(elf,(*order.CLEAR,*PARSER_ENTRIES))
    order.analyze(data,inputs)
    cfg = graph(data,DAILY,end(DAILY))
    return dict(gate=pump_gate(data),tick=update_route(data,elf,end),
                daily=batches(data,*cfg),heads=preserved_slots(data,*cfg),
                commands=bindings(data,elf,end),direct_inputs=alternatives(inputs),
                scripts=script_inputs(data,elf,end),
                scope="Pending command through 3454dd0 only. Stable task handles and callback "
                      "bindings, private frames, normal synchronous returns. Other parser entries, "
                      "additional vector elements, unrelated tasks and script dispatch are not excluded.")
