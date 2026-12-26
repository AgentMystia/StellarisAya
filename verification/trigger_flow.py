"""Check volatile inputs at the destinations of the logical-child shortcut.

The linked redirect adjusts RAX and uses RCX, RDX and R8 for the class
filter. Entry EFLAGS may differ too. Follow their live parts into the
actual slot-4 methods and recursively through direct callees. The normal
AMD64 calling convention is the boundary on return from a call. Indirect
calls must have a reviewed argument contract. No trigger is executed here.
"""
import bisect
import struct

from capstone import CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP

if __package__:
    from .contracts import access, expand, register, units
else:
    from contracts import access, expand, register, units


# Ordinary, non-variadic, integer/pointer parameters in register order.
# The arity may conservatively include an unused argument.
INPUTS = ("rdi","rsi","rdx","rcx","r8","r9")
IMPORTS = {
    0x8002B0: ("memset",3),
    0x800400: ("_ZdlPv",1),
    0x8004F0: ("pthread_self",0),
    0x800570: ("__cxa_guard_acquire",1),
    0x801F30: ("_Znwm",1),
    0x802200: ("_Znam",1),
    0x802A98: ("_ZTH16g_nDiploActionId",0),
}
# Call addresses and vtable offsets are pinned to the supported executable.
SLOTS = {
    0x1248F8B: 0xC0, 0x2D77F18: 0xF8, 0x2D8012E: 0xF8,
    0x2D7DBFA: 0xD8, 0x2D7F2DA: 0x100, 0x2DF778A: 0x40,
    0x16C9F17: 0x30, 0x16CA14D: 0x90, 0x16CA22A: 0x70,
    0x16CA4BE: 0x60, 0x16CA5B3: 0x50, 0x16CA686: 0x58,
    **{pc:0x10 for pc in (
        0x124AE90,0x124AEB5,0x2D753E4,0x2D75E34,0x2D766D4,0x2D7DBD1,
        0x2DFBA4F,0x2E76491,0x2E784DB,0x2E788EB,0x2E78A2B,
    )},
}
TAILS = {
    0x104CE23: (0x104CE1C,"rdi",0x20),
    0x2D7DC45: (0x2D7DC3D,"rdi",0x10),
    0x2DFBA96: (0x2DFBA80,"r15",0x10),
    0x2D7F849: (0x2D7F838,"rdi",0x10),
}
# Compiler-generated signed-offset jump tables. Entries are relative
# to a read-only table in the ELF. Include the default edge of each guard.
SWITCHES = {
    0x10A87F5: (0x10A87E0, "edi", "rcx", 10),
    0x16C4AF5: (0x16C4ADD, "rax", "rcx", 65),
    0x16C5F88: (0x16C5F70, "rax", "rdx", 64),
    0x16C9BF2: (0x16C9BDA, "rax", "rcx", 65),
}
TAG_CALL = 0x1A3A026
TAG_TABLE = 0x45CDAA0
NORETURN = {0x801890:"_Unwind_Resume", 0x801C90:"__cxa_throw"}


def check(condition, *detail):
    if not condition:
        raise ValueError(*detail)


def decode(dis, image, pc):
    ins = next(dis.disasm(image[pc:pc+15], pc, count=1), None)
    check(ins is not None, "invalid instruction", hex(pc))
    return ins


def switch_targets(dis, image, pc):
    start, reg, base, count = SWITCHES[pc]
    seq = list(dis.disasm(image[start:pc+2],start))
    check(len(seq)>=6 and seq[0].mnemonic=="cmp" and seq[0].op_str.split(", ")[0]==reg
          and seq[0].operands[1].type==X86_OP_IMM and seq[0].operands[1].imm==count-1
           and seq[1].mnemonic=="ja" and seq[1].operands[0].type==X86_OP_IMM,
          "switch bound",hex(pc))
    middle = [(i.mnemonic,i.op_str) for i in seq[2:-4]]
    check(middle==([("mov","eax, edi")] if reg=="edi" else []), "switch index",hex(pc))
    lea, load, add, jump = seq[-4:]
    check(lea.mnemonic=="lea" and lea.reg_name(lea.operands[0].reg)==base
          and lea.operands[1].mem.base==X86_REG_RIP, "table base",hex(pc))
    check(load.mnemonic=="movsxd" and load.op_str==f"rax, dword ptr [{base} + rax*4]"
          and add.mnemonic=="add" and add.op_str==f"rax, {base}"
          and jump.address==pc and jump.mnemonic=="jmp" and jump.op_str=="rax",
          "switch calculation",hex(pc))
    table = lea.address+lea.size+lea.operands[1].mem.disp
    check(0x382A000<=table<=0x44E5878-count*4, "switch outside rodata")
    return {table+offset for offset in struct.unpack_from(f"<{count}i",image,table)}


def dispatch_tables(dis, image):
    """Bind each assumed signature to its actual slot or tagged dispatch."""
    for pc,(start,obj,offset) in TAILS.items():
        seq = list(dis.disasm(image[start:pc+2],start))
        check(len(seq)>=3 and seq[0].mnemonic=="mov" and
              seq[0].op_str==f"rax, qword ptr [{obj}]" and seq[1].mnemonic=="mov" and
              seq[1].op_str==f"rax, qword ptr [rax + {offset:#x}]","tail slot",hex(pc))
        for i in seq[2:-1]:
            check(i.mnemonic in ("mov","add","pop") and not access(i)[1] & units("rax"),
                  "tail target overwritten",hex(pc))
        check(seq[-1].address==pc and seq[-1].mnemonic=="jmp" and seq[-1].op_str=="rax",
              "tail transfer",hex(pc))
    # Valid variant tags are a precondition. The mask alone permits 256.
    seq = list(dis.disasm(image[0x1A3A00C:TAG_CALL+3],0x1A3A00C,count=6))
    check(len(seq)==6 and [(i.mnemonic,i.op_str) for i in seq[:2]]==
          [("shr","rax, 0x1d"),("and","eax, 0x7f8")],"tag index")
    lea = seq[2]
    check(lea.mnemonic=="lea" and lea.op_str.startswith("rcx, [rip + ") and
          lea.address+lea.size+lea.operands[1].mem.disp==TAG_TABLE and
          [(i.mnemonic,i.op_str) for i in seq[3:]]==[
              ("lea","rdi, [rsp + 8]"),("lea","rsi, [rsp + 0x10]"),
              ("call","qword ptr [rax + rcx]")],"tag dispatch")


def arguments(pc, dirty, arity):
    used = expand(" ".join(INPUTS[:arity]))
    check(not dirty & used, "dirty argument",hex(pc),sorted(dirty & used))


def check_padding(dis, image, pc):
    """Verify the alignment word is not observed as a local variable.

    These calls have no stack arguments. Reject exposing RSP or moving it
    before discarding the word, except an explicit full overwrite. A pop
    is allowed only into a dead register immediately before a return or a
    checked register-only tail dispatch.
    """
    pending = [pc]
    seen = set()
    while pending:
        at = pending.pop()
        if at in seen:
            continue
        seen.add(at)
        i = decode(dis,image,at)
        after = at+i.size
        if (i.mnemonic,i.op_str) in (("add","rsp, 8"),("mov","qword ptr [rsp], 0")):
            continue
        if i.mnemonic=="pop":
            nxt = decode(dis,image,after)
            discard = i.op_str=="rcx" and nxt.mnemonic=="ret"
            tail = (i.op_str=="rax" and nxt.mnemonic=="jmp" and nxt.op_str in
                    ("qword ptr [rcx + 0x98]", "qword ptr [rcx + 0x88]", "qword ptr [rcx + 0xd0]"))
            check(discard or tail,"popped word may be consumed",hex(at),nxt.op_str)
            continue
        if i.mnemonic=="call":
            arg = i.operands[0]
            check(not (arg.type==X86_OP_MEM and arg.mem.base==X86_REG_RSP),
                  "alignment word used as a call target",hex(at))
        else:
            read,write = i.regs_access()
            check(X86_REG_RSP not in read+write and not i.group(CS_GRP_RET),
                  "stack word exposed",hex(at),i.mnemonic,i.op_str)
        if i.group(CS_GRP_JUMP):
            if i.operands[0].type==X86_OP_IMM:
                pending.append(i.operands[0].imm)
            else:
                check(at in SWITCHES,"unknown edge while checking padding",hex(at))
                pending.extend(switch_targets(dis,image,at))
        if i.mnemonic!="jmp":
            pending.append(after)
    return len(seen)


def methods(raw, elf):
    if __package__:
        from patcher import trigger_slots
    else:
        import trigger_slots
    selected = {trigger_slots.FIRST+v for v in trigger_slots.generate(raw)
                if v!=trigger_slots.EMPTY}
    required = {p+0x20 for p in selected} | {TAG_TABLE,TAG_TABLE+8}
    rel = {}
    for addr,kind,addend in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data()):
        if addr in required:
            check(kind==8 and addr not in rel, "unexpected relocation", hex(addr))
            check(struct.unpack_from("<Q",raw,addr-4096)[0]==addend, "relocation addend")
            rel[addr] = addend
    check(required==rel.keys(),"missing relocated method")
    targets = {rel[p+0x20] for p in selected}
    check(len(selected)==122 and len(targets)==85, "class table changed")
    check((rel[TAG_TABLE],rel[TAG_TABLE+8])==(0x1A3F460,0x1A3F4B0),"tag handlers")
    return rel


def trace(dis, image, roots, tags):
    dirty = frozenset(expand("rax rcx rdx r8") | {"flags"})
    pending = [(entry,dirty,True) for entry in sorted(roots)]
    states, entries, padding, opaque, branches = set(),set(roots),set(),set(),set()
    while pending:
        pc, live, boolean = pending.pop()
        if not live or (pc,live,boolean) in states:
            continue
        states.add((pc,live,boolean))
        if pc in IMPORTS:
            arguments(pc,live,IMPORTS[pc][1])
            opaque.add(pc)
            continue
        i = decode(dis,image,pc)
        after = pc+i.size
        uses,defs = access(i)
        if i.mnemonic=="push" and i.op_str=="rax" and live & units("rax"):
            if pc not in padding:
                check_padding(dis,image,after)
                padding.add(pc)
            uses -= units("rax")
        check(not live & uses,"input observed",hex(pc),i.mnemonic,i.op_str,sorted(live & uses))
        remaining = live-defs
        if i.group(CS_GRP_RET):
            result = units("al" if boolean else "rax")
            check(not live & result,"return depends on input",hex(pc))
            continue
        if i.mnemonic=="call" or i.group(CS_GRP_JUMP):
            operand = i.operands[0]
            if operand.type==X86_OP_IMM:
                targets = {operand.imm}
            elif pc in SWITCHES:
                branches.add(pc)
                targets = switch_targets(dis,image,pc)
            elif pc==TAG_CALL:
                # The two native tag handlers. No claims for invalid object
                # tags, which would address data outside this dispatch table.
                check(i.op_str=="qword ptr [rax + rcx]","tag dispatch")
                targets = tags
            else:
                if pc in TAILS:
                    check(i.mnemonic=="jmp" and i.op_str=="rax","tail dispatch",hex(pc))
                    arguments(pc,live,2)
                else:
                    check(pc in SLOTS and i.mnemonic=="call" and
                          i.op_str==f"qword ptr [rax + {SLOTS[pc]:#x}]",
                          "unknown transfer",hex(pc),i.mnemonic,i.op_str)
                    arguments(pc,live,3 if SLOTS[pc]==0xf8 else 2)
                opaque.add(pc)
                continue
            if i.mnemonic=="call":
                # Direct callees inherit the pending differences. On return
                # all of these registers are caller-saved, ending this slice.
                entries.update(targets)
                pending.extend((target,live,False) for target in targets)
                continue
            pending.extend((target,remaining,boolean) for target in targets)
        if i.mnemonic!="jmp":
            pending.append((after,remaining,boolean))
    return dict(states=len(states), entries=len(entries), padding=len(padding),
                imports=len(opaque & IMPORTS.keys()), indirect=len(opaque-IMPORTS.keys()),
                switches=len(branches))


SAVED = frozenset("rbx rbp r12 r13 r14 r15".split())
CONTEXT = frozenset(expand("rbx r14 r15"))
POST_CALL = frozenset(expand("rdx rcx r8") | {"flags"})


def local_frame(dis, image, entry):
    """Follow every normal path, including the caller after a nested call.

    The bypass removes 48 bytes of wrapper stack and changes the values
    of RBX/R14/R15 on entry. A method can save and restore those registers
    but may not use their old values as extra inputs. Check the frame, its
    local addressing and incoming saved-register differences together.
    """
    stack = [(entry, (), 0, CONTEXT)]
    shapes = {}
    seen = set()
    while stack:
        pc, saved, local, dirty = stack.pop()
        check(shapes.setdefault(pc,(saved,local))==(saved,local),"inconsistent frame",hex(pc))
        if (pc,dirty) in seen:
            continue
        seen.add((pc,dirty))
        i = decode(dis,image,pc)
        after = pc+i.size
        op = i.mnemonic
        args = i.operands
        used,defs = access(i)
        if op=="push":
            check(local==0 and args[0].type==X86_OP_REG, "unexpected push",hex(pc))
            if i.op_str=="rax":
                local = 8  # check_padding handles the caller's volatile data
            else:
                check(i.op_str in SAVED and i.op_str not in saved, "unknown spill",hex(pc))
                saved += (i.op_str,)
                used -= units(i.op_str)
        elif op=="pop":
            check(not local and saved and i.op_str==saved[-1],"restore mismatch",hex(pc))
            saved = saved[:-1]
            dirty = dirty | (units(i.op_str) & CONTEXT)
            defs -= units(i.op_str)
        elif op in ("add","sub") and args[0].type==X86_OP_REG and args[0].reg==X86_REG_RSP:
            check(args[1].type==X86_OP_IMM and args[1].imm>0, "dynamic frame", hex(pc))
            local += args[1].imm if op=="sub" else -args[1].imm
            check(local>=0,"unbalanced frame",hex(pc))
        elif i.group(CS_GRP_RET):
            check(not dirty & units("al"),"dirty boolean return",hex(pc))
            check(not saved and not local and not args, "bad return",hex(pc))
            continue
        elif op!="nop":
            if op=="call":
                check((8*len(saved)+local)%16==8,"unaligned call",hex(pc))
                if args[0].type==X86_OP_IMM and args[0].imm in NORETURN:
                    continue
            else:
                check(X86_REG_RSP not in i.regs_access()[1],"unexpected stack change",hex(pc))
            for operand in args:
                if operand.type==X86_OP_MEM and operand.mem.base==X86_REG_RSP:
                    size = 1 if op=="lea" else operand.size
                    check(not operand.mem.index and 0<=operand.mem.disp<=local-size,
                          "stack argument or saved word accessed",hex(pc),i.op_str)
                if operand.type==X86_OP_REG and operand.reg==X86_REG_RSP:
                    check(local and op=="mov","unexpected stack escape",hex(pc))
        # A SETcc can initialize only DL. Some bodies then copy EDX to
        # ECX and finally EAX. Propagate each pending high part through
        # these copies and require a defined AL on every normal return.
        copied = set()
        if op=="mov" and i.op_str in ("ecx, edx","eax, ecx"):
            dst,src = i.op_str.split(", ")
            copied = {register(dst)+"."+part.split(".")[1] for part in dirty & units(src)}
            used -= units(src)
        check(not dirty & used,"saved input observed",hex(pc),i.op_str,sorted(dirty & used))
        check(not ((defs & CONTEXT) - expand(" ".join(saved))),
              "write before saving context",hex(pc))
        remaining = (dirty-defs) | copied
        if op=="call":
            # RAX may carry a native result. Even if the other scratch
            # registers survive a call, reject explicit uses in this frame
            # until they are defined. Implicit arguments use the SysV ABI.
            remaining |= POST_CALL
        if i.group(CS_GRP_JUMP):
            if args[0].type==X86_OP_IMM:
                stack.append((args[0].imm,saved,local,remaining))
            else:
                check(pc in TAILS and op=="jmp" and i.op_str=="rax" and
                      not saved and not local,"unknown tail transfer",hex(pc))
        if op!="jmp":
            stack.append((after,saved,local,remaining))
    return len(shapes)


def imports(dis, image, elf):
    """Bind assumed external signatures and noreturn edges to actual imports."""
    names = {pc:row[0] for pc,row in IMPORTS.items()} | NORETURN
    got = {}
    for pc,name in names.items():
        i = decode(dis,image,pc)
        check(i.mnemonic=="jmp" and i.operands[0].mem.base==X86_REG_RIP,"not PLT",hex(pc))
        got[pc+i.size+i.operands[0].mem.disp] = name
    check(len(got)==len(names),"aliased import bindings")
    symtab = elf.get_section_by_name(".dynsym")
    for section in (".rela.plt",".rela.dyn"):
        data = elf.get_section_by_name(section).data()
        for address,kind,_ in struct.iter_unpack("<QQq",data):
            if address in got:
                check(kind & 0xffffffff in (6,7),"bad import binding",hex(address))
                sym = symtab.get_symbol(kind>>32)
                check(sym.name==got.pop(address),"wrong external",sym.name)
    check(not got,"unbound external",got)


def read_uleb(data, at, end):
    value = 0
    for shift in range(0,64,7):
        check(at<end,"truncated exception table")
        check(at<len(data),"truncated exception table")
        byte = data[at]
        check(shift<63 or byte<2,"overflow in exception table")
        at += 1
        value |= (byte & 127)<<shift
        if byte<128:
            return value,at
    raise ValueError("overflow in exception table")


def landing(image, frame, pc):
    """Return the cleanup PC or None for a call with no local handler.

    Decode only the encoding used in these native frames. The personality
    looks up the return address minus one, inside the call instruction.
    """
    start = frame["initial_location"]
    check(start<=pc<start+frame["address_range"],"wrong frame",hex(pc))
    at = frame.lsda_pointer
    if at is None:
        return None
    check(image[at:at+3]==bytes((255,255,1)),"unsupported LSDA",hex(at))
    length,at = read_uleb(image,at+3,len(image))
    end = at+length
    check(end<=len(image),"truncated exception table")
    matches = []
    while at<end:
        offset,at = read_uleb(image,at,end)
        size,at = read_uleb(image,at,end)
        pad,at = read_uleb(image,at,end)
        action,at = read_uleb(image,at,end)
        if offset<=pc-start<offset+size:
            check(action==0,"catch or filter",hex(pc),action)
            matches.append(start+pad if pad else None)
    check(len(matches)==1,"ambiguous call-site coverage",hex(pc))
    return matches[0]


EXCEPTION_SITES = {
    0x1248F8B:0x1248FE0, 0x1248F9E:0x1248FE0,  # wrapper cleanup
    0x124AE90:None, 0x2D753E4:None, 0x2D75417:None,  # native child dispatch
}


def verify_exceptions(dis, image, elf, unwind):
    addr,info = unwind._info(elf)
    index = unwind.index(elf)
    for pc,expected in EXCEPTION_SITES.items():
        call = decode(dis,image,pc)
        check(call.mnemonic=="call","call moved",hex(pc))
        _,record = index[bisect.bisect_right(index,(pc,1<<40))-1]
        frame = info._parse_entry_at(record-addr)
        point = pc+call.size-1
        check(landing(image,frame,point)==expected,"changed exception action",hex(pc))
        if expected is not None:
            check(unwind._state(frame,point)[0]==48,"wrapper stack depth")
    # With profiling disabled the wrapper's lifetime slot stays null.
    # Check both the cleanup and the null branch of the destructor.
    expect(dis,image,(
        (0x1248F3E, ("mov qword ptr [rsp], 0",)),
        (0x1248FE0, ("mov rbx, rax","mov rdi, rsp","call 0xb695d0",
                     "mov rdi, rbx","call 0x801890")),
        (0xB695D0, ("push r14","push rbx","push rax","mov r14, rdi",
                    "mov rbx, qword ptr [rdi]","test rbx, rbx","je 0xb695ef")),
        (0xB695EF, ("mov qword ptr [r14], 0","add rsp, 8","pop rbx","pop r14","ret")),
    ))


def expect(dis, image, sequences):
    for pc,expected in sequences:
        actual = tuple((i.mnemonic+" "+i.op_str).rstrip()
                       for i in dis.disasm(image[pc:pc+64],pc,count=len(expected)))
        check(actual==expected,hex(pc),"unexpected instruction sequence",actual)


FILTER_TABLE = 0x3829B00
FILTER_HITS = {0x1248F82:0x1248F9B,0x124AE87:0x124AE90,
               0x2D753DA:0x2D753E4,0x2D75408:0x2D75414}


def verify_filter(dis, image, pc, site, miss, slots, table=FILTER_TABLE):
    """Check the linked lookup, including the path to the actual native call."""
    def address(at, expected):
        i = decode(dis,image,at)
        check(i.mnemonic=="lea" and i.op_str.startswith("rcx, [rip ") and
              i.operands[1].mem.base==X86_REG_RIP and not i.operands[1].mem.index
              and i.addr_size==8 and at+i.size+i.disp==expected,
              "filter base",hex(at))
        return at+i.size

    pc = address(pc,slots.FIRST)
    # A 32-bit compare would let a class exactly 4 GiB away through.
    guard = ("mov rdx, rax","sub rdx, rcx",f"cmp rdx, {slots.LIMIT-slots.FIRST-0xc8:#x}",
             f"ja {miss:#x}",f"imul r8d, edx, {slots.FACTOR:#x}","shr r8d, 0x18")
    expect(dis,image,((pc,guard),))
    for _ in guard:
        pc += decode(dis,image,pc).size
    pc = address(pc,table)
    tail = ("cmp dword ptr [rcx + r8*4], edx",f"jne {miss:#x}")
    if site!=0x1248F82:
        tail += ("add rax, 0x10",)
    if site==0x124AE87:
        tail += ("mov rsi, r15",)
    expect(dis,image,((pc,tail+(f"jmp {FILTER_HITS[site]:#x}",)),))


# Optional v11 prefetch: bounds-checked pointer hints before the profile
# comparison. Only RCX/RDX and the flags are written; both edges skip to the
# profile check. The array bound is the original loop bound, so the loaded
# slot is exactly the element the unmodified loop would read next.
PREFETCH_PREFIX = {
    0x124AE87:("mov rdi, rbx","mov rax, qword ptr [rdi]"),
    0x2D753DA:("mov rcx, qword ptr [rdi + 0x78]","mov rdi, qword ptr [rcx]",
               "mov rax, qword ptr [rdi]"),
    0x2D75408:("mov rcx, qword ptr [r12 + 0x78]","mov rdi, qword ptr [rcx + rbx*8]",
               "mov rax, qword ptr [rdi]"),
}


def verify_prefetch(dis, image, pc, site):
    """Check one bounds-guarded pointer prefetch and its two skip edges."""
    def advance(at, count):
        for _ in range(count):
            at += decode(dis,image,at).size
        return at
    def edge(at, mnemonic, end):
        i = decode(dis,image,at)
        check(i.mnemonic==mnemonic and i.operands[0].type==X86_OP_IMM and
              i.operands[0].imm==end,"prefetch skip edge",hex(at),i.mnemonic,i.op_str)
    if site==0x124AE87:
        end = advance(pc,7)
        expect(dis,image,((pc,("lea rcx, [r14 + 1]","cmp rcx, r12")),))
        at = advance(pc,2)
        edge(at,"jae",end)
        expect(dis,image,((advance(at,1),("cmp dword ptr [rbp + 0x84], ecx",)),))
        at = advance(at,2)
        edge(at,"jle",end)
        expect(dis,image,((advance(at,1),("mov rdx, qword ptr [rbp + 0x78]",
                                         "prefetcht0 byte ptr [rdx + rcx*8]")),))
    elif site==0x2D753DA:
        end = advance(pc,4)
        expect(dis,image,((pc,("cmp r15, 1",)),))
        at = advance(pc,1)
        edge(at,"jbe",end)
        expect(dis,image,((advance(at,1),("mov rdx, qword ptr [rcx + 8]",
                                         "prefetcht0 byte ptr [rdx]")),))
    else:
        end = advance(pc,7)
        expect(dis,image,((pc,("lea rdx, [rbx + 1]","cmp rdx, r15")),))
        at = advance(pc,2)
        edge(at,"jae",end)
        expect(dis,image,((advance(at,1),("cmp dword ptr [r12 + 0x84], edx",)),))
        at = advance(at,2)
        edge(at,"jle",end)
        expect(dis,image,((advance(at,1),("mov rdx, qword ptr [rcx + rdx*8]",
                                         "prefetcht0 byte ptr [rdx]")),))
    return end


def verify_profiler(dis, stock, release, table=FILTER_TABLE, prefetch=False):
    """The switch is mutable. Check both the native toggle and the read sites.

    Require the fallback before the table lookup on each logical redirect.
    The wrapper has already sampled the switch at its validation site, so
    the redirect there must consult the owned R15 object, not the global.
    """
    if __package__:
        from patcher import trigger_slots as slots
    else:
        import trigger_slots as slots
    flag = 0x551B2C0
    for image in stock,release:
        for pc,reg in ((0x1DAD3E5,"r15"),(0x1248F46,"rax")):
            i = decode(dis,image,pc)
            check(i.mnemonic=="lea" and i.reg_name(i.operands[0].reg)==reg
                  and i.operands[1].mem.base==X86_REG_RIP
                  and pc+i.size+i.operands[1].mem.disp==flag,"profile flag address",hex(pc))
        expect(dis,image,(
            (0x1DAD43B, ("xor byte ptr [r15], 1",)),
            (0x1248F4D, ("cmp byte ptr [rax], 0","je 0x1248f7f","mov edi, dword ptr [rbx + 0x30]")),
            (0x1248F79, ("mov qword ptr [rsp], r15","jmp 0x1248f82","xor r15d, r15d")),
        ))
    for site,miss,prefix in (
        (0x1248F82,0x1248F88,("mov rax, qword ptr [rbx]","mov rdi, rbx")),
        (0x124AE87,0x124AE8D,("mov rdi, rbx","mov rax, qword ptr [rdi]")),
        (0x2D753DA,0x2D753E1,("mov rax, qword ptr [rdi + 0x78]","mov rdi, qword ptr [rax]",
                              "mov rax, qword ptr [rdi]")),
        (0x2D75408,0x2D75411,("mov rax, qword ptr [r12 + 0x78]","mov rdi, qword ptr [rax + rbx*8]",
                              "mov rax, qword ptr [rdi]")),
    ):
        jump = decode(dis,release,site)
        check(jump.mnemonic=="jmp" and jump.operands[0].type==X86_OP_IMM,"profile redirect")
        pc = jump.operands[0].imm
        if prefetch and site in PREFETCH_PREFIX:
            prefix = PREFETCH_PREFIX[site]
        expect(dis,release,((pc,prefix),))
        for _ in prefix:
            pc += decode(dis,release,pc).size
        if prefetch and site in PREFETCH_PREFIX:
            pc = verify_prefetch(dis,release,pc,site)
        guard = decode(dis,release,pc)
        if site==0x1248F82:
            check((guard.mnemonic,guard.op_str)==("test","r15, r15"),"profile lifetime")
        else:
            operand,value = guard.operands
            check(guard.mnemonic=="cmp" and operand.type==X86_OP_MEM and operand.size==1
                  and operand.mem.base==X86_REG_RIP and pc+guard.size+operand.mem.disp==flag
                  and value.type==X86_OP_IMM and value.imm==0,"profile comparison")
        pc += guard.size
        expect(dis,release,((pc,(f"jne {miss:#x}",)),))
        verify_filter(dis,release,pc+decode(dis,release,pc).size,site,miss,slots,table)
    check(struct.unpack_from("<256I",release,table)==tuple(slots.generate(stock)),
          "linked trigger table differs from original class selection")


def verify_returns(dis, image, prefetch=False):
    """Follow the low byte through the wrapper and the AND/OR consumers.

    On the unprofiled branch R15 is zero and the only surviving result
    from EAX is AL. Check both successors through the last use of each
    copied result. The OR loop restores a fresh index before continuing.
    """
    expect(dis,image,(
        (0x1248FA1, ("mov ebx, eax","test r15, r15","jne 0x1248fb1","jmp 0x1248fc1")),
        (0x1248FC1, ("mov eax, ebx","add rsp, 8","pop rbx","pop r12","pop r14","pop r15","ret")),
        (0x124AE93, ("test al, al","jne 0x124ae61","jmp 0x124af32")),
        (0x124AE61, ("add r14, 1","cmp r12, r14","je 0x124af36","mov rax, qword ptr [rbp + 0x78]")),
        (0x124AF32, ("xor eax, eax","jmp 0x124af38","mov al, 1","add rsp, 0x18")),
        (0x2D753E7, ("mov ecx, eax","mov al, 1","test cl, cl","jne 0x2d7542c","mov ecx, 1")),
        (0x2D75400, ("mov rbx, rcx","cmp r15, rcx","je 0x2d75422")),
        (0x2D7542C, ("add rsp, 8","pop rbx","pop r12","pop r14","pop r15","ret")),
        (0x124AF38, ("add rsp, 0x18","pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")),
        (0x2D7541A, ("lea rcx, [rbx + 1]","test al, al","je 0x2d75400",
                     "cmp rbx, r15","setb al","jmp 0x2d7542c")),
    ))
    # On a repeated OR iteration the patched caller enters a thunk here.
    pc = 0x2D75408
    i = decode(dis,image,pc)
    if i.mnemonic=="jmp":
        check(i.operands[0].type==X86_OP_IMM,"indirect OR redirect")
        pc = i.operands[0].imm
    parent = "mov rcx, qword ptr [r12 + 0x78]" if prefetch else "mov rax, qword ptr [r12 + 0x78]"
    expect(dis,image,((pc,(parent,)),))


def locate_table(stock, release, slots):
    """The generated class table is unique data in the RX tail."""
    pattern = struct.pack("<256I",*slots.generate(stock))
    at = release.find(pattern)
    check(at>=0 and release.find(pattern,at+1)==-1,"trigger table missing or duplicated")
    check(0x3829680<=at<0x382A000,"trigger table outside the RX tail",hex(at))
    return at


def verify(dis, stock, original, release, actual, unwind, prefetch=False):
    if __package__:
        from patcher import trigger_slots as slots
    else:
        import trigger_slots as slots
    table = locate_table(stock,release,slots)
    verify_profiler(dis,stock,release,table,prefetch)
    bindings = methods(stock,original)
    check(methods(release,actual)==bindings,"changed handler binding")
    tags = {bindings.pop(TAG_TABLE),bindings.pop(TAG_TABLE+8)}
    roots = set(bindings.values())
    for label,image,elf in (("original",stock,original), ("release",release,actual)):
        imports(dis,image,elf)
        dispatch_tables(dis,image)
        verify_exceptions(dis,image,elf,unwind)
        verify_returns(dis,image,prefetch and label=="release")
        pcs = sum(local_frame(dis,image,fn) for fn in sorted(roots))
        result = trace(dis,image,roots,tags)
        print(label, len(roots), "trigger bodies,", pcs, "frame PCs", result, flush=True)
