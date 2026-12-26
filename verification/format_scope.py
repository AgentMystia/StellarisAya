"""Trace native modifier-format options and prove one class of unobservable changed flags.

Assume valid frame-relative option storage, stable reads for a row visit,
and ordinary returning helpers preserving the caller's private bytes except
for their declared outputs. Direct calls are reconstructed from load segments.
The class is about the row formatter, not every possible consumer.
"""
from bisect import bisect_right
from collections import Counter,defaultdict
import io
import struct

from capstone import CS_GRP_JUMP, CS_GRP_RET, CS_AC_WRITE
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile
from .append_alias import check
from .contracts import access, expand, register
from .flag_consumers import dis, transfers, unwind
from .ideology_values import CATEGORIES
from .root_flow import take
from .marker_visibility import sha


FORMAT,WRAP,OUTER = 0xA25C50,0xE9FAB0,0xE9F530
DEFAULT = 0xF09180
SCALED = {0x22348E9:0x22348B3,0x247FFD6:0x247FFA2,0x24BF13D:0x24BF10C}
MASKED = {0x1055EFB,0x1055F82,0x1434A30}
HELPERS = {DEFAULT,OUTER,0x34B0220,0x34B1DA0,0x34B2420,0x34B1C80,0x34A1470}
FRAME = {"rsp","rbp"}
SAVED = {"rbp","rsp","rbx","r12","r13","r14","r15"}


def flow(code,data):
    forward,incoming = defaultdict(set),defaultdict(set)
    dispatch = False
    for pc,i in code.items():
        if i.group(CS_GRP_JUMP):
            target = i.operands[0]
            if target.type==X86_OP_IMM:
                if target.imm in code:
                    forward[pc].add(target.imm)
            else:
                check(pc==0x175BE60,"unreviewed computed branch")
                take(dis,data,0x175BE48,"cmp rax, 3","ja 0x175c466","lea rcx, [rip + 0x21bc213]",
                     "movsxd rax, dword ptr [rcx + rax*4]","add rax, rcx","jmp rax")
                base = 0x175BE59+0x21bc213
                forward[pc].update(base+v for v in struct.unpack_from("<4i",data,base))
                dispatch = True
        if not i.group(CS_GRP_RET) and i.mnemonic not in ("jmp","ud2","int3"):
            if pc+i.size in code:
                forward[pc].add(pc+i.size)
    queue = [min(code)]
    seen = set()
    while queue:
        pc = queue.pop()
        if pc in seen:
            continue
        check(pc in code,"invalid branch destination")
        seen.add(pc)
        for target in forward[pc]:
            incoming[target].add(pc)
            queue.append(target)
    if dispatch:
        for a,b in zip((0x175BE48,0x175BE4C,0x175BE52,0x175BE59,0x175BE5D),
                       (0x175BE4C,0x175BE52,0x175BE59,0x175BE5D,0x175BE60)):
            check(incoming[b]=={a},"interior switch entry")
    return incoming


def frame_address(i,op):
    if op.type!=X86_OP_MEM or op.mem.segment or op.mem.index:
        return None
    base = i.reg_name(op.mem.base)
    return (base,op.mem.disp) if base in FRAME else None


def writes(i,reg):
    return (i.mnemonic=="call" and reg not in SAVED or i.mnemonic!="call" and
            any(register(i.reg_name(r))==reg for r in i.regs_access()[1]))


class Local:
    def __init__(self,code,data):
        self.code = code
        self.entry = min(code)
        self.data = data
        self.prev = flow(code,data)
        self.helpers = set()

    def backward(self,pc,resolve):
        pending,seen,values = [pc],set(),set()
        while pending:
            at = pending.pop()
            if at in seen:
                continue
            seen.add(at)
            check(at!=self.entry and self.prev[at],("undefined option",hex(at)))
            for p in self.prev[at]:
                i = self.code[p]
                value = resolve(i)
                if value is None:
                    pending.append(p)
                else:
                    values.add(value)
        check(len(values)==1,("ambiguous option",hex(pc),values))
        return values.pop()

    def pointer(self,pc,reg,depth=0):
        check(depth<4,"ambiguous option pointer")
        def resolve(i):
            if not writes(i,reg):
                return None
            a,b = i.operands
            check(i.mnemonic in ("lea","mov") and i.reg_name(a.reg)==reg,("pointer",hex(i.address)))
            if i.mnemonic=="lea":
                out = frame_address(i,b)
            else:
                check(b.type==X86_OP_REG,"indirect frame address")
                source = i.reg_name(b.reg)
                out = (source,0) if source in FRAME else self.pointer(i.address,source,depth+1)
            check(out,("indirect options",hex(i.address)))
            return out
        return self.backward(pc,resolve)

    def register_byte(self,pc,reg,part):
        def resolve(i):
            if not writes(i,reg):
                return None
            check(i.mnemonic in ("movabs","mov","xorps","pxor"),("unknown value",hex(i.address)))
            a,b = i.operands
            check(a.type==X86_OP_REG and register(i.reg_name(a.reg))==reg and
                  (part<a.size or a.size==4),"partial register")
            if i.mnemonic in ("xorps","pxor"):
                check(a.reg==b.reg,"vector not zeroed")
                return 0
            check(b.type==X86_OP_IMM,"nonliteral formatter option")
            return (b.imm>>(part*8))&255 if part<a.size else 0
        return self.backward(pc,resolve)

    def option_byte(self,pc,addr,offset):
        frame,base = addr
        def resolve(i):
            if i.mnemonic=="call":
                op = i.operands[0]
                check(op.type==X86_OP_IMM,("indirect helper",hex(i.address)))
                check(op.imm in HELPERS,("unknown helper",hex(i.address)))
                self.helpers.add(op.imm)
                if op.imm==DEFAULT:
                    check(self.pointer(i.address,"rdi")==addr,"default option pointer")
                    default = struct.pack("<IB3xIIQ",0x10000,0,2,0xffffffff,100000)
                    return default[offset]
                if op.imm==0x34B0220:
                    dest,disp = self.pointer(i.address,"rdi")
                    check(dest==frame and (disp>=base+32 or disp+48<=base),"string subobject")
                return None
            check(not writes(i,frame),("changed frame",hex(i.address)))
            for operand in i.operands:
                if operand.type==X86_OP_MEM and operand.access&CS_AC_WRITE:
                    dst = frame_address(i,operand)
                    if dst is None or dst[0]!=frame:
                        continue
                    part = base+offset-dst[1]
                    if 0<=part<operand.size:
                        a,b = i.operands
                        if i.mnemonic in ("or","and"):
                            check(b.type==X86_OP_IMM and a.size==1,"byte update")
                            prev = self.option_byte(i.address,addr,offset)
                            return ((prev|b.imm) if i.mnemonic=="or" else (prev&b.imm))&255
                        check(i.mnemonic in ("mov","movaps","movdqa","movups","movdqu"),
                              ("unrecognized option store",hex(i.address)))
                        if b.type==X86_OP_IMM:
                            return (b.imm>>(part*8))&255
                        check(b.type==X86_OP_REG,"option store")
                        return self.register_byte(i.address,register(i.reg_name(b.reg)),part)
        return self.backward(pc,resolve)

    def options(self,pc):
        addr = self.pointer(pc,"rdx")
        def value(at,n):
            return int.from_bytes(bytes(self.option_byte(pc,addr,at+k) for k in range(n)),"little")
        result = dict(mask=hex(value(12,4)),mode=value(4,1),sign=hex(value(1,1)))
        if pc in SCALED:
            start = SCALED[pc]
            a,b = ("r14","rbx") if pc==0x22348E9 else ("rbx","rbp")
            end = take(dis,self.data,start,f"imul rax, {a}, 0x186a0",f"lea rcx, [{b} + 0x186a0]",
                       f"cmp {b}, rax","mov eax, 0x186a0","cmovg rax, rcx")
            store = self.code[end]
            check(store.mnemonic=="mov" and store.reg_name(store.operands[1].reg)=="rax"
                  and frame_address(store,store.operands[0])==(addr[0],addr[1]+16),
                  "conditional scale")
            p = start
            while p!=pc:
                i = self.code[p]
                check(p<=end or i.mnemonic=="lea","overwritten conditional scale")
                check(self.prev[p+i.size]=={p},"conditional scale interior branch")
                p += i.size
            result["scale"] = "conditional"
        else:
            result["scale"] = value(16,8)
        return result


def callers(data):
    elf = ELFFile(io.BytesIO(data))
    idx = unwind.index(elf)
    addr,info = unwind._info(elf)
    frames,groups = {},{}
    for segment in elf.iter_segments():
        if segment["p_type"]!="PT_LOAD" or not segment["p_flags"]&1:
            continue
        for pc,_,op in transfers(segment.data(),segment["p_vaddr"],{OUTER}):
            start,position = idx[bisect_right(idx,(pc,1<<48))-1]
            if start not in frames:
                frame = info._parse_entry_at(position-addr)
                stop = start+frame["address_range"]
                check(start==frame["initial_location"] and start<=pc<stop,"missing caller frame")
                code = {i.address:i for i in dis.disasm(data[start:stop],start)}
                check(max(code)+code[max(code)].size==stop,"truncated caller")
                frames[start] = code
            code = frames[start]
            if pc==0xE9F50A:
                # A putative JL in the address bytes of a LEA.
                check(pc not in code and op=="0x7c" and 0xE9F508 in code,"new branch into formatter")
                take(dis,data,0xE9F508,"lea rdi, [rsp + 0x20]")
                continue
            check(op=="e8" and pc in code and code[pc].mnemonic=="call"
                  and code[pc].op_str==hex(OUTER),"unreviewed formatter entry")
            groups[pc] = code
    check(len(groups)==41,"expected direct calls")
    return groups


def neutral(data):
    """The masked and hidden skips rejoin without observing differing registers."""
    take(dis,data,0xA25DA9,"mov rcx, qword ptr [rdx + 0x38]","mov rax, r14","shl rax, 4",
         "movsxd rdx, dword ptr [rcx + rax + 8]","mov rbx, qword ptr [rip + 0x3da1778]",
         "imul r15, rdx, 0xb0","mov eax, dword ptr [rbx + r15 + 0xa8]","test al, 4",
         "jne 0xa25d90","mov rsi, qword ptr [rsp + 0x48]","mov esi, dword ptr [rsi + 0xc]",
         "test esi, esi","je 0xa25de9","test dword ptr [rbx + r15 + 0x9c], esi",
         "je 0xa25d90")
    # Trace the full RAX even though at entry only bit 2 may differ.
    # On the short return RSI can differ. Verify the two direct
    # continuations that define RSI before touching it again.
    take(dis,data,0xE9FACD,"mov rdi, r14","mov rsi, r15")
    take(dis,data,0xEA176E,"call 0xa25c50","lea rdi, [rsp + 0x70]","lea rsi, [rsp + 0x10]")
    todo = [(0xA25D90,frozenset(expand("rax rsi")|{"flags"}))]
    seen = set()
    while todo:
        pc,dirty = todo.pop()
        if not dirty or (pc,dirty) in seen:
            continue
        seen.add((pc,dirty))
        check(0xA25C50<=pc<0xA27AAA,"left formatter with a difference")
        i = next(dis.disasm(data[pc:pc+15],pc))
        uses,defs = access(i)
        check(i.mnemonic!="call" and not dirty&uses,
              ("observable skip difference",hex(pc)))
        if i.group(CS_GRP_RET):
            check(pc==0xA27319 and dirty<=expand("rsi"),"different nonvolatile return")
            continue
        if i.group(CS_GRP_JUMP):
            check(i.operands[0].type==X86_OP_IMM,"unresolved skip jump")
            todo.append((i.operands[0].imm,dirty-defs))
        if i.mnemonic!="jmp":
            todo.append((pc+i.size,dirty-defs))
    return len(seen)


def routes(data):
    # Bind the output pointer, object, context, and unchanged option
    # pointer passed through +0xa8. The global context lookup may execute.
    take(dis,data,OUTER,"push rbp","push r15","push r14","push r12","push rbx",
         "mov r14, rdx","mov rbx, rsi","mov r15, rdi","lea rax, [rip + 0x3c30150]",
         "mov rdi, qword ptr [rax]","test rdi, rdi","je 0xe9f56b",
         "lea r12, [rip + 0x39280b1]","mov bpl, byte ptr [r12]","mov byte ptr [r12], 1",
         "call 0xbc97d0","mov byte ptr [r12], bpl","jmp 0xe9f572",
         "mov rax, qword ptr [rip + 0x3c23d56]","mov rbp, qword ptr [rbx]",
         "mov rdi, r15","mov rsi, rbx","mov rdx, rax","mov rcx, r14",
         "call qword ptr [rbp + 0xa8]")
    take(dis,data,WRAP,"push r15","push r14","push rbx","sub rsp, 0x30","mov rbx, rdx",
         "mov r14, rdi","mov r15, rsp","mov rdi, r15","mov rdx, rcx","call 0xa25c50",
         "mov rdi, r14","mov rsi, r15","mov rdx, rbx","call 0xe89b50")
    take(dis,data,0x1457FA0,"push rbp","push r15","push r14","push r13","push r12",
         "push rbx","sub rsp, 0xc18","mov r14, rcx","mov r15, rdx","mov rbp, rsi",
         "mov r12, rdi","cmp byte ptr [rcx + 4], 1","jne 0x1457fde")
    take(dis,data,0x1457FDE,"cmp qword ptr [rbp + 0xd0], 0","je 0x1458231")
    take(dis,data,0x1458231,"mov rdi, r12","mov rsi, rbp","mov rdx, r15","mov rcx, r14",
         "call 0xe9fab0","jmp 0x1458332")
    take(dis,data,DEFAULT,"mov dword ptr [rdi], 0x10000","mov byte ptr [rdi + 4], 0",
         "movabs rax, 0xffffffff00000002","mov qword ptr [rdi + 8], rax",
         "mov qword ptr [rdi + 0x10], 0x186a0","mov qword ptr [rdi + 0x18], 0",
         "add rdi, 0x20","lea rsi, [rip + 0x2bf36c5]","jmp 0x34b0220")
    # Sign filters follow the call that obtains the localized name.
    take(dis,data,0xA25F22,"lea r12, [rbx + r15]","lea rdi, [rsp + 0x1a0]","mov rsi, r12",
         "call 0xa28990","test byte ptr [rsp + 0xf], 8","je 0xa25f46","test r13, r13",
         "jg 0xa27270","test byte ptr [rsp + 0xf], 0x10","je 0xa25f56")
    # Track the exact option source to the row header. Other calls in the
    # prologue may alter the output but not the private argument spills.
    take(dis,data,FORMAT,"push rbp","push r15","push r14","push r13","push r12","push rbx",
         "sub rsp, 0x228","mov rbp, rdx","mov qword ptr [rsp + 0xe8], rsi")
    take(dis,data,0xA25D24,"mov qword ptr [rsp + 0x48], rbp","mov rdi, qword ptr [rsp + 0x40]",
         "call 0x34b2420","mov dword ptr [rsp + 0x134], eax",
         "mov rdx, qword ptr [rsp + 0xe8]","cmp dword ptr [rdx + 0x44], 0",
         "jle 0xa272a7","mov rcx, qword ptr [rsp + 0x48]","mov al, byte ptr [rcx + 1]",
         "mov byte ptr [rsp + 0xf], al")
    for op in dis.disasm(data[0xA25C6C:0xA25D24],0xA25C6C):
        check(not writes(op,"rbp") and not writes(op,"rsp"),"changed prologue spill")
    elf = ELFFile(io.BytesIO(data))
    words = {p:t for p,k,t in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
             if k==8}
    # Relative pointer pairs. Real callers can dispatch to additional
    # classes, in particular an external subclass is not covered here.
    cases = Counter(words.get(p+0x58) for p,t in words.items() if t==OUTER)
    check(cases=={WRAP:19,0x1457FA0:3},"different slot pairing")
    return {hex(k):v for k,v in cases.items()}


def empty_worker(data,code):
    """Continue the empty-source result from ideology_values.py to formatting.

    Condition on that successful native binding and the unchanged empty
    payload. The intervening string buffers are private and disjoint.
    """
    # This source-only verifier does not inspect the player's scripts.
    # ordering.check_registration runs both the empty and nonempty
    # fixtures. This argument applies only to the first of those cases.
    take(dis,data,0x14C75EE,"mov qword ptr [rbp - 0x140], 4")
    take(dis,data,0x14C7653,"lea rax, [rip + 0x307af86]","add rax, 0x10",
         "mov qword ptr [rbp - 0x180], rax","mov rax, qword ptr [rip + 0x35fd8bc]",
         "mov rsi, qword ptr [rax + 0x78]","mov qword ptr [rbp - 0xb8], rdi",
         "movsxd rax, dword ptr [rdi + 0x3410]","imul rcx, rax, 0x186a0",
         "movaps xmmword ptr [rbp - 0x80], xmm0","mov qword ptr [rbp - 0x70], 0",
         "add rsi, 0x78","sub rsp, 8","lea rdi, [rbp - 0x180]","lea rdx, [rbp - 0x80]",
         "mov r8d, 0xffffffff","xor r9d, r9d","push 0","call 0xa37c90","add rsp, 0x10",
         "mov rax, qword ptr [rbp - 0x70]","test rax, rax","je 0x14c7701")
    take(dis,data,0x14C7623,"xorps xmm0, xmm0")
    take(dis,data,0x14C7701,"mov rdi, qword ptr [rbp - 0x80]","test rdi, rdi","jne 0x14c76f0")
    take(dis,data,0x14C7870,"lea rdi, [rbp - 0xb0]","lea rsi, [rbp - 0x180]",
         "lea rdx, [rbp - 0x80]","call 0xe9f530","lea rsi, [rbp - 0xb0]",
         "mov rdi, r15","call 0x34b1c80")
    take(dis,data,0xA25C40,"cmp dword ptr [rdi + 0x44], 0","sete al","ret")
    elf = ELFFile(io.BytesIO(data))
    words = {p:t for p,k,t in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data()) if k==8}
    check(words[0x45425F0+0xA8]==WRAP,"worker virtual formatter")
    calls,stores = [],[]
    for pc,i in code.items():
        if not (0x14C75EE<=pc<0x14C76AF or 0x14C770A<=pc<0x14C7882):
            continue
        check(not writes(i,"rbp"),"worker lost frame")
        if i.group(CS_GRP_JUMP):
            check(i.operands[0].type==X86_OP_IMM and
                  (0x14C770A<=i.operands[0].imm<0x14C7870 or i.operands[0].imm==0x14C7B37),
                  "worker branch outside string loop")
        if i.mnemonic=="call":
            calls.append(i.op_str)
        for op in i.operands:
            if op.type!=X86_OP_MEM or not op.access&CS_AC_WRITE:
                continue
            addr = frame_address(i,op)
            if addr is None:
                stores.append((pc,i.op_str))
                continue
            check(addr[0]=="rbp","unexpected stack base")
            if pc!=0x14C75EE:
                check(addr[1]+op.size<=-0x140 or addr[1]>=-0x138,"modified row count")
    check(calls==[hex(v) for v in (0x3508370,0x34A1410,0x801EB0,0x3507F30,0x34B1C80,
                                  0x34A1470,0x34B2420,0x34B1DA0,0x34B0220)],"worker helper")
    check(stores==[(0x14C778B,"byte ptr [rax], cl"),(0x14C77A5,"byte ptr [rax + r14], 0")],
          "unreviewed worker write")
    return dict(source="empire_size",merge="0x14c76af",format="0x14c7882",
                row_count=0,private_string_writes=len(stores),ordinary_helpers=len(calls))


def analyze(data):
    bindings = routes(data)
    joined = neutral(data)
    sites = {}
    groups = callers(data)
    for pc,code in groups.items():
        reader = Local(code,data)
        options = reader.options(pc)
        mask = int(options["mask"],16)
        eligible = [597+k for k,c in enumerate(CATEGORIES) if not mask or c&mask]
        check(mask==(0x407c if pc in MASKED else 0xffffffff) and
              bool(eligible)==(pc not in MASKED),"unexpected mask eligibility")
        check(options["mode"]==0 and options["sign"]==("0x2" if pc==0x14C7882 else "0x0"),
              "unexpected formatting mode or flags")
        check(options["scale"]==("conditional" if pc in SCALED else 100000),"unexpected scale")
        sites[hex(pc)] = dict(function=hex(min(code)),options=options,category_eligible=eligible,
                              helpers=[hex(p) for p in sorted(reader.helpers)])
    return dict(slots=bindings,skip_states=joined,sites=sites,
                empty_payload=empty_worker(data,groups[0x14C7882]))


def verify(stock,product):
    left = analyze(stock)
    check(analyze(product)==left,"different formatter contracts")
    return dict(stock=sha(stock),release=sha(product),**left,
                scope="Indexed direct calls only. Category eligibility is not reachability or "
                      "equality of upstream callbacks. Requires intact private frame storage, "
                      "preserved arguments and string helpers confined to their own destinations. "
                      "A classified row is silent only for a nonzero disjoint category mask "
                      "with the checked unchanged option bytes and stable definitions. "
                      "The worker additionally depends on the checked empty empire_size binding.")
