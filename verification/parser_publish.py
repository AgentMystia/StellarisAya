"""Publication boundaries for the retained parser OR in a binary field loop.

Use an in-memory stream and actual field, modifier, lexer and file methods.
Calls and returns alone need not drain a local FIFO. Separate the field
loop from the outer game-state reader, which exchanges a progress word.
The two readers need not be nested in a particular save.
"""
from collections import Counter
import ctypes as ct
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile
import unicorn as u
from unicorn import x86_const as reg

if __package__:
    from . import load_children, load_order, marker_order, marker_reverse as rev, reader_epoch
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import load_children, load_order, marker_order, marker_reverse as rev, reader_epoch

iv,mv,o = rev.iv,rev.mv,rev.o
expect,check,dis = reader_epoch.expect,reader_epoch.check,reader_epoch.DIS
RIP,RSP,RAX = reg.UC_X86_REG_RIP,reg.UC_X86_REG_RSP,reg.UC_X86_REG_RAX
READER,LEX,FILE,DATA = (o.ARENA+n for n in (0x1000,0xB000,0xB800,0xBA00))
SLOTS = {
    o.VT+32:0xA258F0,o.VT+40:0xE9D660,o.VT+48:0x354F270,
    o.VT+56:0x354F280,o.VT+64:0xE9D3F0,
    0x479C468:0x354BED0,0x479C478:0x354CAA0,0x44F3280:0xA34FE0,
    0x47989C8:0x3496D10,0x4798A00:0xD0F790,0x4798A28:0xD0F7C0,0x4798A30:0x3496E10,
}


def bindings(data):
    elf = ELFFile(io.BytesIO(data))
    expected = SLOTS.copy()
    for point,ti,addr,name in ((o.VT,0x45426A8,0x3882548,"9CModifier"),
            (0x479C458,0x479C4C0,0x3AFF337,"9CBinLexer"),
            (0x47989A8,0x4798A50,0x3AF04DA,"11CMemoryFile")):
        expected[point-8],expected[ti+8] = ti,addr
        check(data[addr:addr+len(name)+1]==name.encode()+b"\0","parser RTTI")
    rows = [(a,b,c) for a,b,c in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
            if a in expected]
    check(sorted(rows)==sorted((a,8,c) for a,c in expected.items()),"parser binding")
    plt = elf.get_section_by_name(".rela.plt")
    syms = elf.get_section(plt["sh_link"])
    for pc,name in ((0x801400,"__isoc99_sscanf"),(0x801470,"strncpy"),(0x8005A0,"strtoll")):
        i = next(dis.disasm(data[pc:pc+15],pc))
        check(i.mnemonic=="jmp" and i.op_str.startswith("qword ptr [rip + ") and
              [(r["r_info_type"],syms.get_symbol(r["r_info_sym"]).name)
               for r in plt.iter_relocations() if r["r_offset"]==pc+i.size+i.disp]==[(7,name)],
              "parser libc")


def continuation(data):
    # The first zero is the modifier's byte. It precedes K, so observing
    # it cannot certify that the later store has propagated.
    expect(data,0xA25BE8,"mov byte ptr [rbx + 0xb0], 0",
           "or dword ptr [rax + r12 + 0xa8], 0x20000100","jmp 0xa25c01")
    pops = ("pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp")
    expect(data,0xA25C01,"mov eax, r13d","add rsp, 0x48",*pops,"ret")
    expect(data,0xE9D404,"cmp qword ptr [rip + 0x3c27b1c], 0","je 0xe9d4c9")
    expect(data,0xE9D4C9,"mov rsi, rbx","add rsp, 0x88",*pops,"jmp 0xa25a50")
    expect(data,0xE9D52B,"call 0xa25a50","mov ebx, eax","mov rsi, qword ptr [rsp + 0x68]",
           "lea rax, [rsp + 0x78]","cmp rsi, rax","je 0xe9d554",
           "mov rdx, qword ptr [rsp + 0x78]","add rdx, 1","lea rdi, [rsp + 0x58]",
           "call 0x34a1470","mov eax, ebx","add rsp, 0x88",*pops,"ret")
    expect(data,0xE9D66A,"mov rax, qword ptr [rdi]","call qword ptr [rax + 0x40]",
           "test al, al","je 0xe9d67c","add rsp, 8","pop rbx","pop r14","ret")
    expect(data,0x354E860,"mov rax, qword ptr [r14]","mov rdi, r14","mov rsi, r12",
           "call qword ptr [rax + 0x28]","mov rdi, r15","mov rsi, r12","call 0x35502e0",
           "mov rsi, qword ptr [rsp + 0x130]","mov rbp, qword ptr [rsp + 0x138]",
           "lea rax, [rsp + 0x140]","cmp rsi, rax","je 0x354e8a8")
    expect(data,0x35502EE,"mov r14, rdi","lea rax, [rdi + 0x20]","mov dword ptr [rdi], 0",
           "mov qword ptr [rdi + 8], 0","mov qword ptr [rsp + 0x60], rax",
           "mov qword ptr [rdi + 0x10], rax","mov qword ptr [rdi + 0x18], 0",
           "mov byte ptr [rdi + 0x20], 0","mov rbx, qword ptr [rsi + 0x10]",
           "test rbx, rbx","je 0x355040f")
    expect(data,0x355040F,"mov rax, r14","add rsp, 0x68",*pops,"ret")
    expect(data,0x354E8A8,"test rbp, rbp","je 0x354e7c0")
    expect(data,0x354E7C0,"mov rbp, qword ptr [r12 + 0x30]","cmp byte ptr [rbp + 0x13c], 0",
           "jne 0x354e7ed","mov rax, qword ptr [rbp]","mov rdi, rbp","call qword ptr [rax + 0x10]")


class BinaryReader(iv.Definitions):
    """Retain the real numeric parser. Model only specific library inputs."""
    def external(self,cpu,pc,size,user):
        if pc!=o.BASE+iv.READ_AMOUNT:
            return super().external(cpu,pc,size,user)

    def libc(self,cpu,pc,size,user):
        call = pc-o.BASE
        if call not in (0x801470,0x801400,0x8005A0):
            return super().libc(cpu,pc,size,user)
        a,b,c = [cpu.reg_read(r) for r in o.REGS[:3]]
        if call==0x801470:
            check(c<=64 and 0 not in cpu.mem_read(b,c),"nonliteral strncpy")
            if c:
                cpu.mem_write(a,bytes(cpu.mem_read(b,c)))
            result = a
        else:
            check(cpu.mem_read(a,5)==b"5000\0","numeric text")
            if call==0x801400:
                check(cpu.mem_read(b,5)==b"%lld\0","numeric format")
                cpu.mem_write(c,o.q(5000))
                result = 1
            else:
                check(b==0 and c==10,"integer base")
                result = 5000
        sp = cpu.reg_read(RSP)
        cpu.reg_write(RAX,result)
        cpu.reg_write(RIP,int.from_bytes(cpu.mem_read(sp,8),"little"))
        cpu.reg_write(RSP,sp+8)


def trace(data,names):
    """Read three fields through CMemoryFile. No game files or OS calls."""
    m = BinaryReader(data)
    m.register()
    cpu = m.u
    pages = {p&-4096 for p in SLOTS}
    for page in sorted(pages|{0x4AC2000}):
        if not any(a<=o.BASE+page<=b for a,b,_ in cpu.mem_regions()):
            cpu.mem_map(o.BASE+page,4096,u.UC_PROT_READ)
    for p,target in SLOTS.items():
        cpu.mem_write(o.BASE+p,o.q(o.BASE+target))
    rev.script_flag.vector(cpu,rev.PRIVATE,rev.KEY,rev.ROW)
    for offset in (24,64):
        cpu.mem_write(rev.PRIVATE+offset,iv.i32(4))
    cpu.mem_write(READER,bytes(0x500))
    cpu.mem_write(READER+0x30,o.q(LEX))
    cpu.mem_write(LEX,o.q(o.BASE+0x479C458,FILE))
    for token in (LEX+0x18,READER+0x38,READER+0x158,READER+0x278):
        cpu.mem_write(token+16,o.q(token+32,256))
    raw = b"".join(struct.pack("<HHHH4s",k,1,15,4,b"5000") for k in iv.TOKENS)
    cpu.mem_write(FILE,o.q(o.BASE+0x47989A8))
    cpu.mem_write(FILE+0x88,o.q(DATA,len(raw)))
    cpu.mem_write(DATA,raw)
    for row in o.ROWS:
        cpu.mem_write(mv.word(row),iv.i32(o.INITIAL))
    # Taken literally, the two controls have a ready but empty token
    # dictionary, or actual token names with an empty static registry.
    cpu.mem_write(o.BASE+0x551DB00,b"\1")
    if names:
        table = 0x30000000
        cpu.mem_map(table,0x100000)
        cpu.mem_write(o.BASE+0x551DAE8,o.q(table))
        cpu.mem_write(o.BASE+0x551DAF4,iv.i32(0x471E))
        for k,text in [(1,"="),*zip(iv.TOKENS,iv.KEYS,strict=True)]:
            addr = table+0xF0000+(k&255)*128
            cpu.mem_write(addr,text.encode()+b"\0")
            cpu.mem_write(table+k*48+16,o.q(addr,len(text),len(text)+1))
        cpu.mem_write(o.BASE+0x4AC2F70,o.q(o.ARENA+0x9000))
        cpu.mem_write(o.ARENA+0x9000,o.q(o.BASE+0x44F3270))
        cpu.mem_write(o.BASE+iv.REGISTRY,o.q(o.ARENA+0x9800))
    cpu.mem_write(rev.SP,o.q(o.RETURN))
    cpu.reg_write(RSP,rev.SP)
    cpu.reg_write(reg.UC_X86_REG_RDI,READER)
    cpu.reg_write(reg.UC_X86_REG_RSI,rev.PRIVATE)
    steps = []
    cpu.hook_add(u.UC_HOOK_CODE,lambda vm,pc,n,user:steps.append(pc-o.BASE))
    m.accesses.clear()
    cpu.emu_start(o.BASE+0x3552E20,o.RETURN,count=40000)
    check(cpu.reg_read(RIP)==o.RETURN and cpu.reg_read(RSP)==rev.SP+8,"modifier return")
    check(cpu.mem_read(rev.ROW,48)==b"".join(struct.pack("<qII",5000,k,0) for k in o.ROWS),
          "parser rows")
    initial = iv.i32(o.INITIAL)
    check(m.accesses==[mv.Access(rev.PARSER,mv.word(k),initial,out)
                      for k in o.ROWS for out in (None,initial)],"retained writes")
    after = steps[steps.index(rev.PARSER):]
    check(steps.count(0xE9D52B if names else 0xE9D4DD)==3 and
          after.count(rev.PARSER)==after.count(0x354E872)==after.count(0x354E7D5)==3 and
          after.count(0x354E869)==2 and after[-1]==0xA25A18,"next fields")
    calls = Counter(pc for pc in after if pc<0x803000 or pc in (iv.ALLOC,iv.DELETE))
    allowed = {0x801EB0,0x801470,0x801400}
    if names:
        allowed.update((0x8005A0,0x8016F0,iv.ALLOC,iv.DELETE))
    check(calls.keys()==allowed,"unaccounted library call")
    # Reject even an unexpected instruction class in the interval. The
    # external calls are modeled separately, never decoded as PLT bodies.
    ordinary = set(("mov movabs movsxd movzx movsx pop push call cmp lea add je ret jne test jmp "
                    "sub shl xor jge jle nop jg setle cdqe sete setb imul or cmove setne cmovne "
                    "jl ja jb neg js jbe jae cmovs cmovg shr sar cmovb and").split())
    for pc in set(after)-calls.keys():
        ins = next(dis.disasm(data[pc:pc+15],pc))
        check(ins.mnemonic in ordinary and 0xf0 not in ins.prefix,("unverified ordering",hex(pc)))
    # Separately exercise the next *outer* game's field prefix. The
    # fixture does not assert a concrete parent-child relation to it.
    progress = o.ARENA+0xE800
    cpu.mem_write(o.BASE+reader_epoch.PROGRESS,o.q(progress))
    cpu.mem_write(progress,iv.i32(42))
    cpu.reg_write(RSP,rev.SP)
    cpu.reg_write(reg.UC_X86_REG_RSI,READER)
    cpu.reg_write(reg.UC_X86_REG_RDI,o.ARENA+0xE000)
    cpu.reg_write(reg.UC_X86_REG_RDX,0x2CB1)
    steps.clear()
    cpu.emu_start(o.BASE+0xB8D370,o.BASE+0xB8D3DF,count=96)
    check(cpu.reg_read(RIP)==o.BASE+0xB8D3DF and steps[-1]==0xB8D3DB and
          cpu.mem_read(progress,4)==iv.i32(100) and cpu.reg_read(RAX)==42,"progress exchange")
    return dict(rows=list(o.ROWS),writer=hex(rev.PARSER),after_first_inclusive=len(after),
                path_sha256=hashlib.sha256(struct.pack(f"<{len(after)}I",*after)).hexdigest(),
                library_entries={hex(pc):n for pc,n in sorted(calls.items())},
                last="0xa25a18",next_field_calls=2,separate_outer_exchange=[42,100])


def first_clear():
    """Induction on an arbitrary queue for one row, projecting only bit 2.

    Before the first published clear the shared bit is one. A local FIFO
    consists of a prefix of ones (h skipped, k retained) and optionally a
    zero suffix starting with a retained clear. 'z' means a clear has been
    issued locally. No zero can drain before the first clear. The prefix
    need not have any particular H/K order. At the first published clear
    its owner's prefix is exhausted by FIFO. Every other thread must also
    have exhausted *only the prefix*, not the whole queue. Afterwards all
    payloads, reads and publications are zero, including future H and K.
    """
    smt = """
      (declare-const m Bool)
      (declare-const z Bool)
      (declare-const h Int)
      (declare-const k Int)
      (define-fun inv ((b Bool) (i Int) (j Int)) Bool
        (and (>= i 0) (>= j 0) (=> (not b) (= (+ i j) 0))))
      (define-fun pre () Bool (inv m h k))
      (define-fun stock () Bool (and (not z) (or (> (+ h k) 0) m)))
      (define-fun release () Bool (and (not z) (or (> k 0) m)))
      (define-fun delta () Int (ite stock 1 0))
    """
    z3 = ct.CDLL("libz3.so.4")
    ptr = ct.c_void_p
    def call(name,result,*args):
        f = getattr(z3,"Z3_"+name)
        f.restype,f.argtypes = result,args
        return f
    config = call("mk_config",ptr)()
    context = call("mk_context",ptr,ptr)(config)
    call("del_config",None,ptr)(config)
    run = call("eval_smtlib2_string",ct.c_char_p,ptr,ct.c_char_p)
    results = {}
    def proof(name,bad,expected="unsat"):
        query = "(reset)(set-logic QF_LIA)"+smt+"(assert (and pre "+bad+"))(check-sat)"
        answer = run(context,query.encode()).decode().strip()
        check(answer==expected,(name,answer))
        results[name] = answer
    try:
        proof("start","(not (inv true 0 0))")
        proof("same_view","(xor stock release)")
        proof("ones_only_before_local_clear","(xor stock (and m (not z)))")
        proof("append_H","(not (inv m (+ h delta) k))")
        proof("append_K","(not (inv m h (+ k delta)))")
        proof("publish_one_H","(and (> h 0) (or (not m) (not (inv m (- h 1) k))))")
        proof("publish_one_K","(and (> k 0) (or (not m) (not (inv m h (- k 1)))))")
        proof("first_clear_without_live_ones","(and m (= h 0) (= k 0) (not (inv false h k)))")
        proof("zero_suffix_stable","(and (not m) (or stock release (> (+ h k) 0)))")
        proof("undrained_K","(and m (= h 0) (> k 0) (not (inv false h k)))","sat")
        proof("undrained_H","(and m (> h 0) (= k 0) (not (inv false h k)))","sat")
    finally:
        call("del_context",None,ptr)(context)
    return results


def histories():
    """Check both clear widths and the difference between a return and a drain."""
    out = {}
    for width in ("W","B"):
        k,c,h,r,f = ("k","K"),("c",width),("h","H"),("r","R"),("f","F")
        late = [("c+","h")]
        for name,threads,edges in (
                ("K_on_clear_thread",[[k,c],[h,r]],late),
                ("K_on_merge_thread",[[k,h,r],[c]],late),
                ("earlier_exchange",[[k,f],[c,h,r]],[*late,("f","c")]),
                ("earlier_clear",[[c,k],[h,r]],late)):
            check(marker_order.History(threads,edges).witness() is None,name)
        # A later XCHG cannot retroactively order the clear on a peer.
        witness = "k next ret c c+ h k+ f h+ r".split()
        case = marker_order.History([[k,("next","X"),("ret","X"),f],[c,h,r]],
                                    list(zip(witness,witness[1:])))
        check(case.witness()==witness,"missing late exchange control")
        out[width] = [hex(v[0]) for v in case.replay(witness)]
    return dict(conditional_on="C+ before H",equal=["K on clear thread","K on merge thread",
                "earlier exchange before C","C before K on the same thread"],
                late_exchange=witness,late_reads=out)


def inspect(data):
    bindings(data)
    continuation(data)
    reader_epoch.libraries(data)
    control = reader_epoch.mutex(data)
    load_order.readers(data)
    fields = load_children.field_order(data)
    return dict(no_dictionary=trace(data,False),named=trace(data,True),
                outer_field_exchange=fields["exchange"],countries_token=fields["countries"],
                parser=control["parser"],close=control["close"])


def verify(stock,product):
    report = inspect(stock)
    check(report==inspect(product),"different parser publication traces")
    return dict(stock=hashlib.sha256(stock).hexdigest(),v9=hashlib.sha256(product).hexdigest(),
                **report,induction=first_clear(),controls=histories(),
                scope="Synthetic binary modifier with 3 preallocated records, library and allocation "
                "models. No assertion of actual timing, allocation synchronization or a specific "
                "save embedding. The next game field must exchange only with a live progress "
                "pointer. Successful closing lock requires a stable non-null progress manager. "
                "Bit-2 theorem starts with empty FIFOs and bit 2 set, projects H/K and byte or "
                "word clears only, and requires every peer's pending ones to drain before the "
                "first published clear. Other threads, callbacks and other bits remain open.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(p).read_bytes() for p in sys.argv[1:])),indent=2))
