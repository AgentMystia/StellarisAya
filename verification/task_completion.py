"""What a successful task wait proves about a particular callback.

There are two independent counts. Handle aliases retain the handle at
+0. The handle itself owns one reference to its node at +0x10. The node
counter at +0x28 also includes any outstanding queue reference. State 3
means last release. It is not a substitute for the callback's publication.
"""
from collections import defaultdict
import ctypes as ct
import io
import struct

from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile
import unicorn as u
from unicorn import x86_const as reg
from . import clear_order as daily, load_order as loading
from .clear_order import DIS, check, expect, patch, reach, register


CLAIMS = (
    # entry, try-claim, desired byte, initializer, failed edge, bad function, callback
    (0x3500A70,0x3500A77,"cl",0x3500A73,0x3500A97,0x3500AA0,0x3500A8F),
    (0x3502830,0x3502847,"dl",0x3502843,0x350283A,0x3502866,0x3502858),
    (0x3502950,0x35029D3,"cl",0x35029CF,0x35029F0,0x3502A98,0x35029E8),
    (0x3503310,0x35033A2,"bpl",0x3503329,0x35033BC,0x3503409,0x35033B4),
    (0x3503420,0x35034B2,"bpl",0x3503439,0x35034CC,0x3503519,0x35034C4),
    (0x3503830,0x3503993,"r15b",0x350396F,0x3503980,0x3503A5A,0x35039A9),
    (0x3503A60,0x3503C27,"r15b",0x3503C04,0x3503C10,0x3503CD8,0x3503C3D),
)


def flow(data,start,end):
    code = {i.address:i for i in DIS.disasm(data[start:end],start)}
    edges,prev = defaultdict(set),defaultdict(set)
    for pc,i in code.items():
        if i.mnemonic.startswith("j"):
            check(i.operands[0].type==X86_OP_IMM,"indirect scheduler branch")
            dest = i.operands[0].imm
            if dest in code:
                edges[pc].add(dest)
            else:
                check(pc==0x3503A29 and dest==0x3503CE0,"unknown tail exit")
        nxt = pc+i.size
        if i.mnemonic not in ("jmp","ret","ud2","int3") and nxt<end:
            edges[pc].add(nxt)
        for dest in edges[pc]:
            prev[dest].add(pc)
    check(nxt==end and prev.keys()<=code.keys(),"scheduler boundary")
    return code,edges,prev


def line(code,prev,start,end):
    """Every instruction up to end must enter from the preceding step."""
    pc = start
    while pc<end:
        nxt = pc+code[pc].size
        check(prev[nxt]=={pc},("extra scheduler entry",hex(nxt)))
        pc = nxt
    check(pc==end,"misaligned chain")


def claims(data,end):
    # The optional helper in A00310 and both vector joins is a real
    # claimant even when a task also has a queued reference.
    expect(data,0x34FEE70,"mov rdi, qword ptr [rdi + 0x10]","jmp 0x3502830")
    expect(data,0x3502830,"push rbx","mov al, byte ptr [rdi + 0x2c]","test al, al",
           "je 0x350283e","xor ecx, ecx","mov eax, ecx","pop rbx","ret",
           "mov rbx, rdi","xor ecx, ecx")
    results = {}
    for start,cas,desired,init,fail,error,call in CLAIMS:
        code,edges,prev = flow(data,start,end(start))
        live = reach(start,edges)
        check(call in live,"unreachable claimant")
        expect(data,init,f"mov {desired}, 1")
        # All reaching definitions of the desired byte must supply 1.
        todo = list(prev[cas])
        seen = set()
        while todo:
            pc = todo.pop()
            if pc in seen or pc not in live:
                continue
            seen.add(pc)
            if pc==init:
                continue
            ins = code[pc]
            check(pc!=start and all(register(ins.reg_name(r))!=register(desired)
                  for r in ins.regs_access()[1]),"wrong claim source")
            if ins.mnemonic=="call":
                check(desired in ("bpl","r15b"),"volatile claim value")
            todo.extend(prev[pc])
        check(init in seen,"missing claim initialization")
        base = "rdi" if start in (0x3500A70,0x3502830) else "rbx"
        before = 0x350283E if start==0x3502830 else cas-2
        ops = ("sete bpl",f"jne {fail:#x}","mov rbx, rdi") if start==0x3500A70 else (f"jne {fail:#x}",)
        compare = "rdi" if start==0x3500A70 else "rbx"
        pc = expect(data,cas-2,"xor eax, eax",f"lock cmpxchg byte ptr [{base} + 0x2c], {desired}",
                    *ops,f"cmp qword ptr [{compare} + 0x10], 0",f"je {error:#x}","mov rdi, rbx")
        check(pc==call,"claim target")
        expect(data,call,"call qword ptr [rbx + 0x18]","mov al, 2","xchg byte ptr [rbx + 0x2c], al")
        line(code,prev,before,call+5)
        # A failed attempt can eventually run another node. It cannot
        # enter this callback before the next successful CAS.
        check(code[cas].address==cas and code[call+5].size==3,"publication boundary")
        results[hex(call)] = dict(claim=hex(cas),publish=hex(call+5))
    return results


def release(data):
    # The flag tested here has mask 2. A00310 tests mask 1, which
    # suppresses local help but never suppresses the completion check.
    expect(data,0xB23BA0,"push r15","push r14","push r12","push rbx","push rax",
           "lock sub dword ptr [rdi], 1","jne 0xb23c20","mov rbx, rdi",
           "mov r14, qword ptr [rdi + 8]","test r14, r14","je 0xb23c20",
           "test byte ptr [rbx + 0x18], 2","jne 0xb23bc8","mov rdi, rbx","call 0xa00310",
           "mov r15, qword ptr [rbx + 0x10]","test r15, r15","je 0xb23c06",
           "lock sub dword ptr [r15 + 0x28], 1","jne 0xb23c06",
           "mov al, 3","xchg byte ptr [r15 + 0x2c], al")
    expect(data,0xB23C20,"add rsp, 8","pop rbx","pop r12","pop r14","pop r15","ret")
    # Check all three queue decrements. No edge can jump to the release
    # exchange from a path that did not observe a zero remainder.
    for entry,drop,branch,end,store in (
            (0x3502950,0x35029F0,0x3502A31,0x3502ADC,0x3502A00),
            (0x3503310,0x35033BC,0x350333C,0x3503416,0x35033C9),
            (0x3503420,0x35034CC,0x350344C,0x3503526,0x35034D9)):
        code,edges,prev = flow(data,entry,end)
        extra = ("mov qword ptr [rsp], r14","mov r14d, r12d") if entry==0x3502950 else ()
        expect(data,drop,"lock sub dword ptr [rbx + 0x28], 1",f"jne {branch:#x}",*extra,
               "mov al, 3","xchg byte ptr [rbx + 0x2c], al")
        line(code,prev,drop,store)
        cas,call = next((r[1],r[6]) for r in CLAIMS if r[0]==entry)
        check(prev[drop]=={cas+code[cas].size,call+5},"unmatched worker decrement")
    return dict(last_handle="0xb23ba8",handle_node_drop="0xb23bd1",
                release_publications=["0xb23bdb","0x3502a00","0x35033c9","0x35034d9"])


def take_queue(data):
    # The only non-null value delivered to 3502950 on the worker loop is
    # the former slot content from one atomic exchange with zero. Polling
    # a busy slot by MOV does not transfer the ownership token.
    expect(data,0x350088D,"mov qword ptr [rsp], 0","xor esi, esi","mov r14, rsp",
           "nop word ptr [rax + rax]","mov rdi, rbx","call 0x3502950",
           "mov rdi, rbx","mov rsi, r14","call 0x3502b00","test al, al","je 0x35008c5",
           "mov rsi, qword ptr [rsp]","jmp 0x35008a0")
    code,edges,prev = flow(data,0x3502B00,0x3502D3B)
    expect(data,0x3502B38,"mov qword ptr [rsi], 0")
    expect(data,0x3502C4C,"mov qword ptr [rsi], rcx")
    check(prev[0x3502C4C]=={0x3502C00,0x3502C39},"unowned worker output")
    sources = ((0x3502BF3,"rbx + rax*8 + 0x180",0x3502C00),
               (0x3502C2C,"r8 + rax*8 + 0x100",0x3502C39))
    for pc,slot,branch in sources:
        expect(data,pc,"xor ecx, ecx",f"xchg qword ptr [{slot}], rcx","test rcx, rcx","jne 0x3502c4c")
        line(code,prev,pc,branch)
    before = reach(0x3502B00,edges)&reach(0x3502C4C,prev)
    loading.preserves(data,before,"rsi")
    check(not any(code[pc].mnemonic=="call" for pc in before),"output register escaped")
    loading.cut(edges,0x3502B00,0x3502C73,0x3502B38)
    for entry,pc,cas,end in ((0x3503310,0x3503377,0x35033A2,0x3503416),
                             (0x3503420,0x3503487,0x35034B2,0x3503526)):
        code,edges,prev = flow(data,entry,end)
        expect(data,pc,"xor ebx, ebx","xchg qword ptr [r14 + rax*8 + 0x80], rbx",
               "test rbx, rbx",f"jne {cas-2:#x}")
        line(code,prev,pc,pc+13)
        check(prev[cas-2]=={pc+13} or all(p==pc+13 or p not in reach(entry,edges)
              for p in prev[cas-2]),"unowned helper output")
    return dict(worker_pop=["0x3502bf5","0x3502c2e"],helper_pop=["0x3503379","0x3503489"])


def protocol():
    """Inductive rules on arbitrary 32-bit counts, not a schedule bound.

    A live observer owns at least one handle reference. Another owner
    dropping a reference must have its own. A queued task has one extra
    node reference until the successful pop's owner releases it. This
    assumes no use after release, premature pointer reset or count wrap.
    """
    z3 = ct.CDLL("libz3.so.4")
    ptr = ct.c_void_p
    def function(name,result,*args):
        f = getattr(z3,"Z3_"+name)
        f.restype,f.argtypes = result,args
        return f
    cfg = function("mk_config",ptr)()
    ctx = function("mk_context",ptr,ptr)(cfg)
    function("del_config",None,ptr)(cfg)
    solve = function("eval_smtlib2_string",ct.c_char_p,ptr,ct.c_char_p)
    result = {}
    declarations = """
        (declare-const h (_ BitVec 32))
        (declare-const r (_ BitVec 32))
        (declare-const s (_ BitVec 8))
        (declare-const q Bool)
        (declare-const returned Bool)
        (define-fun node_live () Bool (bvuge r (ite q #x00000002 #x00000001)))
        (define-fun handle_live () Bool (bvugt h #x00000000))
        (define-fun accepted () Bool (= (bvand s #xfe) #x02))
        (define-fun counted () Bool (=> (= s #x03) (= r #x00000000)))
        (define-fun published () Bool (=> (= s #x02) returned))
    """
    def prove(label,predicate,expected="unsat"):
        query = "(reset) (set-logic QF_BV) "+declarations+"(assert "+predicate+") (check-sat)"
        value = solve(ctx,query.encode()).decode().strip()
        check(value==expected,(label,value))
        result[label] = value
    try:
        prove("retained_frontend_handle",
              "(distinct (bvsub (bvadd #x00000001 #x00000001) #x00000001) #x00000001)")
        prove("separate_handle_drop_keeps_observer",
              "(and (bvuge h #x00000002) (= (bvsub h #x00000001) #x00000000))")
        prove("publish_one_queue_reference",
              "(and (not q) node_live (distinct r #xffffffff) (bvult (bvadd r #x00000001) #x00000002))")
        prove("pop_owner_drop_keeps_node",
              "(and q node_live (= (bvsub r #x00000001) #x00000000))")
        prove("accepted_live_node_implies_callback_return",
              "(and node_live counted published accepted (not returned))")
        # Prove the premise 'published' inductively instead of assuming
        # status 2 means completion. Project onto one continuously retained
        # node. The successful claimant owns the only continuation capable
        # of returning and then executing XCHG. All other nodes, failed
        # claimants and steps in the body stutter in this projection.
        declarations += """
          (declare-const claimed Bool)
          (declare-const event (_ BitVec 2))
          (define-fun inv ((status (_ BitVec 8)) (owner Bool) (done Bool)) Bool
            (and (bvule status #x02) (= owner (distinct status #x00))
                 (=> done owner) (=> (= status #x02) done)))
          (define-fun claim () Bool (and (= event #b00) (= s #x00)))
          (define-fun finish () Bool
            (and (= event #b01) claimed (= s #x01) (not returned)))
          (define-fun exchange () Bool (and (= event #b10) returned (= s #x01)))
          (define-fun step () (_ BitVec 8) (ite claim #x01 (ite exchange #x02 s)))
          (define-fun post_owner () Bool (or claimed claim))
          (define-fun post_done () Bool (or returned finish))
        """
        prove("initialized_node","(not (inv #x00 false false))")
        prove("retained_node_step",
              "(and (inv s claimed returned) (not (inv step post_owner post_done)))")
        prove("no_second_owner","(and (inv s claimed returned) claimed claim)")
        prove("no_early_completion",
              "(and (inv s claimed returned) (= (bvand step #xfe) #x02) (not post_done))")
        prove("negative_publish_before_return",
              "(and (inv s claimed returned) (= s #x01) (not returned) "
              "(not (inv #x02 claimed returned)))","sat")
        prove("negative_lost_queue_reference",
              "(and q (= r #x00000001) (= (bvsub r #x00000001) #x00000000))","sat")
        prove("negative_reclaimed_node_passes_mask",
              "(and counted published accepted (not returned))","sat")
        prove("negative_early_2_passes_mask",
              "(and node_live counted accepted (not returned))","sat")
    finally:
        function("del_context",None,ptr)(ctx)
    return result


def controls(data):
    """Execute only the actual predicates and last-reference prefix.

    Stale and null fixtures intentionally violate the owning-handle
    contract. No game callback, allocator or OS dependency is invoked.
    """
    vm = u.Uc(u.UC_ARCH_X86,u.UC_MODE_64)
    for page in (0xA00000,0xB23000,0x171C000,0x171D000,0x34FF000):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,bytes(data[page:page+4096]))
    stack = 0x20000000
    vm.mem_map(stack-4096,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vector,slots,handle,node = (stack+x for x in (0x100,0x200,0x300,0x400))
    vm.mem_write(vector+8,struct.pack("<QII",slots,1,1))
    vm.mem_write(slots,struct.pack("<Q",handle))
    vm.mem_write(stack+32,struct.pack("<Q",handle))
    vm.mem_write(stack,struct.pack("<Q",0xA003DE))
    def run(pc,arg,exits):
        vm.reg_write(reg.UC_X86_REG_RSP,stack)
        vm.reg_write(reg.UC_X86_REG_RDI,arg)
        vm.ctl_set_exits(exits)
        # A00310 is itself executed earlier and later used as a stop.
        if pc==0xB23BA0:
            vm.ctl_remove_cache(0xA00310,0xA003F2)
        vm.emu_start(pc,0,count=64)
        result = vm.reg_read(reg.UC_X86_REG_RIP)
        check(result in exits,("unexpected predicate exit",hex(result)))
        return result
    vm.ctl_exits_enabled(True)
    results = {}
    for mode,state in (("null",None),("initial",0),("running",1),("completed",2),("released",3)):
        vm.mem_write(handle+16,struct.pack("<QB",node if state is not None else 0,1))
        vm.mem_write(node+44,bytes([state or 0]))
        front = run(0x171CE70,0,[0x171D033,0x171CE8F])==0x171D033
        wait = run(0xA00310,handle,[0xA003D7,0xA00352])==0xA003D7
        run(0x34FF8A0,vector,[0xA003DE])
        poll = vm.reg_read(reg.UC_X86_REG_AL)
        check(front==wait==poll==(state in (None,2,3)),("wrong completion predicate",mode))
        results[mode] = front
    # With bit 1 set on the handle the final owner may skip the wait.
    # Stop before reclaiming the node. Reading it again would be invalid.
    for mode in (0,2):
        vm.mem_write(handle,struct.pack("<QQQB",1,vector,node,mode))
        vm.mem_write(node+40,struct.pack("<IB",1,0))
        pc = run(0xB23BA0,handle,[0xA00310,0xB23BDF])
        values = struct.unpack("<IB",vm.mem_read(node+40,5))
        check((pc,values)==((0xA00310,(1,0)) if not mode else (0xB23BDF,(0,3))),
              "wrong final release")
    return dict(accepts=results,skip_wait_mask=2,last_drop_without_claim=[0,3])


def analyze(data):
    elf = ELFFile(io.BytesIO(data))
    idx = dict(patch.unwind.index(elf))
    addr,info = patch.unwind._info(elf)
    def end(pc):
        frame = info._parse_entry_at(idx[pc]-addr)
        check(frame["initial_location"]==pc,"scheduler frame")
        return pc+frame["address_range"]
    daily.waiting(data)
    daily.poll(data)
    loading.task(data)
    loading.publication(data)
    loading.frontend(data)
    return dict(claims=claims(data,end),queue=take_queue(data),last=release(data),
                controls=controls(data))
