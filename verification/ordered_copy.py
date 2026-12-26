"""Check the unit-scale copy for an arbitrary length and overlapping payloads.

Loop invariant: i rows examined, j rows accepted, both output lengths j.
The source can change as a result of an earlier store to an aliased payload.
The proof therefore reasons about the next snapshot, never the initial array.
"""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unicorn as uc

if __package__:
    from . import append_alias as aa, fixed_predicates as fp
    from .blocks import Guest, B, END, HEAP, SP, q
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import append_alias as aa
    import fixed_predicates as fp
    from blocks import Guest, B, END, HEAP, SP, q

check, dis, sequence = aa.check, aa.dis, aa.sequence
ENTRY, NEW, EXIT = 0xA2ADF6, 0x5910A00, 0xA2AFA8


def instructions(stock, candidate):
    for image in (stock,candidate):
        sequence(image,0xA2ADD8,"test r12d, r12d","jle 0xa2afa8",
                 "mov rax, qword ptr [rip + 0x3d9c750]","mov rcx, qword ptr [rsp + 0x30]",
                 "cmp rcx, 0x186a0","jne 0xa2ae68")
        sequence(image,0xA2AE00,"add r13, 0x10","cmp r12, r13","je 0xa2afa8")
        sequence(image,0xA2AE5F,"mov rax, qword ptr [rip + 0x3d9c6d2]","jmp 0xa2ae00")
    aa.callers(stock,False)
    aa.callers(candidate,True)
    sequence(stock,ENTRY,"shl r12, 4","xor r13d, r13d","jmp 0xa2ae0d")
    sequence(candidate,ENTRY,"jmp 0x5910a00")
    tail = aa.scalar(stock,candidate,"copy")
    check(tail["native_stores"] == tail["v9_stores"] == [4,4,16,4],"ordered tail widths")

    # Read every instruction and check all edges. Derive the loop and
    # fallback addresses from their boundaries, not from the manifest.
    ins = list(dis.disasm(candidate[NEW:NEW+0x100],NEW))
    slow, = [i.address for i in ins if i.mnemonic=="shl" and i.address>NEW+0x40]
    loop, = [i.address for i in ins if i.op_str=="rdi, qword ptr [r14 + 0x38]"]
    step, = [i.address for i in ins if i.op_str=="r13, 0x10"]
    end = sequence(candidate,NEW,"xor r13d, r13d","cmp r12d, dword ptr [rbp + 0x18]",
                   f"jg {slow:#x}","cmp r12d, dword ptr [rbp + 0x40]",f"jg {slow:#x}",
                   "mov ecx, dword ptr [rbp + 0x1c]","or ecx, dword ptr [rbp + 0x44]",
                   f"jne {slow:#x}","shl r12, 4","xor edx, edx","mov r8, qword ptr [rbp + 0x10]",
                   "mov r9, qword ptr [rbp + 0x38]")
    while end < loop:
        nop = next(dis.disasm(candidate[end:end+15],end))
        check(nop.mnemonic=="nop","unexpected loop padding")
        end += nop.size
    check(end == loop,"bad loop boundary")
    at = sequence(candidate,loop,"mov rdi, qword ptr [r14 + 0x38]","movups xmm0, xmmword ptr [rdi + r13]",
                  "movhlps xmm1, xmm0","movd esi, xmm1","movsxd rcx, esi","imul rcx, rcx, 0xb0",
                  "mov ecx, dword ptr [rax + rcx + 0x9c]","test ecx, r15d",f"je {step:#x}",
                  "test ecx, ebx",f"jne {step:#x}","mov dword ptr [r8 + rdx*4], esi","inc edx",
                  "mov dword ptr [rbp + 0x1c], edx","movups xmmword ptr [r9], xmm0","add r9, 0x10",
                  "mov dword ptr [rbp + 0x44], edx")
    check(at+7 == step,"missing definition reload")
    check(sequence(candidate,at,f"mov rax, qword ptr [rip - {step-0x47c7538:#x}]","add r13, 0x10",
                   "cmp r12, r13",f"jne {loop:#x}","jmp 0xa2afa8") == slow,"wrong return edge")
    limit = sequence(candidate,slow,"shl r12, 4","jmp 0xa2ae0d")
    check(limit <= NEW+0x1a7 and candidate[limit:NEW+0x1a7] == b"\x90"*(NEW+0x1a7-limit),
          "unexpected bytes after copy")
    return dict(start=hex(NEW),loop=hex(loop),step=hex(step),slow=hex(slow),end=hex(limit),
                widths=tail["native_stores"])


ENV = """
(declare-const n (_ BitVec 32))
(declare-const j (_ BitVec 32))
(declare-const i (_ BitVec 32))
(declare-const cap (_ BitVec 32))
(declare-const bits (_ BitVec 32))
(declare-const inc (_ BitVec 32))
(declare-const exc (_ BitVec 32))
(declare-const row (_ BitVec 128))
(define-fun valid () Bool (and (bvsgt n #x00000000) (bvsge cap n)
                                  (bvule j i) (bvult i n)))
(define-fun accepted () Bool
    (and (distinct (bvand bits inc) #x00000000) (= (bvand bits exc) #x00000000)))
(define-fun next () (_ BitVec 32) (bvadd j (ite accepted #x00000001 #x00000000)))
(define-fun index () (_ BitVec 32) (bvadd i #x00000001))
(define-fun step ((a (_ BitVec 32))) (_ BitVec 64)
    (bvshl ((_ zero_extend 32) a) #x0000000000000004))
(define-fun key () (_ BitVec 32) ((_ extract 95 64) row))
(define-fun movhlps () (_ BitVec 128) (concat y ((_ extract 127 64) row)))
(define-fun asid () (_ BitVec 32) ((_ extract 31 0) movhlps))
"""


def induction():
    solver = fp.Solver()
    results = {}
    def prove(name,bad,expect="unsat"):
        script = "(reset) (set-logic QF_BV) "+fp.COMMON+ENV+"(assert (and valid "+bad+")) (check-sat)"
        result = solver.run(solver.ctx,script.encode()).decode().strip()
        check(result == expect, (name,result))
        results[name] = result
    try:
        prove("nonempty","(and (= n #x7fffffff) (= i #x7ffffffe) (= j i) accepted)","sat")
        prove("key_snapshot","(distinct key asid)")
        prove("signed_definition_offset","(distinct (bvmul ((_ sign_extend 32) asid) (_ bv176 64)) "
              "(bvmul ((_ sign_extend 32) key) (_ bv176 64)))")
        prove("mask_decision","(xor accepted (and (not (= (bvand bits inc) #x00000000)) "
              "(not (distinct (bvand bits exc) #x00000000))))")
        prove("capacity","(or (bvuge j cap) (bvugt next cap))")
        prove("bounds","(or (bvugt next index) (bvugt index n) (bvslt next #x00000000))")
        prove("source_offset","(distinct (bvadd (step i) (_ bv16 64)) (step index))")
        prove("destination_offset","(distinct (bvadd (step j) (ite accepted (_ bv16 64) zero)) (step next))")
        prove("exit","(xor (= (step index) (step n)) (= index n))")
        prove("reject_unchanged","(and (not accepted) (distinct j next))")
        prove("wrong_source_width","(distinct (step i) ((_ zero_extend 32) (bvmul i (_ bv16 32))))","sat")
        prove("ignored_exclusion","(and (not accepted) (distinct (bvand bits inc) #x00000000))","sat")
    finally:
        solver.close()
    return results

def replay(data, label):
    # Align the records but deliberately overlay one or both destinations.
    # Keep the surrounding headers, stack, source descriptor and table private.
    g = Guest(data)
    g.enter = B+ENTRY
    g.exits = [B+EXIT]
    g.uc.ctl_set_exits(g.exits)
    g.uc.mem_map(B+0x47C7000,4096,uc.UC_PROT_READ)
    obj, src, table = END+0x1000, HEAP+0x100, HEAP+0x14000
    g.uc.mem_write(B+0x47C7538,q(table))
    g.uc.mem_write(SP+0x38,q(obj+48)+q(obj+8))
    g.uc.mem_write(src+56,q(obj+0x400))
    writes, reads = [], []
    def trace(vm, kind, address, size, value, unused):
        if kind == uc.UC_MEM_WRITE:
            writes.append((address-obj,size,value & ((1<<(size*8))-1)))
        elif obj+0x400 <= address < obj+0x480:
            reads.append((len(writes),address-obj,size))
    g.uc.hook_add(uc.UC_HOOK_MEM_WRITE|uc.UC_HOOK_MEM_READ, trace, begin=obj, end=obj+0xfff)
    scenarios = (
        ("same_outputs",0x100,0x100,4,0xffffffff,0),
        ("partial_outputs",0x10c,0x100,5,0xffffffff,0),
        ("reverse_partial",0x100,0x107,6,0xffffffff,0),
        ("future_key",0x418,0x100,6,0xffffffff,0),
        ("future_row",0x100,0x410,6,0xffffffff,0),
        ("all_same",0x400,0x400,6,1,0),
        ("both_masks",0x100,0x200,8,5,2),
        ("all_reject",0x100,0x200,2,0,0),
        ("signed_index",0x100,0x200,1,0x80000000,0),
    )
    results = {}
    for name,keys,rows,n,include,exclude in scenarios:
        # The synthetic short records ensure that even an overwritten
        # later key remains inside our controlled definition range.
        records = b"".join(struct.pack("<Qii",10+i,(-1 if n==1 else i),0) for i in range(1,n+1))
        initial = bytearray(0x600)
        for field,off in ((16,keys),(56,rows)):
            struct.pack_into("<QII",initial,field,obj+off,n,0)
        initial[0x400:0x400+len(records)] = records
        g.uc.mem_write(obj,bytes(initial))
        for i in range(-1,20):
            category = 0x80000000 if i<0 else (i if name=="both_masks" else 1)
            g.uc.mem_write(table+176*i+156,struct.pack("<I",category))
        writes.clear()
        reads.clear()
        ip = g.run(dict(rsp=SP,rax=table,rbp=obj,r14=src,r12=n,r15=include,rbx=exclude,rcx=100000))
        check(ip==EXIT,(label,name,"bad exit"))
        final = g.uc.mem_read(obj,len(initial))
        count = struct.unpack_from("<I",final,28)[0]
        check(count==struct.unpack_from("<I",final,68)[0] and count<=n,"count mismatch")
        results[name] = dict(accepted=count, memory=sha256(final).hexdigest(),
                             writes=sha256(repr(writes).encode()).hexdigest(),
                             source=sha256(repr(reads).encode()).hexdigest())
    return results


def verify(stock, v9, candidate, v11=False):
    if v11:
        from . import v11_filter
        summary = v11_filter.instructions(stock,candidate)
    else:
        summary = instructions(stock,candidate)
    # Keep the old failure live: it must be possible to distinguish the
    # previous grouped path from stock on the overlapping-output fixture.
    control = aa.overlap_control(stock,v9)
    oracle = replay(stock,"original")
    actual = replay(candidate,"v11" if v11 else "ordered")
    check(actual == oracle,("different ordered effects",[k for k in oracle if oracle[k]!=actual[k]]))
    return dict(images=[sha256(x).hexdigest() for x in (stock,v9,candidate)], loop=summary,
                proof=induction(), control=control, replay=oracle,
                scope="Positive signed counts, valid source snapshots and definition addresses, "
                      "stable private metadata and private stack. The two payloads and later "
                      "source rows may overlap. No assertion that double ownership is valid. "
                      "External callbacks, timing and changes to length or pointer fields are excluded.")


if __name__ == "__main__":
    print(json.dumps(verify(*(Path(p).read_bytes() for p in sys.argv[1:])),indent=2))
