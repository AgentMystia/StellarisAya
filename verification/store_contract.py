"""Unit-scale insertion, including page faults and nested calls' stack writes.

Valid descriptors, private call frames and stable metadata are assumed by the
ordinary contract. The two frame aliases deliberately violate that premise.
"""
import struct

import unicorn as uc
from capstone.x86_const import X86_OP_MEM

from . import fixed_predicates, v11_filter, v11_suite
from .blocks import B, END, HEAP, REG, SP, Guest, q

check = v11_filter.check


def induction():
    """For each iteration, can an elided call modify a later source byte?"""
    # n, i are row counts for copy. In merge n counts the suffix at R14.
    common = """(reset) (set-logic QF_LIA)
      (declare-const a Int) (declare-const n Int) (declare-const i Int)
      (declare-const sp Int)
      (define-fun limit () Int 18446744073709551616)
      (define-fun end () Int (+ a (* n 16)))
      (assert (and (<= 1 n 2147483647) (<= 0 i) (< i n)
                   (<= 0 a) (< end limit) (<= 128 sp) (< (+ sp 88) limit)))
      (define-fun diff () Int (- (+ end 127) sp))
      (define-fun distance () Int (ite (< diff 0) (+ diff limit) diff))
      (define-fun overlaps ((first Int) (upper Int)) Bool
          (and (< first (+ sp upper)) (< (- sp 128) end)))
      (define-fun append_bad () Bool
          (and (< (+ i 1) n) (overlaps (+ a (* 16 (+ i 1))) 72)))
      (define-fun merge_bad () Bool (overlaps a 88))"""
    cases = (
        ("append", "(and append_bad (>= distance (+ (* 16 n) 199)))", "unsat"),
        ("merge", "(xor merge_bad (< distance (+ (* 16 n) 215)))", "unsat"),
        ("append_without_source", "(and append_bad (= n 2) (= a (- sp 24)))", "sat"),
        ("merge_first_row_only", "(and merge_bad (<= (+ a 16) (- sp 128)) "
         "(= n 10) (= a (- sp 152)))", "sat"),
    )
    result = {}
    solver = fixed_predicates.Solver()
    try:
        for name, formula, expected in cases:
            query = common + f"(assert {formula})(check-sat)"
            status = solver.run(solver.ctx, query.encode()).decode().strip()
            check(status == expected, (name, status))
            result[name] = status
        # The helpers test != capacity and sign-extend the count. The
        # candidate tests unsigned < and uses zero-extended address indexes.
        # Instantiate independently for each vector, including unequal sizes.
        for stride in (4,16):
            query = f"""(reset) (set-logic QF_BV)
              (declare-const k (_ BitVec 32)) (declare-const cap (_ BitVec 32))
              (assert (and (bvule k cap) (bvule cap #x7fffffff)))
              (define-fun step () (_ BitVec 64) (_ bv{stride} 64))
              (define-fun slot () (_ BitVec 64) (bvmul ((_ zero_extend 32) k) step))
              (define-fun last () (_ BitVec 64)
                 (bvsub (bvmul ((_ sign_extend 32) (bvadd k #x00000001)) step) step))
              (assert (or (xor (distinct k cap) (bvult k cap))
                          (and (bvult k cap)
                               (or (distinct slot (bvmul ((_ sign_extend 32) k) step))
                                   (distinct slot last))))) (check-sat)"""
            status = solver.run(solver.ctx, query.encode()).decode().strip()
            check(status == "unsat", (stride, status))
            result[f"tail_{stride}"] = status
    finally:
        solver.close()
    return result


def stack_rows(image):
    """A later row's amount is exactly the return-address word at RSP - 8."""
    rows = [struct.pack("<QII", 101+i, 1+i, 0) for i in range(10)]
    copy = v11_suite.filter_run(image, rows[:2], 1, 0, src=SP-24)
    check(copy[1] == (2, 2), "both source rows must be published")
    # The first merge row is wholly below the stack guard. Read the tenth
    # source amount immediately after insertion, before its own key helper.
    g = Guest(image)
    g.enter = B+0xa37d20
    g.exits = [B+0xa37d51]
    g.uc.ctl_set_exits(g.exits)
    dest, src = END+0x1000, SP-152
    for off, slot in ((16, 0x300), (56, 0x500)):
        g.uc.mem_write(dest+off, struct.pack("<QII",dest+slot,10,0))
    g.uc.mem_write(src, b"".join(rows))
    g.uc.mem_write(SP+0x48, q(dest+48)+q(dest+8))
    g.uc.mem_write(SP+0x18, q(1))
    g.run(dict(rsp=SP,r12=dest,r14=src,r15=src+160,rsi=0))
    check(bytes(g.uc.mem_read(dest+0x500,16)) == rows[0], "merge was not published")
    return dict(append=struct.unpack_from("<Q",copy[0],0x810)[0],
                merge=struct.unpack("<Q",g.uc.mem_read(SP-8,8))[0])


def committed(writes, prefix):
    """Unicorn reports a 16-byte MOVUPS as two consecutive 8-byte writes."""
    expected = [(address+j,value[j:j+8]) for _,address,value in prefix
                for j in range(0,len(value),8)]
    check(writes==expected,("ordered prefix",writes,expected))


def trial(image, mode, stop, fast=None):
    """Run caller -> insertion -> caller. Deny the named access by page.

    Split the two descriptor lengths across a page boundary. For merge, the
    amount, key and zero padding can be separately tested by moving the row.
    Poison the row so an omitted zero store remains observable.
    """
    merge = mode == "merge"
    count = 8 if mode == "filter" else 1
    used = 9 if merge else 0
    dest, desc, table = END+0x1fe0, END+0x9000, HEAP+0x14000
    key = END+0x4000
    row = END+0x6000 - {"row_id":8,"padding":12}.get(stop,0)
    source = END+0x8000 - (8 if merge else 16)
    g = Guest(image)
    vm = g.uc
    g.enter = B + (0xa37d7e if merge else 0xa2add8)
    g.exits = [B + (0xa37d51 if merge else 0xa2afa8)]
    vm.ctl_set_exits(g.exits)
    vm.mem_map(B+0x47c7000,4096,uc.UC_PROT_READ)
    vm.mem_write(B+0x47c7538,q(table))
    for off, addr, size in ((16,key,4),(56,row,16)):
        vm.mem_write(dest+off,struct.pack("<QII",addr-size*used,used+count,used))
    vm.mem_write(dest+0xac,q(1))
    vm.mem_write(desc+56,q(source)+struct.pack("<II",count,count))
    vm.mem_write(row,b"\xa5"*(16*count))
    first = struct.pack("<QII",0xffeeddccbbaa9988,2,0x87654321)
    extra = [struct.pack("<QII",9,24,0)]+[struct.pack("<QII",42,3,0)]*6
    vm.mem_write(source,first+(b"".join(extra) if count>1 else b""))
    for index in (2,24):
        vm.mem_write(table+176*index+156,struct.pack("<I",1))
    vm.mem_write(SP+0x30,q(100000))
    vm.mem_write(SP+(0x48 if merge else 0x38),q(dest+48)+q(dest+8))
    regs = (dict(rsp=SP,r12=dest,r14=source,r15=source+16,rax=table,rbp=1,r13=0)
            if merge else dict(rsp=SP,rbp=dest,r14=desc,r12=count,r15=1,rbx=0))

    # Use the architectural store boundaries. Unicorn may split a MOVUPS
    # into two host accesses, so compare the whole page image at the stop.
    word = struct.pack("<I",used+1)
    stores = [("key",key,first[8:12]), ("key_count",dest+28,word)]
    if merge:
        stores += [("row",row,first[:8]), ("row_id",row+8,first[8:12]),
                   ("padding",row+12,bytes(4))]
    else:
        stores += [("row",row,first)]
    stores += [("row_count",dest+68,word)]
    if count>1:
        stores += [("key2",key+4,extra[0][8:12]), ("key_count2",dest+28,q(2)[:4]),
                   ("row2",row+16,extra[0]), ("row_count2",dest+68,q(2)[:4])]
    begin, size = END+0x1000, 0x6000
    expected = vm.mem_read(begin,size)
    read = stop in ("source","flags")
    if stop:
        if read:
            denied = (source if merge else source+16) if stop=="source" else table+176*24+156
            prefix = 2 if merge else 4
        else:
            prefix, denied = next((i,a) for i,(name,a,_) in enumerate(stores) if name==stop)
        vm.mem_protect(denied & ~4095,4096,uc.UC_PROT_NONE if read else uc.UC_PROT_READ)
    else:
        prefix = len(stores)
    for _,addr,value in stores[:prefix]:
        expected[addr-begin:addr-begin+len(value)] = value
    faults, hits, writes = [], [], []
    def store(vm, access, address, width, value, _):
        writes.append((address, (value & ((1 << (8*width))-1)).to_bytes(width,"little")))
    def fault(vm, access, address, width, value, _):
        faults.append((access,address,width))
        return False
    vm.hook_add(uc.UC_HOOK_MEM_WRITE,store,begin=begin,end=begin+size-1)
    vm.hook_add(uc.UC_HOOK_MEM_INVALID,fault)
    if fast:
        vm.hook_add(uc.UC_HOOK_CODE,lambda *_: hits.append(True),begin=B+fast,end=B+fast)
    access_bytes = None
    try:
        g.run(regs)
    except RuntimeError as error:
        if not stop or not isinstance(error.__cause__,uc.UcError):
            raise
        kind = uc.UC_MEM_READ_PROT if read else uc.UC_MEM_WRITE_PROT
        check(len(faults)==1 and faults[0][:2]==(kind,denied), (mode,stop,faults))
        pc = vm.reg_read(REG["rip"])-B
        ins = v11_filter.decode(v11_filter.dis,image,pc)
        access_bytes, = [op.size for op in ins.operands if op.type==X86_OP_MEM]
        if not read:
            # A write callback precedes the protection exception. Its bytes
            # must not be counted as committed. Check memory independently.
            check(writes.pop() == (denied,stores[prefix][2][:faults[0][2]]),
                  (mode,stop,"faulting store"))
    else:
        check(not stop,(mode,stop,"missing protection fault"))
    check(not fast or hits,(mode,stop,"fast path not reached"))
    check(vm.mem_read(begin,size)==expected,(mode,stop,"wrong committed prefix"))
    committed(writes,stores[:prefix])
    return dict(stores=prefix, fault_bytes=access_bytes, pc=hex(vm.reg_read(REG["rip"])-B))


def verify(stock, new):
    # Bind the distance formulas and scalar store order to the actual bytes.
    paths = v11_filter.instructions(stock,new)
    frames = stack_rows(stock)
    check(frames==dict(append=B+0xa2ae5f,merge=B+0xa37d51)==stack_rows(new),
          "future source missed a return-address store")
    matrix = {}
    for mode, entry in (("filter",int(paths["loop"],16)), ("append",paths["guards"]["copy"]["end"]),
                        ("merge",paths["guards"]["merge"]["end"])):
        stops = [None,"key","key_count","row","row_count"]
        if mode=="filter":
            stops += ["source","flags"]
        if mode=="merge":
            stops += ["source","row_id","padding"]
        matrix[mode] = {}
        for stop in stops:
            a,b = trial(stock,mode,stop), trial(new,mode,stop,entry)
            pcs = [a.pop("pc"),b.pop("pc")]
            check(a==b,(mode,stop,a,b))
            matrix[mode][stop or "return"] = dict(**a,pcs=pcs)
    return dict(proofs=induction(), future_amounts=frames, prefixes=matrix,
                scope="Stable readable descriptors and private frames. Page protections and "
                      "return-address aliases are machine fixtures. Fault widths come from the "
                      "faulting instructions. No hardware partial-store or concurrency claim.")
