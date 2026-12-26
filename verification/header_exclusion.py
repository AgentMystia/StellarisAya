"""Which header invariant prevents a post-store reload from changing the result?

Inspect real memory operands. Separate arbitrary overlapping payloads from the
storage required for the two vector descriptors. No C++ source type inference
is used to assume a borrowed view has the same ownership as a live modifier.
"""
import json
from pathlib import Path
import sys

if __package__:
    from . import append_alias as aa, fixed_predicates as fp, ordered_copy as c
    from . import ordered_delta as delta, stream_overlay as o, v11_filter
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import append_alias as aa
    import fixed_predicates as fp
    import ordered_copy as c
    import ordered_delta as delta
    import stream_overlay as o

check = aa.check


class Metadata(aa.Tail):
    def __init__(self,mode,patched):
        super().__init__(mode,patched)
        self.sequence = []

    def read(self,i,op):
        if op.type==aa.X86_OP_MEM:
            loc = self.addr(i,op)
            if loc.base!="stack":
                self.sequence.append(["read",loc.base,loc.constant,op.size,hex(i.address)])
        return super().read(i,op)

    def write(self,i,op,value):
        if op.type==aa.X86_OP_MEM:
            loc = self.addr(i,op)
            if loc.base!="stack":
                self.sequence.append(["write",loc.base,loc.constant,op.size,hex(i.address)])
        return super().write(i,op,value)


def usage(stock,candidate):
    out = {}
    for mode,pc in (("copy",0xa2b47f),("merge",0xa382bd)):
        aa.scalar(stock,candidate,mode)
        original = Metadata(mode,False).walk(stock,mode).sequence
        new = Metadata(mode,True).walk(candidate,mode).sequence
        for events in original,new:
            headers = {(off,width) for op,base,off,width,ip in events if base=="object"}
            check(headers=={(16,8),(24,4),(28,4),(56,8),(64,4),(68,4)},"header accesses")
            tail = max(i for i,e in enumerate(events) if e[1]=="rows")
            if events is original:
                check(events[tail+1]==["read","object",68,4,hex(pc)],"missing length reload")
            else:
                check(events[tail+1][:4]==["write","object",68,4],"unexpected scalar reload")
            check([r[3] for r in events if r[0]=="write"]==
                  ([4,4,16,4] if mode=="copy" else [4,4,8,4,4,4]),"write widths")
        out[mode] = dict(stock=original,scalar=new)
    return out


def prove():
    # Natural coordinates with explicit machine address and length bounds.
    # An end exactly at 2**64 is a mathematical end, never a byte address.
    defs = """
    (declare-const d Int) (declare-const other Int) (declare-const base Int)
    (declare-const cap Int) (declare-const j Int) (declare-const b Int)
    (define-fun fit ((a Int) (z Int)) Bool (and (<= 0 a) (<= z 18446744073709551616)))
    (define-fun apart ((a Int) (z Int) (p Int) (q Int)) Bool (or (<= z p) (<= q a)))
    (define-fun header ((p Int)) Bool
        (or (and (<= p b) (< b (+ p 32))) (and (<= (+ p 48) b) (< b (+ p 72)))))
    (define-fun common () Bool
        (and (<= 0 j) (< j cap) (<= cap 2147483647)
             (fit d (+ d 136)) (fit other (+ other 136))
             (or (= d other) (apart d (+ d 136) other (+ other 136)))))
    """
    solver = fp.Solver()
    results = {}
    try:
        for name,offset,width in (("key",32,4),("row",72,16)):
            end = f"(+ base (* {width} cap))"
            addr = f"(+ base (* {width} j))"
            store = f"(and (<= {addr} b) (< b (+ {addr} {width})))"
            inline = f"(and (= base (+ d {offset})) (<= cap 4))"
            external = (f"(and (apart base {end} d (+ d 136)) "
                        f"(apart base {end} other (+ other 136)))")
            borrowed = (f"(and (apart base {end} other (+ other 32)) "
                        f"(apart base {end} (+ other 48) (+ other 72)))")
            def run(label,bad,wanted):
                script = (f"(reset) (set-logic QF_LIA) {defs} (assert (and common (fit base {end}) "
                          f"{store} {bad})) (check-sat)")
                status = solver.run(solver.ctx,script.encode()).decode().strip()
                check(status==wanted,(name,label,status))
                results[name+"_"+label] = status
            run("address_out_of_bounds",f"(or (< b base) (>= b {end}))","unsat")
            run("inline_overwrites_header",f"(and {inline} (header other))","unsat")
            run("external_overwrites_header",f"(and {external} (header other))","unsat")
            run("borrowed_overwrites_header",f"(and {borrowed} (header other))","unsat")
            run("maximal",f"(and {external} (= cap 2147483647) (= j 2147483646))","sat")
            run("forged",f"(and (= d other) (= base (+ d 68)) (= b base) (header other))","sat")
            run("distinct_other",f"(and {inline} (distinct d other) (= cap 4) (= j 3))","sat")
            run("inline_fifth",f"(and (= base (+ d {offset})) (= cap 5) (= j 4) "
                               f"(= b (+ d {offset+4*width})))","sat")
    finally:
        solver.close()
    return results


def prove_guard():
    """The v11 entry guard is a sufficient condition for the fast copy.

    Model the seven machine intervals with integer addresses. The guard is
    their pairwise disjointness. Prove that under the guard no destination
    store overlaps any interval the fast path reads, and that the forged +68
    layout cannot satisfy the guard.
    """
    intervals = {
        "keys": ("k", "(+ k (* 4 n))"),
        "records": ("r", "(+ r (* 16 n))"),
        "header1": ("(+ o 16)", "(+ o 32)"),
        "header2": ("(+ o 56)", "(+ o 72)"),
        "descriptor": ("(+ s 56)", "(+ s 72)"),
        "table": ("table", "(+ table 8)"),
        "source": ("p", "(+ p (* 16 n))"),
    }
    def apart(a, b):
        (a1, a2), (b1, b2) = intervals[a], intervals[b]
        return f"(or (<= {a2} {b1}) (<= {b2} {a1}))"
    names = list(intervals)
    guard = "(and " + " ".join(apart(a, b) for i, a in enumerate(names)
                               for b in names[i + 1:]) + ")"
    defs = ("(declare-const n Int) (declare-const j Int) (declare-const o Int) "
            "(declare-const s Int) (declare-const k Int) (declare-const r Int) "
            "(declare-const p Int) (declare-const table Int) "
            "(define-fun apart ((a1 Int) (a2 Int) (b1 Int) (b2 Int)) Bool "
            "(or (<= a2 b1) (<= b2 a1)))")
    # Arithmetic is over mathematical integers. Both endpoints must fit in
    # unsigned machine words, including each exclusive end compared by JBE.
    bounds = " ".join(f"(<= 0 {lo} {hi} 18446744073709551615)"
                      for lo, hi in intervals.values())
    common = f"(and (<= 0 j) (< j n) (<= 1 n 2147483647) (<= 0 o) (<= 0 s) {bounds})"
    stores = {
        "key": ("(+ k (* 4 j))", "(+ k (* 4 j) 4)"),
        "key_length": ("(+ o 28)", "(+ o 32)"),
        "record": ("(+ r (* 16 j))", "(+ r (* 16 j) 16)"),
        "record_length": ("(+ o 68)", "(+ o 72)"),
    }
    # Payload stores must not touch any interval the fast path reads. The
    # two count stores are exactly the destination header fields; they must
    # stay clear of the payload arrays, the source descriptor and the table.
    payload_reads = ["header1", "header2", "descriptor", "table", "source"]
    count_reads = ["keys", "records", "descriptor", "table", "source"]
    solver = fp.Solver()
    results = {}
    try:
        for name in ("key", "record"):
            lo, hi = stores[name]
            for read in payload_reads:
                b1, b2 = intervals[read]
                bad = f"(not (apart {lo} {hi} {b1} {b2}))"
                script = (f"(reset) (set-logic QF_LIA) {defs} "
                          f"(assert (and {common} {guard} {bad})) (check-sat)")
                status = solver.run(solver.ctx, script.encode()).decode().strip()
                check(status == "unsat", ("guard payload overlap", name, read, status))
                results[f"{name}_vs_{read}"] = status
        for name in ("key_length", "record_length"):
            lo, hi = stores[name]
            for read in count_reads:
                b1, b2 = intervals[read]
                bad = f"(not (apart {lo} {hi} {b1} {b2}))"
                script = (f"(reset) (set-logic QF_LIA) {defs} "
                          f"(assert (and {common} {guard} {bad})) (check-sat)")
                status = solver.run(solver.ctx, script.encode()).decode().strip()
                check(status == "unsat", ("guard count overlap", name, read, status))
                results[f"{name}_vs_{read}"] = status
        for offset, base, payload in ((28, "k", "keys"), (68, "r", "records")):
            # The other intervals stay unconstrained except for the actual
            # guard. A single accepted witness would refute universal rejection.
            forged = f"(and {common} (>= n 8) (= {base} (+ o {offset})))"
            # Eight keys starting at +28 also reach the second header (+56).
            relaxed = "(and " + " ".join(apart(a, b) for i, a in enumerate(names)
                                          for b in names[i + 1:]
                                          if not (a == payload and b.startswith("header"))) + ")"
            for suffix, condition, expected in (("accepted", guard, "unsat"),
                                                ("without_header_rules", relaxed, "sat")):
                label = f"forged_{offset}_{suffix}"
                script = (f"(reset) (set-logic QF_LIA) {defs} "
                          f"(assert (and {forged} {condition})) (check-sat)")
                status = solver.run(solver.ctx, script.encode()).decode().strip()
                check(status == expected, (label, status))
                results[label] = status
    finally:
        solver.close()
    results["scope"] = ("Positive signed n, nonwrapping endpoints, relocated table cell, stable metadata. Seven intervals with pairwise "
                        "disjointness. The frame's own scratch area [rsp+0xc, 0x20) "
                        "and the struct pointers [rsp+0x38, 0x48) are outside the "
                        "model: a data pointer aimed there is not excluded, and no "
                        "constructor of such a pointer is known.")
    return results


def witness(data,offset,*,key_offset=32):
    g=o.fixture(data,c.ENTRY,c.EXIT)
    src=o.HEAP+0x100
    g.uc.mem_map(o.B+0x47c7000,4096,o.uc.UC_PROT_READ)
    g.uc.mem_write(o.B+0x47c7538,o.q(o.TABLE))
    o.put(g,o.SP+0x38,"QQ",o.DEST+48,o.DEST+8)
    o.put(g,src+56,"Q",o.SOURCE)
    o.put(g,o.SOURCE,"QII",1,1,0)
    o.put(g,o.TABLE+176+156,"I",1)
    o.put(g,o.DEST+56,"QII",o.DEST+offset,4,0)
    o.put(g,o.DEST+16,"QII",o.DEST+key_offset,4,0)
    trace=[]
    def access(vm,kind,address,size,value,unused):
        trace.append([address-o.DEST,size,kind==o.uc.UC_MEM_WRITE])
    g.uc.hook_add(o.uc.UC_HOOK_MEM_READ|o.uc.UC_HOOK_MEM_WRITE,access,begin=o.DEST,end=o.DEST+135)
    g.run(dict(rsp=o.SP,rax=o.TABLE,rbp=o.DEST,r14=src,r12=1,r15=0xffffffff,rbx=0,rcx=100000))
    return dict(keys=o.read(g,o.DEST+28),records=o.read(g,o.DEST+68),trace=trace)


def verify(stock,v9,new, *, v10=None, v11=False):
    import patcher
    from patcher import ORDERED, ORIGINAL, RELEASE
    inputs = (stock,v9,v10,new) if v11 else (stock,v9,new)
    names = ("stock","v9","v10",v11 if v11 in patcher.STACK_BUILDS else "v11") if v11 else ("stock","v9","v10")
    images = [delta.digest(x) for x in inputs]
    expected = ([ORIGINAL,RELEASE,ORDERED,delta.candidate_hash(v11)] if v11 else
                [delta.blocks.patch.SHA,delta.V9,delta.CANDIDATE])
    check(images==expected,"input versions")
    ownership = aa.ownership(stock)
    check(ownership==aa.ownership(new)==aa.ownership(v9),"ownership changed")
    block = v11_filter.instructions(stock,new) if v11 else c.instructions(stock,new)
    good,bad = ({name:witness(image,off) for name,image in
                 zip(names,inputs,strict=True)} for off in (72,68))
    check(all(x["keys"]==x["records"]==1 for x in good.values()),"inline failure")
    check([x["records"] for x in bad.values()]==([0,1,1,0] if v11 else [0,1,1]) and
          all(x["keys"]==1 for x in bad.values()),"forged header should distinguish")
    helpers = block["scalar"] if v11 else usage(stock,new)
    result = dict(images=images,ownership=ownership,ordered=block,helpers=helpers,
                  proof=prove(),inline=good,invalid_view=bad,
                  scope="Live owning objects or explicitly separated descriptor intervals. "
                        "Requires matching metadata at use and no conflicting header mutation. "
                        "The overlapping view at +68 is not an owning array. The per-access log "
                        "uses emulator callback granularity. Widths come from decoded instructions.")
    if v11:
        result["guard"] = prove_guard()
        keys = {name: witness(image, 72, key_offset=28)
                for name, image in zip(names, inputs, strict=True)}
        check(all(row["keys"] == row["records"] == 1 for row in keys.values()), "key +28")
        result["key_overlap"] = keys
    return result


if __name__=="__main__":
    print(json.dumps(verify(*(Path(p).read_bytes() for p in sys.argv[1:])),indent=2))
