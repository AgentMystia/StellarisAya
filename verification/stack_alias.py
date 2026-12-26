"""v11s: stack aliases are deliberate machine fixtures, not owning game arrays."""
import struct

from . import fixed_predicates, v11_filter, v11_suite as s
from .blocks import B, END, SP, Guest, q

check = s.check


def distance_proof():
    """Prove the unsigned distance test including subtraction underflow.

    The lengths include the largest possible positive signed row count.
    The two nonwrapping intervals need not be disjoint or aligned.
    """
    limit = 1 << 64
    common = f"""(reset) (set-logic QF_LIA)
        (declare-const a Int) (declare-const b Int)
        (declare-const n Int) (declare-const m Int)
        (assert (and (<= 0 a) (<= 0 b) (<= 1 n {16*0x7fffffff}) (<= 1 m 216)
                     (<= (+ a n) {limit}) (<= (+ b m) {limit})))
        (define-fun diff () Int (- (+ a n) b 1))
        (define-fun distance () Int (ite (< diff 0) (+ diff {limit}) diff))
        (define-fun overlap () Bool (and (< a (+ b m)) (< b (+ a n))))"""
    result = {}
    solver = fixed_predicates.Solver()
    try:
        for label, op, expected in (("unsigned_lt","<","unsat"),("touch_is_not_overlap","<=","sat")):
            test = f"(assert (xor overlap ({op} distance (- (+ n m) 1)))) (check-sat)"
            status = solver.run(solver.ctx,(common+test).encode()).decode().strip()
            check(status == expected,(label,status))
            result[label] = status
    finally:
        solver.close()
    return result


def boundaries(image, paths):
    """Stop before the first effect. Touching either end is permitted."""
    dest,desc = END+0x1000,END+0x2000
    totals = {}
    for mode in ("filter","copy","merge"):
        region = paths["guards"][mode]
        upper = 88 if mode=="merge" else 72
        count = 8 if mode=="filter" else 1
        used = 0 if mode=="filter" else 3
        totals[mode] = 0
        for slot,stride in (("key",4),("row",16),("source",16)):
            if slot=="source" and mode=="copy":
                continue
            width = stride*count
            for offset in (-128-width,-127-width,0,16,upper-1,upper):
                slots = dict(key=dest+0x400,row=dest+0x800,source=dest+0xc00)
                slots[slot] = SP+offset
                g = Guest(image)
                g.enter = B+dict(filter=s.ENTRY,copy=0xa2ae3b,merge=0xa37d20)[mode]
                g.exits = [B+region[k] for k in ("end","miss")]
                g.uc.ctl_set_exits(g.exits)
                for off,k,size in ((16,"key",4),(56,"row",16)):
                    g.uc.mem_write(dest+off,struct.pack("<QII",slots[k]-size*used,12,used))
                g.uc.mem_write(desc+56,q(slots["source"]))
                for off in (0x38,0x48):
                    g.uc.mem_write(SP+off,q(dest+48)+q(dest+8))
                pc = g.run(dict(rsp=SP,rbp=dest,rsi=used,r13=0,
                                r12={"filter":count,"copy":16,"merge":dest}[mode],
                                r14=slots["source"] if mode=="merge" else desc,r15=slots["source"]+16))
                hit = offset+width<=-128 or offset>=upper
                check(pc==region["end" if hit else "miss"],(mode,slot,offset,hex(pc)))
                totals[mode]+=1
    return totals


def verify(stock, previous, new):
    paths = v11_filter.instructions(stock,new)
    witness = {}
    for n in (1,7,8):
        records = [struct.pack("<QII",100+i,i,0) for i in range(1,n+1)]
        args = dict(records=records,include=1,exclude=0,ids=SP+16,watch_frame=True)
        a,b = (s.filter_run(x,**args) for x in (stock,previous))
        c = s.filter_run(new,paths=paths,**args)
        amounts = [struct.unpack_from("<Q",r[0],0x800)[0] for r in (a,b,c)]
        check(amounts==[1,101,1] and a[:4]==c[:4] and c[4]==["slow"],("key spill",n,amounts))
        witness[n] = dict(amounts=amounts,**s.prefix(a[0],a[2],a[3]))
    # Only the final row is eligible. The spill of the penultimate rejected
    # row replaces it before the native loop fetches that last row.
    rejected = {}
    for n in (2,8):
        args = dict(records=[struct.pack("<QII",100+i,i,0) for i in range(1,n+1)],
                    include=1, exclude=0, flags={i:int(i==n) for i in range(1,n+1)},
                    src=SP-(n-2)*16,watch_frame=True)
        a,b,c = (s.filter_run(x,**args) for x in (stock,previous,new))
        counts = [x[1][0] for x in (a,b,c)]
        check(counts==[0,1,0] and a[:4]==c[:4],("rejected row spill",n,counts))
        rejected[n] = dict(counts=counts,**s.prefix(a[0],a[2],a[3]))
    # The key clobbers the saved pointer to the second vector. The native
    # helper reads the old length through the modified pointer and faults.
    fault = s.merge_witness(stock,0xa381d6,stack_key=True)
    check(fault == s.merge_witness(new,0xa381d6,stack_key=True),"merge stack fault prefix")
    s.merge_witness(previous,None,stack_key=True)
    name = "v13" if "source_range" in paths["guards"]["copy"] else "v11s"
    return dict(control=s.V11,proof=distance_proof(),boundaries=boundaries(new,paths),
                rejected_row=rejected,merge_spill=s.prefix(*fault),
                key_over_snapshot=witness,
                scope=f"Amounts ordered stock, v11, {name}. Stable descriptors outside the active "
                      "frame. No claim that live game allocations can alias the frame.")
