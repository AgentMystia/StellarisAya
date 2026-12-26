"""Ordinary lifetimes of the modifier subobjects constructed by direct copy calls.

Locations are relative to the caller's reserved frame. Follow a constructor
return until the *matching object* is destroyed. A shared cleanup call can
receive different addresses on different edges; resolve that edge explicitly.
"""
import io
import json
from pathlib import Path
import sys

from capstone import CS_GRP_RET
from elftools.elf.elffile import ELFFile

if __package__:
    from . import vector_lifetime_routes as routes,append_caller as ac
    from . import fixed_predicates as fp,ordered_delta as delta
    from .blocks import patch
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import vector_lifetime_routes as routes
    import append_caller as ac
    import fixed_predicates as fp
    import ordered_delta as delta
    from blocks import patch

check, take = routes.require,routes.take
DROP = 0xea1bc0
JOIN, VIA = 0x22345e8, 0x22349b9


def check_arguments(data,frames):
    # One call destroys the object selected by its incoming edge. Merely
    # inspecting the physically preceding LEA would select another local.
    take(data,0x22345d5,"lea rdi, [rbp - 0x300]","call 0xea1bc0",
         "lea rdi, [rbp - 0xda0]","call 0xea1bc0")
    take(data,0x22349b2,"lea rdi, [rbp - 0x300]","jmp 0x22345e8")
    frames.interval(0x22349b2,VIA+1)
    check(frames.location(VIA,routes.WIDTH)==frames.location(0x22347b4,routes.WIDTH),
          "shared cleanup address")
    # One caller reserves space for a seventh parameter during the lifetime.
    end = take(data,0x2135512,"sub rsp, 8","lea rdi, [rbp - 0x260]",
               "lea rdx, [rbp - 0x60]","mov ecx, 0x186a0","mov r8d, 0xffffffff",
               "xor r9d, r9d","push 0","call 0xa37c90","add rsp, 0x10")
    frames.interval(0x2135512,end)
    return {0x2135512:8,0x213552f:8,0x2135536:-16}


def live(frames,call,region,changes):
    frame,code,targets = frames.get(call)
    ops = {i.address:i for i in code}
    owner,size,lo,hi = region
    ctor = ops[call]
    check(ctor.mnemonic=="call" and ctor.op_str==hex(routes.CTOR),"constructor")
    cfa = next(r["cfa"] for r in reversed(frame.get_decoded().table) if r["pc"]<=call)
    check(cfa.reg in (6,7),"frame register")
    todo = [(call+ctor.size,0,call)]
    visited,release,nested = {},set(),set()
    while todo:
        pc,depth,pred = todo.pop()
        # At the shared drop an independent predecessor would pass another
        # stack slot. Do not merge incoming states before resolving RDI.
        if pc==JOIN:
            check(pred==VIA,"wrong edge to shared cleanup",hex(pred))
        if pc in visited:
            check(visited[pc]==depth,"disagreeing frames",hex(pc))
            continue
        visited[pc] = depth
        check(pc in ops,"left frame before cleanup",hex(pc))
        i = ops[pc]
        check(not i.group(CS_GRP_RET) and i.mnemonic not in ("ud2","int3","hlt","leave"),
              "no cleanup before exit",hex(call),hex(pc))
        if i.mnemonic=="call" and i.op_str in (hex(DROP),hex(routes.CTOR)):
            at = VIA if pc==JOIN else pc
            name,n,a,b = frames.location(at,routes.WIDTH)
            check(name==owner and n==size and depth==0,"different caller frame")
            if a==lo:
                check(i.op_str==hex(DROP) and b==hi,"reused live constructor slot",hex(pc))
                release.add(pc)
                continue
            check(b<=lo or hi<=a,"partial overlap",hex(pc),region,a,b)
            nested.add(pc)
        if i.mnemonic not in ("call","nop"):
            modified = routes.writes(i)
            check(cfa.reg!=6 or "rbp" not in modified,"moved frame base",hex(pc))
            if "rsp" in modified:
                check(pc in changes,"unknown stack movement",hex(pc))
                depth += changes[pc]
                check(0<=depth<=16,"left reserved frame")
        if i.group(routes.CS_GRP_JUMP):
            check(i.operands[0].type==routes.X86_OP_IMM,"unknown indirect successor",hex(pc))
            todo.append((i.operands[0].imm,depth,pc))
        if i.mnemonic!="jmp":
            todo.append((pc+i.size,depth,pc))
    check(release,"no path to destruction",hex(call))
    return dict(positions=len(visited),releases=list(map(hex,sorted(release))),
                other_operations=list(map(hex,sorted(nested))),transient_bytes=max(visited.values()))


def certificate(data):
    elf = ELFFile(io.BytesIO(data))
    table = routes.census(data,elf)
    frames = routes.Frames(data,elf)
    changes = check_arguments(data,frames)
    windows = {pc:live(frames,int(pc,16),region,changes)
               for pc,region in table["stack"].items()}
    check(len({v[0] for v in table["stack"].values()})==14,"local frames")
    check(windows["0x22347b4"]["releases"]==[hex(JOIN)] and
          len(windows["0x2352d56"]["releases"])==2,"release alternatives")
    ranges = table["aggregate"]["offsets"]
    check(len(ranges)==27 and all(a+routes.WIDTH<=b for a,b in zip(ranges,ranges[1:])),
          "aggregate slots")
    check(ranges[21]+routes.WIDTH==0x11d0 and ranges[22]==0x11d0+24,"vector descriptor")
    return dict(routes=table,windows=windows,layout=ac.reserve(data))


def induction():
    # A fresh destination vector has capacity, length and insertion position
    # all zero. 1.5 * 0 is exact. Reserve n elements once, then expose their
    # pointer only after the ordinary constructor loop returns.
    common = """
    (declare-const n Int) (declare-const j Int) (declare-const x Int)
    (declare-const y Int) (declare-const base Int)
    (define-fun stride ((i Int)) Int (* 184 i))
    (define-fun end () Int (stride n))
    (define-fun rem () Int (- end (stride j)))
    (define-fun cap () Int (ite (<= n 4) 4 (ite (< n 6) 6 n)))
    (assert (and (<= 0 n) (<= n 2147483647) (<= 0 base)
                 (<= (+ base end) 18446744073709551615)))
    """
    solver = fp.Solver()
    answer = {}
    def ask(key,expr,result="unsat"):
        script = ("(reset) (set-logic QF_LIA) "+common+
                  "(assert "+expr+") (check-sat)")
        actual = solver.run(solver.ctx,script.encode()).decode().strip()
        check(actual==result,"arithmetic",key,actual)
        answer[key] = actual
    try:
        ask("growth_on_every_positive_count","(and (> n 0) (<= (+ n 0) 0))")
        ask("element_extent","(and (<= 0 j) (< j n) "
            "(or (< rem 184) (> (+ (stride j) 184) end) (> end 9223372036854775807)))")
        ask("end_test","(and (<= 0 j) (< j n) (xor (= (- rem 184) 0) (= (+ j 1) n)))")
        ask("different_elements_disjoint","(and (<= 0 x) (< x y) (< y n) "
            "(> (+ (stride x) 184) (stride y)))")
        ask("inner_capacity","(and (<= 0 j) (< j n) "
            "(or (> (+ (* 4 j) 4) (* 4 cap)) (> (+ (* 16 j) 16) (* 16 cap))))")
        ask("one_past_safe","(and (<= 0 j) (<= j n) "
            "(> (+ base (stride j)) 18446744073709551615))")
        ask("largest","(and (= n 2147483647) (= j 2147483646) (= rem 184))","sat")
        ask("truncated_stride","(and (> n 0) (>= (stride n) 4294967296))","sat")
        ask("wrong_initial_capacity","(and (> n 0) (<= n 1))","sat")
        ask("smaller_stride_overlaps","(and (>= n 2) (< 183 (stride 1)))","sat")
    finally:
        solver.close()
    return answer


def verify(stock,v9,candidate, *, v11=False):
    images = [delta.digest(data) for data in (stock,v9,candidate)]
    check(images==[patch.SHA,delta.V9,delta.candidate_hash(v11)],"unsupported image")
    current = certificate(stock)
    for data in (v9,candidate):
        check(certificate(data)==current,"different lifetime evidence")
    windows = current["windows"]
    frames = current["routes"]["stack"]
    return dict(images=images,proof=induction(),routes=current["routes"],
                layout=current["layout"],windows=windows,
                summary=dict(local=len(windows),frames=len({r[0] for r in frames.values()}),
                             visits=sum(r["positions"] for r in windows.values()),
                             aggregate=len(current["routes"]["aggregate"]["calls"]),
                             arguments=len(current["routes"]["arguments"]),array_sites=2),
                scope="Verified direct call forms and ordinary continuations. Source objects "
                      "and their buffers live at entry. Active frames, ABI-preserving calls, "
                      "successful independent allocations, no escapes or writes into other "
                      "live slots. No assertion of termination, arbitrary alias exclusion, "
                      "indirect entry coverage or exceptional cleanup.")


def local():
    return verify(patch.ORIGINAL.read_bytes(),*((patch.OUT/"candidates"/name/"stellaris").read_bytes()
                                               for name in ("v9","v10ordered")))


if __name__=="__main__":
    print(json.dumps(local(),indent=2))
