"""Machine and observation checks for the 4.6.2 ordered candidate.

Keep the v9 counterexamples as positive controls. The candidate is always
executed from its own image. No guest code is restored for these checks.
"""
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import sys

import unicorn as uc
from unicorn import x86_const as reg
from elftools.elf.elffile import ELFFile

if __package__:
    from . import append_alias as aa, blocks, flag_consumers as fc, marker_exception as exc
    from . import marker_reverse as rev, merge_chain as chain, name_replay as nr, script_flag
    from . import starbase_names as sn, observer_flow, search
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import append_alias as aa, blocks, flag_consumers as fc, marker_exception as exc
    import marker_reverse as rev, merge_chain as chain, name_replay as nr, script_flag
    import starbase_names as sn, observer_flow, search

check, dis, sequence = aa.check, aa.dis, aa.sequence
MARKS = (0xa37d66,0xa380f9)
BRANCHES = (0x59101ed,0x5910241,0x591026f)
INSERT = 0x5910c60
CANDIDATE = "7599d49059f60d456fa1b9b1b7348ec7029d3da926f1ae14cc3843a9438d35cf"
V9 = "da7ea1a6d57ea4445460715e658d37223ba274bb50411cc158884547ebde5975"


def candidate_hash(v11):
    if v11 == "v17":
        from patcher import V17
        return V17
    if v11 == "v13":
        from patcher import V13
        return V13
    if v11 == "v12u":
        from patcher import V12U
        return V12U
    if v11 == "v12":
        from patcher import V12
        return V12
    if v11 == "v11s":
        from patcher import V11S
        return V11S
    if v11:
        from patcher import V11
        return V11
    return CANDIDATE


def digest(data):
    return sha256(data).hexdigest()


def markers(stock,v9,new):
    check(min(map(len,(stock,v9,new))) >= max(MARKS)+11,"truncated marker region")
    for pc,base in zip(MARKS, ("rax + rcx","rcx + rax"), strict=True):
        check(stock[pc-18:pc+11] == new[pc-18:pc+11], "changed marker or address")
        check(sequence(new,pc,"or dword ptr ["+base+" + 0xa8], 0x20000000") == pc+11,
              "incorrect RMW size")
        check(v9[pc] == 0xe9 and v9[pc:pc+11] != new[pc:pc+11],"missing historical control")
    for p in (0xd4d42c,0xd4d457,0xd4f4f6,0xd50580):
        check(stock[p-7:p+21] == v9[p-7:p+21] == new[p-7:p+21], "different clear")
    check(new[0xa25bef:0xa25bfb] == stock[0xa25bef:0xa25bfb],"different parser OR")


def direct(v9,new):
    # Neither target materializes a return address. Its first instruction
    # must be exactly the entry also reached through the old unconditional hop.
    for data in (v9,new):
        check(sequence(data,0xa37d20,"jmp 0x5910c60")==0xa37d25,"insert redirect")
    for pc,op in zip(BRANCHES,("je","je","jmp"),strict=True):
        old = fc.code_at(v9,pc)
        new_op = fc.code_at(new,pc)
        check(old.mnemonic==new_op.mnemonic==op and old.size==new_op.size and
              old.op_str=="0xa37d20" and new_op.op_str=="0x5910c60","threaded miss")
    check(new[INSERT:0x5910ca6] == v9[INSERT:0x5910ca6],"changed insertion checks")
    check(sequence(new,0x5910ca2,"mov qword ptr [rdi + rsi], rax",
            "mov dword ptr [rdi + rsi + 8], ecx","mov dword ptr [rdi + rsi + 0xc], 0",
            "inc edx","mov dword ptr [r12 + 0x44], edx","jmp 0xa37d51") == 0x5910cbe,
          "ordered insertion suffix")
    sequence(new,0xa382ad,"mov qword ptr [rax + rbp], rdx",
             "mov dword ptr [rax + rbp + 8], esi","mov dword ptr [rax + rbp + 0xc], 0")


def mapped(stock,v9,new):
    markers(stock,v9,new)
    direct(v9,new)
    v,c = [ELFFile(io.BytesIO(image)) for image in (v9,new)]
    def loads(elf):
        return [(s["p_vaddr"],s["p_flags"],s.data()) for s in elf.iter_segments()
                if s["p_type"]=="PT_LOAD"]
    before,after = loads(v),loads(c)
    check([(p,f) for p,f,_ in before] == [(p,f) for p,f,_ in after],"different load addresses")
    for (p,f,old),(_,_,cur) in zip(before,after,strict=True):
        if p == 0x800000:
            expected = bytearray(old)
            for q in MARKS:
                expected[q-p:q-p+11] = stock[q:q+11]
            check(expected==cur,"changed original text outside RMW")
        elif p == 0x5910000:
            check(len(cur)==3828 and len(old)==3937,"RX bounds")
            # All shared instructions outside the four explicit edits agree.
            allowed = [(t,t+fc.code_at(v9,t).size) for t in BRANCHES]
            allowed += [(0x5910a00,0x5910ba7),(0x5910ca6,0x5910cc0),(0x5910cd1,0x5910cf7)]
            for i,y in enumerate(cur):
                if y!=old[i]:
                    check(any(a<=i+p<b for a,b in allowed), ("other fast byte",hex(i+p)))
        elif p == 0x57d0000:
            check(f==4,"writable unwind data")
        elif p == 0:
            # Relocated load descriptor sizes are checked by layout.verify.
            limit = 0x7ff600+15*56
            check(old[:40]==cur[:40] and old[48:0x7ff600]==cur[48:0x7ff600] and
                  old[limit:]==cur[limit:],"header data")
            for header,blob in ((v,v9),(c,new)):
                check(header["e_shoff"]+header["e_shnum"]*header["e_shentsize"]==len(blob),
                      "section table extent")
        else:
            check(old==cur,"other mapped data")
    check(len(before)==6,"segment count")
    loop = search.verify(dis,stock,new,blocks.patch.SITES["combine"])
    check(loop.miss==0xa37d20 and loop.hit==0xa37de3,"logical exits")
    observer_flow.verify(stock,new,strict=True)
    summary = aa.scalar(stock,new,"merge")
    check(summary["native_stores"] == summary["v9_stores"] == [4,4,8,4,4,4],
          "scalar order and width")
    return dict(original_rmw=list(map(hex,MARKS)), direct=list(map(hex,BRANCHES)),
                insertion=hex(INSERT), ordered_stores=summary["native_stores"], fast_bytes=len(after[-1][2]))


def short_receiver(image):
    # A minimal virtual receiver preceding an inaccessible page. Unknown
    # body: stop before dispatch. Never enter a host implementation.
    g = blocks.Guest(image)
    g.configure("visibility")
    obj,vt = blocks.END-8, blocks.HEAP+0x100
    g.uc.mem_write(obj,blocks.q(vt))
    g.uc.mem_write(vt+0x80,blocks.q(blocks.B+0x800010))
    faults = []
    def unmapped(vm,kind,address,size,value,unused):
        faults.append((address-obj,size))
        return False
    g.uc.hook_add(uc.UC_HOOK_MEM_READ_UNMAPPED,unmapped)
    try:
        exit_pc = g.run(dict(rdi=obj,rsp=blocks.SP,rdx=0xabc))
    except RuntimeError:
        check(faults==[(120,8)] and g.uc.reg_read(reg.UC_X86_REG_RIP)==blocks.B+0x5910cd1,
              "unexpected short receiver failure")
        return "read +120"
    check(not faults and exit_pc==0x3613735 and g.uc.reg_read(reg.UC_X86_REG_RDX)==0xabc,
          "different unknown getter fallback")
    return "native dispatch"


def observe(data,fast,writing):
    # Use the actual code in this image, including the original frame's
    # instruction addresses on the two stock RMW paths.
    m = chain.machine(data,factory=nr.Names)
    forward = {}
    for route in sn.ROUTES:
        def hook(machine,index):
            nr.install(machine,route,index)
        forward[route.kind] = {hex(entry):[chain.pair(m,entry,i,fast,writing,before_clear=hook)
             for i in chain.o.ROWS] for entry in (chain.BULK,chain.DIRECT)}
    del m
    m = rev.machine(data)
    reverse = {hex(entry):[rev.reverse(m,entry,i,fast,writing) for i in chain.o.ROWS]
               for entry in (chain.BULK,chain.DIRECT)}
    del m
    return dict(forward=forward,reverse=reverse,script=script_flag.run(data),
                short=short_receiver(data))


def verify(stock,v9,new):
    images = list(map(digest,(stock,v9,new)))
    check(images == [blocks.patch.SHA,V9,CANDIDATE],"unsupported image")
    changed = mapped(stock,v9,new)
    a,b,c = observe(stock,False,True),observe(v9,True,False),observe(new,True,True)
    check(a==c,"different candidate witness")
    for key in a:
        check(a[key]!=b[key],("v9 control no longer distinguishes",key))
    return dict(images=images, code=changed, paired=a,
                v9_control={k:digest(json.dumps(x,sort_keys=True).encode()) for k,x in b.items()},
                exceptions=exc.verify(stock,new,strict=True),
                scope="Paired execution with matching pre-state and incoming memory events. "
                      "The three lookup edges skip only a JMP. Native OR event sequences are "
                      "identical, including stale stores and faults with matching mappings. "
                      "Trace schedules and the short receiver are constructed local controls. "
                      "They establish neither live scheduling nor wall-clock determinism.")


if __name__ == "__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])),indent=2))
