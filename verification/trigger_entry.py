"""Exercise the linked redirects up to the real native evaluator entries."""
import random
import struct

import unicorn as U
from unicorn import x86_const as X

if __package__:
    from patcher import trigger_slots as slots
    from .blocks import B, END, REG, SP, Guest, patch, q, registers
else:
    from blocks import B, END, REG, SP, Guest, patch, q, registers
    import trigger_slots as slots


CHILD = END + 0x1000
PARENT = END + 0x2000
SCOPE = END + 0x3000
LIST = END + 0x4000
EXCEPTION = END + 0x5000
WRAPPER_RETURN = 0x1248FA1
PROFILE_START = 0x1248F52
PROFILE_FLAG = 0x551B2C0
# The live-in contract at each redirect. v11's optional prefetch reads the
# same vector object and bounds the original loop uses immediately after
# the call, so model them here instead of leaving random registers.
CALLERS = {
    "validate": (WRAPPER_RETURN, dict(rbx=CHILD,r14=SCOPE,r15=0)),
    "and_child": (0x124AE93, dict(rbx=CHILD,r15=SCOPE,rbp=PARENT,r14=0,r12=2)),
    "or_head": (0x2D753E7, dict(rdi=PARENT,rsi=SCOPE,r15=2)),
    "or_next": (0x2D7541A, dict(r12=PARENT,rbx=1,r14=SCOPE,r15=3)),
}


def pointer(image, address):
    # This ELF maps .data.rel.ro one page above its file offset. The
    # relocations, table range and getter bodies are checked by layout.
    return struct.unpack_from("<Q",image,address-4096)[0]


def machine(image, tables):
    g = Guest(image)
    u = g.uc
    u.mem_map(B+0x551B000,4096,U.UC_PROT_READ)
    low = slots.FIRST & -4096
    u.mem_map(B+low,slots.LIMIT-low,U.UC_PROT_READ)
    targets = set()
    pages = {0xB69000}
    for table in tables:
        for off in (0x10,0x20,0x78,0xC0):
            fn = pointer(image,table+off)
            u.mem_write(B+table+off,q(B+fn))
            pages.add(fn & -4096)
        targets.add(B+pointer(image,table+0x20))
    for page in sorted(pages):
        if not any(lo<=B+page<=hi for lo,hi,_ in u.mem_regions()):
            u.mem_map(B+page,4096,U.UC_PROT_READ|U.UC_PROT_EXEC)
            u.mem_write(B+page,image[page:page+4096])
    u.mem_write(PARENT+0x78,q(LIST))
    u.mem_write(PARENT+0x84,struct.pack("<I",3))
    u.mem_write(LIST,q(CHILD)*3)
    g.exits = sorted(targets | {B+PROFILE_START})
    u.ctl_set_exits(g.exits)
    return g


def arrive(g, name, table, state, vectors, profiling=False):
    """Stop just before the trigger body or the native profiler setup."""
    u = g.uc
    g.enter = B+patch.SITES[name][1]
    u.mem_write(CHILD,q(B+table))
    u.mem_write(B+PROFILE_FLAG,bytes([profiling]))
    u.mem_write(SP-512,b"\xa5"*512)
    # The live wrapper stores its empty profile slot at [rsp] on the way
    # to validate. Logical children create their own slot inside the call.
    u.mem_write(SP,q(0))
    for k,v in vectors.items():
        u.reg_write(k,v)
    before = u.mem_read(CHILD,0x4000)
    ip = g.run(state)
    assert u.mem_read(CHILD,0x4000)==before
    assert all(u.reg_read(k)==v for k,v in vectors.items())
    regs = {k:u.reg_read(v) for k,v in REG.items()}
    assert regs["rdi"]==CHILD and regs["rsi"]==SCOPE
    assert not regs["eflags"] & 0x400
    if profiling:
        assert ip==PROFILE_START and regs["rsp"]==SP-48
        assert regs["rbx"]==CHILD and regs["r14"]==SCOPE
        assert u.mem_read(SP-48,8)==q(0)
        assert u.mem_read(SP-8,8)==q(B+CALLERS[name][0])
    else:
        assert regs["rsp"]%16==8
    return ip,regs


def check_cleanup(g):
    """Model the personality entering its actual cleanup-only landing pad.

    Run the destructor and stop before _Unwind_Resume. A nonempty lifetime
    must instead be observed at the destruction call, even if no game
    object bytes changed. No real exception is thrown into a game process.
    """
    u = g.uc
    wrapper = SP-48
    assert u.mem_read(wrapper,8)==q(0)
    g.enter = B+0x1248FE0
    g.exits = [B+0x1248FEE,B+0xB695E2]
    u.ctl_set_exits(g.exits)
    for lifetime in (0, PARENT):
        u.mem_write(wrapper,q(lifetime))
        before = u.mem_read(CHILD,0x4000)
        stack = u.mem_read(wrapper+8,48)
        end = g.run(dict(rsp=wrapper,rax=EXCEPTION,rdx=0,eflags=0x202))
        assert end==(0xB695E2 if lifetime else 0x1248FEE)
        assert u.reg_read(REG["rdi"])==(lifetime or EXCEPTION)
        assert u.mem_read(CHILD,0x4000)==before
        assert u.mem_read(wrapper+8,48)==stack
        if not lifetime:
            assert u.reg_read(REG["rsp"])==wrapper and u.mem_read(wrapper,8)==q(0)


def verify(original, release):
    tables = sorted(slots.FIRST+x for x in slots.generate(original) if x!=slots.EMPTY)
    stock, test = (machine(image,tables) for image in (original,release))
    rng = random.Random(27144646)
    observations = profiled = 0
    for name,(ret,args) in CALLERS.items():
        for table in tables:
            state = registers(rng)
            state.update(args)
            vectors = {X.UC_X86_REG_XMM0+i:rng.getrandbits(128) for i in range(16)}
            if name!="validate":
                enabled = [arrive(g,name,table,state,vectors,True) for g in (stock,test)]
                # Both stop at the same native handler with the same ABI
                # arguments. RCX/RDX/R8 and the flags are caller-saved and
                # may differ, including after the optional v11 prefetch.
                assert enabled[0][0]==enabled[1][0] and {
                    k for k in enabled[0][1] if enabled[0][1][k]!=enabled[1][1][k]
                } <= {"rcx","rdx","r8","eflags"}, (name,hex(table),"profiler input")
                profiled += 1
            hit,a = arrive(stock,name,table,state,vectors)
            dest,b = arrive(test,name,table,state,vectors)
            assert dest==hit==pointer(original,table+0x20)
            assert b["rsp"]==SP-8 and test.uc.mem_read(SP-8,8)==q(B+ret)
            assert stock.uc.mem_read(a["rsp"],8)==q(B+WRAPPER_RETURN)
            permitted = {"rcx","rdx","r8","eflags"}
            if name=="validate":
                assert a["rsp"]==SP-8 and b["rax"]==B+table
            else:
                assert a["rsp"]==SP-56 and b["rax"]==B+table+16
                assert stock.uc.mem_read(SP-48,8)==q(0)
                assert stock.uc.mem_read(SP-8,8)==q(B+ret)
                permitted |= {"rax","rbx","r14","r15","rsp"}
            assert {k for k in a if a[k]!=b[k]}<=permitted, (name,hex(table))
            observations += 1
    assert (observations,profiled)==(488,366)
    check_cleanup(stock)
    print("real trigger arrivals",observations,"profiled wrappers",profiled,
          "null cleanup resumes, nonempty cleanup detected")
    return observations
