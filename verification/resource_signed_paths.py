"""Inductive invariants for the signed initial scan and post-page re-entry."""
from io import BytesIO

from elftools.elf.elffile import ELFFile

from .countdown import Frame,add,sub
from .page_scan_paths import eq,less,mask,same_page
from .register_machine import (Arena,State,FLAGS,DIS,word,inv,compare,conjunction,disjunction,
                               mismatches,walk,code_at,smt)
from .resource_gate import PAD,HEAD,SPLIT,END,TARGET,HIT,MISS
from .root_flow import require,take


TAIL=TARGET+512
READ=TAIL+0x14
ZERO,FOUR=word(0),word(4)


def agrees(left,right):
    require(left.keys()==right.keys()==set(FLAGS),"flag coverage")
    return conjunction(*(eq(left[f],right[f]) for f in FLAGS))


def body(raw):
    # The two-byte common exit at HEAD+14 is part of the guard's scope.
    require(take(DIS,raw,PAD,"jmp 0xde1ae0","cmp rcx, rdi","je 0xde1b3c","jmp 0x5910000",
                 "cmp dword ptr [rsi + rdi], ebp","je 0xde1b03","add rdi, 4","cmp cl, dil",
                 "jg 0xde1ae0","jmp 0xde1ad6")==END,"changed short loop")
    require(take(DIS,raw,0xde1abe,"mov ecx, dword ptr [rdx + 0x1c]","test ecx, ecx",
                 "jle 0xde1af0","movsxd r8, ebp","mov rsi, qword ptr [rdx + 0x10]","shl rcx, 2",
                 "xor eax, eax","xor edi, edi")==PAD,"changed caller")
    with Arena() as solve:
        # p is the cursor just after a failed comparison. e is the entire
        # size, not the low byte. A loop entry is always on a whole item.
        p,e="rdi","rcx"
        step=conjunction(less(ZERO,p),inv(less(e,p)),inv(less(word(4*((1<<31)-1)),e)),
                         eq(mask(p,3),ZERO),eq(mask(e,3),ZERO))
        lo_p,lo_e=smt.extract(p,8),smt.extract(e,8)
        bits=compare(lo_e,lo_p,8)
        jg=conjunction(inv(bits["zf"]),eq(bits["sf"],bits["of"]))
        direct=conjunction(step,jg)
        solve.check("signed",inv(eq(jg,f"(bvsgt {lo_e} {lo_p})")))
        solve.check("positive_remaining",conjunction(direct,inv(less(p,e))))
        solve.check("first_step",conjunction(step,eq(p,FOUR),inv(less(p,word(128)))))
        solve.check("miss_progress",conjunction(step,less(p,e),disjunction(
            inv(less(p,add(p,FOUR))),less(e,add(p,FOUR)))))
        small=conjunction(direct,less(p,word(128)))
        solve.check("next_small",conjunction(small,inv(less(add(p,FOUR),word(128)))))
        solve.check("all_flags",conjunction(small,inv(agrees(bits,compare(e,p)))))
        solve.check("full_check_needed",conjunction(step,inv(jg),less(p,e),eq(lo_p,lo_e)),"sat")
        solve.check("arbitrary_reentry_fails",conjunction(direct,eq(p,word(136)),eq(e,word(260)),
                                                       inv(agrees(bits,compare(e,p)))),"sat")
        # On re-entry at a true page boundary, y is the final byte of
        # the first read. If it succeeds, the remaining low-byte loop
        # is bounded by the next equality modulo 256, at most 64 items.
        p,e,y,k="rdi","rcx","rax","rdx"
        d=sub(e,p)
        stop=add(mask(sub(d,FOUR),255),FOUR)
        reentry=conjunction(less(p,e),eq(mask(p,3),ZERO),eq(mask(e,3),ZERO))
        solve.check("finite_retry",conjunction(reentry,disjunction(less(stop,FOUR),
                    less(d,stop),less(word(256),stop),inv(eq(mask(stop,3),ZERO)))))
        solve.check("retry_ends",conjunction(reentry,
                    inv(eq(smt.extract(add(p,stop),8),lo_e))))
        # k is any byte *following* y which may be addressed before
        # the comparison at p+stop. The first miss consumes four bytes.
        domain=conjunction(reentry,less(mask(y,4095),FOUR),less(ZERO,k),
                           inv(less(sub(stop,FOUR),k)))
        solve.check("retry_reads",conjunction(domain,inv(same_page(y,add(y,k)))))
        solve.check("retry_alignment",inv(eq(mask(p,3),mask(add(p,FOUR),3))))
        return solve.answers


def state(p,flags=None):
    return Frame(State.entry().gpr|dict(rdi=p),flags or {})


def finish(raw,*,negative=False):
    elf=ELFFile(BytesIO(raw))
    size=0x3a
    pos,=elf.address_offsets(TAIL,size)
    seq=list(DIS.disasm(raw[pos:pos+size],TAIL))
    code={i.address:i for i in seq}
    require(sum(i.size for i in seq)==size and code[READ].mnemonic=="cmp" and
            code[READ].op_str=="dword ptr [rsi + rdi], ebp" and code[READ].size==3
            and not any(code[READ].prefix) and code[READ].addr_size==8,"page tail")
    p,e,b="rdi","rcx","rsi"
    x=sub(add(p,b),word(1))
    y=add(x,FOUR)
    within=same_page(x,y)
    with Arena() as a:
        entry=walk(a,code,TAIL,{HEAD,READ,HIT,MISS},state(p,compare(e,p)))
        # Entry with p=e is never reached, but the branch to this
        # guard can be checked for completely arbitrary p,e.
        wrong=mismatches(entry,{READ:(within,state(p)),HEAD:(inv(within),state(p,compare(e,p)))})
        a.check("tail_or_head",wrong,"sat" if negative else "unsat")
        a.check("page_start",inv(eq(inv(within),less(mask(y,4095),FOUR))))
        k="rdx"
        a.check("tail_bytes",conjunction(within,less(ZERO,k),inv(less(FOUR,k)),
                                         inv(same_page(x,add(x,k)))))
        a.defs.append("(declare-const fetched (_ BitVec 32))")
        key=State.entry().reg("ebp")
        read_state=state(p,compare("fetched",key,32))
        after=walk(a,code,READ+3,{TAIL,HEAD,READ,HIT,MISS},read_state)
        nxt=add(p,FOUR)
        match=eq("fetched",key)
        end=eq(e,nxt)
        cases={HIT:(match,state(p,compare(ZERO,ZERO))),
               MISS:(conjunction(inv(match),end),state(nxt,compare(e,nxt))),
               TAIL:(conjunction(inv(match),inv(end)),state(nxt,compare(e,nxt)))}
        a.check("advance",mismatches(after,cases))
        return a.answers
