"""Check the actual signed-byte continuation, true page entry and unchanged Y8 body."""
from bisect import bisect_right
from io import BytesIO
from struct import pack
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
import unicorn as uc
from patcher import ORIGINAL,angle_product,build,fourth_cost,unwind,year_hot_prefix as earlier
from patcher.year_hot_low import CHANGES
from patcher.year_hot_prefix import SITES,TARGETS
from . import (blocks,countdown,page_scan_paths as page,register_machine as rm,
               scan_refinement as scans,serial_vectors,year_hot as hot,year_hot_prefix as prior)
from .countdown import add,sub
from .root_flow import require,take


def algebra():
    """A positive byte comparison after a small cursor preserves all CMP flags.

    If an older high byte reappears after crossing a page, at most 64 further
    adjacent low comparisons are possible before low equality. These reads
    cannot fault on the just-opened page.
    """
    p,e,b = "rax","rdx","rbx"
    low = lambda x:rm.smt.extract(x,8)
    f = rm.compare(low(e),low(p),8)
    full = rm.compare(e,p)
    direct = rm.conjunction(rm.inv(f["zf"]),page.eq(f["sf"],f["of"]))
    ok = rm.conjunction(f"(bvule {p} {e})",f"(bvule {e} {rm.word(4*((1<<31)-1))})",
                        page.eq(page.mask(p,3),rm.word(0)),page.eq(page.mask(e,3),rm.word(0)))
    with rm.Arena() as a:
        a.check("comparison",f"(xor {direct} (bvsgt {low(e)} {low(p)}))")
        a.check("direct_more",rm.conjunction(direct,page.eq(e,p)))
        a.check("forward_positive",rm.conjunction(ok,rm.inv(page.eq(e,p)),
                rm.disjunction(full["zf"],rm.inv(page.eq(full["sf"],full["of"])))))
        small = page.less(page.mask(p,255),rm.word(128))
        a.check("next_small",rm.conjunction(ok,small,direct,
                rm.inv(page.less(page.mask(add(p,rm.word(4)),255),rm.word(128)))))
        flags = rm.conjunction(*(page.eq(f[k],full[k]) for k in rm.FLAGS))
        a.check("direct_flags",rm.conjunction(ok,small,direct,rm.inv(flags)))
        a.check("early_return_witness",rm.conjunction(ok,direct,rm.inv(flags),
                page.eq(e,rm.word(260)),page.eq(p,rm.word(136))),"sat")
        a.check("low_alone_not_enough",rm.conjunction(ok,page.less(p,e),page.eq(low(e),low(p))),"sat")
        a.check("second_ends_small",rm.conjunction(page.eq(page.mask(p,0xffffffff),rm.word(4)),
                                                  rm.inv(small)))
        # p now denotes a read position whose last byte b+3 has page offset <4.
        stop = add(page.mask(sub(sub(e,p),rm.word(4)),255),rm.word(4))
        region = rm.conjunction(ok,page.less(p,e))
        a.check("within_64",rm.conjunction(region,rm.disjunction(
            page.less(stop,rm.word(4)),page.less(rm.word(256),stop),
            page.less(sub(e,p),stop),rm.inv(page.eq(low(e),low(add(p,stop)))))))
        k = "r8"
        a.check("safe_reentry",rm.conjunction(region,page.less(page.mask(b,4095),rm.word(4)),
                f"(bvule {k} {sub(stop,rm.word(4))})",rm.inv(page.same_page(b,add(b,k)))))
        return a.answers


def first_touch(trial,kind):
    """Independent register and branch binding for the original-position gates."""
    take(rm.DIS,trial,0xa37dd9,"cmp bl, dl","jg 0xa37dd0",f"jmp {TARGETS['combine']:#x}","nop")
    take(rm.DIS,trial,0x1ca2ae6,"test r11d, r11d","jle 0x1ca2afb",
         "mov rcx, qword ptr [rsi + 0x10]","imul r9, r11, 4","xor r8d, r8d","xor eax, eax",
         "jmp 0x1ca2b00","nop",f"jmp {TARGETS['ship_a']:#x}")
    take(rm.DIS,trial,0x1ca2b09,"cmp r9b, al","jg 0x1ca2b00","cmp r9, rax",
         "je 0x1ca2b53","jmp 0x1ca2afb")
    take(rm.DIS,trial,0x1ca2bdf,"cmp r11, rdi","jne 0x1ca2c37","jmp 0x1ca2c74")
    take(rm.DIS,trial,0x1ca2c09,"cmp r11b, dil","jg 0x1ca2c00","jmp 0x1ca2bdf")
    take(rm.DIS,trial,0x1ca2c37,f"jmp {TARGETS['ship_b']:#x}")
    require(kind in ("D8","D2"),"bad signed gate")


def interior(trial,helper,spec,name,kind):
    """Separate the long body, empty pass-through and the last words of the page."""
    begin,stop = helper[0].address,helper[-1].address+helper[-1].size
    zero,second = None,None
    first = begin
    if name!="combine":
        require(helper[0].mnemonic=="jle","missing cold discriminator")
        zero = scans.immediate(helper[0])
        first = helper[1].address
        if kind=="D2" and name=="ship_b":
            require(helper[2].mnemonic=="je","missing second-key guard")
            second = scans.immediate(helper[2])
            first = take(rm.DIS,trial,first,"cmp edi, 4",f"je {second:#x}")
    retries = [op for op in helper if op.mnemonic=="jne" and scans.immediate(op)>op.address]
    require(len(retries)==1,"different late guard")
    retry = retries[0]
    page_start = scans.immediate(retry)
    if zero:
        ops = ["xor r8d, r8d","jmp 0x1ca2b53"] if name=="ship_a" else [
            "xor eax, eax","add rax, r8","jmp 0x1ca2c3c"]
        require(take(rm.DIS,trial,zero,*ops)==(second or page_start),"wrong empty edge")
    if second:
        require(take(rm.DIS,trial,second,"cmp r11, rdi","jmp 0x1ca2c00")==page_start,
                "lost restore before second key")
    body = scans.instructions(trial,first,zero or page_start)
    # Reuse the Y8 lemma up to the branch cut. The real edge now goes to
    # page_start. Its destination has to preserve the old continuation
    # state and address, as verified in finish() below.
    after = retry.address+retry.size
    require(retry.size==6 and retry.bytes[:2]==b"\x0f\x85","unexpected late transfer")
    op, = rm.DIS.disasm(b"\x0f\x85"+pack("<i",SITES[name][1]-after),retry.address)
    composed = [op if t.address==retry.address else t for t in body]
    return composed,scans.instructions(trial,page_start,stop)


def finish(footer,spec,name):
    """Induct on the remaining page suffix up to the first word touching a new page."""
    p,e,b = spec.cursor,spec.limit,spec.base
    old,hit,miss = SITES[name][1],SITES[name][3],SITES[name][4]
    start = footer[0].address
    read, = [i for i in footer if countdown.memory(i)]
    key = rm.State.entry().reg(spec.key)
    require(read.op_str==f"dword ptr [{b} + {p}], {spec.key}" and read.operands[0].size==4 and
            read.addr_size==8 and not any(read.prefix),"different final page request",name)
    code = countdown.program(footer)
    state = lambda q,flags:countdown.Frame(rm.State.entry().gpr|{p:q},flags)
    x,y = sub(add(b,p),rm.word(1)),add(add(b,p),rm.word(3))
    within = page.same_page(x,y)
    with rm.Arena() as a:
        entry = rm.walk(a,code,start,{old,read.address},state(p,rm.compare(e,p)))
        wrong = rm.mismatches(entry,{read.address:(within,state(p,{})),
                    old:(rm.inv(within),state(p,rm.compare(e,p)))})
        a.check("actual_crossing",wrong)
        a.check("page_position",rm.inv(page.eq(rm.inv(within),page.less(page.mask(y,4095),rm.word(4)))))
        a.defs.append("(declare-const fetched (_ BitVec 32))")
        fetched = state(p,rm.compare("fetched",key,32))
        step = rm.walk(a,code,read.address+read.size,{start,hit,miss},fetched)
        match = page.eq("fetched",key)
        q = add(p,rm.word(4))
        complete = page.eq(q,e)
        a.check("next",rm.mismatches(step,{
            hit:(match,state(p,rm.compare(rm.word(0),rm.word(0)))),
            miss:(rm.conjunction(rm.inv(match),complete),state(q,rm.compare(e,q))),
            start:(rm.conjunction(rm.inv(match),rm.inv(complete)),state(q,rm.compare(e,q)))}))
        return a.answers


def proof(raw,m,trial,kind):
    require(__debug__ and build.digest(raw)==ORIGINAL,"stock image")
    with patch.object(earlier,"CHANGES",CHANGES):
        earlier.unchanged(m,trial)
    first_touch(trial,kind)
    # The previous check binds the original count edge. The new count
    # redirection is checked independently above. Feed only the common
    # relation arithmetic and joins into the pre-existing relation proof.
    relation = prior.fallback(raw,raw[:0x1ca2bcb]+trial[0x1ca2bcb:0x1ca2bdf]+raw[0x1ca2bdf:])
    old,new = [ELFFile(BytesIO(x)) for x in (raw,trial)]
    frames = unwind.index(old)
    off,cfi = unwind._info(old)
    extra = scans.extensions(new)
    require(unwind.index(new)[:len(frames)]==frames and set(extra)=={build.CODE,*TARGETS.values()},
            "different unwind table")
    base = ELFFile(BytesIO(m))
    origin,info = unwind._info(base)
    root = info._parse_entry_at(dict(unwind.index(base))[build.CODE]-origin)
    motion = extra.pop(build.CODE)
    require(motion["address_range"]==root["address_range"]==fourth_cost.PLAN.width and
            all(unwind._state(motion,p)==unwind._state(root,p)
                for p in range(build.CODE,build.CODE+fourth_cost.PLAN.width)),"M recovery")
    rows,specs,parents,helpers = {},{},{},{}
    for name,(_,first,_,hit,miss) in SITES.items():
        site,spec,stop = hot.original(raw,name)
        require(raw[first:first+9]==trial[first:first+9],"different first read")
        target = TARGETS[name]
        fde = extra[target]
        end = target+fde["address_range"]
        require(scans.covered(new,target,end),"helper not executable")
        helper = scans.instructions(trial,target,end)
        a,slot = frames[bisect_right(frames,(first,1<<64))-1]
        caller = cfi._parse_entry_at(slot-off)
        b = a+caller["address_range"]
        require(a==hot.PARENTS[name],"wrong parent")
        parents.setdefault((a,b),{})[first] = (spec,stop,hit,miss)
        rule = unwind._state(caller,first)
        require(all(unwind._state(fde,t)==rule for t in range(target,end)),"different frame",name)
        body,footer = interior(trial,helper,spec,name,kind)
        rows[name] = dict(old=countdown.proof(site,spec,hit,miss,"O"),
                          long=prior.long_step(raw,name,body,spec),layout=hot.layout(body,8),
                          finish=finish(footer,spec,name),head=hex(first),bytes=end-target,
                          lanes=8,arbitrary_cursor=False)
        specs[name],helpers[name] = spec,helper
    incoming = {}
    for desc,data,elf in (("O",raw,old),("D",trial,new)):
        code,protected = {},set()
        for (lo,hi),sites in parents.items():
            parent = scans.instructions(data,lo,hi)
            code.update({op.address:op for op in parent})
            for p,(_,stop,_,_) in sites.items():
                protected.update(i.address for i in parent if p<=i.address<stop)
                if desc=="O":
                    key = next(k for k,v in SITES.items() if v[1]==p)
                    _,rows[key]["caller"] = scans.entry(parent,sites,p)
            for _,a,b,_,_ in CHANGES.values():
                protected.update(i.address for i in parent if a<=i.address<b)
        if desc=="D":
            for body in helpers.values():
                code.update({op.address:op for op in body})
                protected.update(op.address for op in body)
        external = {(i.address,scans.immediate(i)) for i in code.values() if i.address not in protected
                    and i.mnemonic.startswith("j") and scans.immediate(i) in protected}
        require(external=={(0x1ca2bef,0x1ca2c37)},"unexpected jump",external)
        incoming[desc] = scans.direct(data,elf,code,protected,protected|{0x1ca2bef})
    return dict(original=ORIGINAL,base=angle_product.PRODUCT,candidate=build.digest(trial),
                kind=kind,sites=rows,relation=relation,algebra=algebra(),
                incoming=incoming,pages=page.pages(8)),specs


def premature(raw,trial,kind,name,spec):
    """Return one readable item too early. The next fault then sees the wrong carry."""
    target = TARGETS[name]
    body = list(rm.DIS.disasm(trial[target:target+380],target))
    branch = next(t for t in body if t.mnemonic=="jne" and scans.immediate(t)>t.address)
    n = 35 if kind=="D2" and name=="ship_b" else 34
    old,new,wrong = [serial_vectors.guest(b,SITES) for b in (raw,trial,trial)]
    dest = SITES[name][1]
    wrong.uc.mem_write(blocks.B+branch.address,b"\x0f\x85"+pack("<i",dest-branch.address-6))
    a,b,c = [hot.execute(g,name,spec,blocks.END-4*n,hot.OTHER*n,0,260) for g in (old,new,wrong)]
    require(a==b and a[:2]==c[:2] and a[0] is None and
            [r for r in a[2] if a[2][r]!=c[2][r]]==["eflags"] and
            a[2]["eflags"]^c[2]["eflags"]==1,"missing early retrial control",name)
    return dict(size=65,readable=n,flags=[hex(t[2]["eflags"]) for t in (a,c)])


def visits(trial,name,spec):
    g = serial_vectors.guest(trial,SITES)
    helper = TARGETS[name]
    seen = []
    hook = g.uc.hook_add(uc.UC_HOOK_CODE,lambda *args:seen.append(1),
                         begin=blocks.B+helper,end=blocks.B+helper)
    result = {}
    try:
        for n in (1,2,4,8,16,20,31,32,47,64,65,80,118,206,337):
            counts = []
            for i in (0,min(1,n-1),n-1,n):
                seen.clear()
                data = hot.OTHER*i+hot.MATCH*(n-i)
                pc,trace,regs = hot.execute(g,name,spec,blocks.HEAP+2048,data,0,4*n)
                require(pc==SITES[name][3 if i<n else 4] and regs[spec.cursor]==4*i and
                        len(trace)==min(n,i+1),"wrong exit",name,n,i)
                counts.append(len(seen))
            if n<=31:
                require(counts==[0,0,0,int(name=="combine")],"unexpected short transfer",name,n)
            result[n] = counts
    finally:
        g.uc.hook_del(hook)
    return result


def check(raw,m,trial,kind):
    row,specs = proof(raw,m,trial,kind)
    guests = [serial_vectors.guest(t,SITES) for t in (raw,trial)]
    for name,spec in specs.items():
        entry = row["sites"][name]
        entry["premature"] = premature(raw,trial,kind,name,spec)
        entry["guards"] = hot.test_guards(guests,name,spec,20)
        entry["low"] = hot.publish(guests,name,spec,8)
        entry["high"] = hot.publish(guests,name,spec,16)
        entry["visits"] = visits(trial,name,spec)
    row.update(ships=prior.ships(raw,trial),merge=hot.merge_calls(raw,trial))
    return row
