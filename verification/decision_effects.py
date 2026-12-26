"""A scope roll sets a global flag which gates the next global draw.

Run the real hidden event path, including option eligibility, the changed
global-flag search, weight arithmetic, and the flag effects. Model and
compare the writes, including the deliberately stale bytes after erase.
"""
import json
from pathlib import Path
import sys

import unicorn as U
from unicorn import x86_const as X

if __package__:
    from . import random_contract as rng,random_event_fixture as sim
    from . import decision_effects_paths as paths
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import random_contract as rng
    import random_event_fixture as sim
    import decision_effects_paths as paths

check = sim.check
MASK = sim.MASK
KEY,DATE,LIMIT = 0x234,43800000+2200*8640,24
WIDTH = (2,4,4)
BASELINE = rng.oracle.EVENTS[1][:2]
# The recorded next-i31 zero from tests/rng/vectors/rng_draws.txt. Start
# one word earlier so the *option* call gets the zero, not the seed call.
ZERO_CHOICE = 1554016237,1587985055
# Another recorded word, 1642368599, leaves remainder 99.
HIGH_CHOICE = 2147483646,2350948537


def i31(counter,stream):
    return sim.word(counter,stream)&0x7fffffff


def initial(n=8,at=None):
    return [(KEY if j==at else 100+j,DATE-50+j,1000+j) for j in range(n)]


class Chain(sim.Events):
    def __init__(self,image):
        self.preserve = False
        super().__init__(image)
        self.game = self.get(sim.BASE+0x4ACF698)
        self.table = self.game+0x290
        self.write(self.game+0xc0,sim.pack(DATE))
        self.arrays = [self.alloc(LIMIT*w) for w in WIDTH]
        self.leaf = self.alloc(0x280)
        self.write(self.leaf,sim.q(sim.BASE+paths.HAS))
        self.write(self.leaf+0x210,sim.pack(KEY))
        group = self.get(self.get(self.options[0]+0x160+0x78))
        self.write(self.get(group+0x78)+8,sim.q(self.leaf))
        # Keep the original random parents. Only change the concrete
        # effect in their child lists. All dispatch slots are relocated.
        for label,vt in ((11,paths.SET),(12,paths.REMOVE)):
            obj, = (o for o,k in self.effects.items() if k==label)
            self.write(obj,sim.q(sim.BASE+vt))
            self.write(obj+0xb8,sim.pack(KEY))
        self.saved = self.cursor
        entry = paths.flag_entry(image)
        self.group = None
        self.group_kind = "vector"
        if entry:
            if paths.decode(image,entry).op_str in ("rcx, 8", "rcx, 9"):
                # Observe the first load of each eight-key group. The SIMD
                # probe and the final scalar recompare are not group visits.
                loads = {("cmp", "word ptr [rdx + rax*2], bx"): "serial_group",
                         ("movdqu", "xmm1, xmmword ptr [rdx + rax*2]"): "simd_group"}
                self.group, self.group_kind = next(
                    (i.address, loads[i.mnemonic, i.op_str])
                    for i in rng.DIS.disasm(image[entry:entry+96],entry)
                    if (i.mnemonic, i.op_str) in loads)
            else:
                self.group = entry + 0x13
            self.watch(self.group,self.record)
        for pc in (0x28B8CB0,0x28B8FF0,0x2D7F290,0x2D7F2FF,0x2D7F307,0x2D7F2F0,
                   0x16B3B23,0x16B40AF,0x16B4455):
            self.watch(pc,self.record)
        for begin,size in [(self.table,0x50)]+[(p,w*LIMIT) for p,w in zip(self.arrays,WIDTH)]:
            self.hooks.append(self.uc.hook_add(U.UC_HOOK_MEM_WRITE,self.changed,
                                               begin=begin,end=begin+size-1))

    def write(self,address,data):
        if self.preserve and address in (sim.GLOBAL,sim.MIRROR-4):
            check(bytes(self.uc.mem_read(address,len(data)))==data,"reseed between calls")
            return
        super().write(address,data)

    def record(self,u,ip,size,unused):
        pc = ip-sim.BASE
        if pc in (0x2D7F2F0,self.group):
            self.visits["search" if pc==0x2D7F2F0 else self.group_kind] += 1
        elif pc==0x16B3B23:
            self.log.append(("total",u.reg_read(X.UC_X86_REG_RCX),
                             self.get(u.reg_read(X.UC_X86_REG_RAX))))
        elif pc==0x16B40AF:
            self.log.append(("fallback",))
        elif pc==0x16B4455:
            self.log.append(("choice",u.reg_read(X.UC_X86_REG_R12D),
                             u.reg_read(X.UC_X86_REG_R14D),u.reg_read(X.UC_X86_REG_R15D)))
        elif pc in (0x2D7F2FF,0x2D7F307):
            self.log.append(("index",u.reg_read(X.UC_X86_REG_EAX) if pc==0x2D7F307 else -1))
        else:
            kind = {0x28B8CB0:"set",0x28B8FF0:"remove",0x2D7F290:"has"}[pc]
            self.log.append((kind,self.get(self.table+0x1c,4)))

    def changed(self,u,kind,address,width,value,unused):
        pc = u.reg_read(X.UC_X86_REG_RIP)-sim.BASE
        for j,(p,w) in enumerate(zip(self.arrays,WIDTH)):
            if address==self.table+0x1c+24*j:
                check(width==4,"length store")
                self.log.append(("store",j,"size",value,hex(pc)))
                return
            if p<=address<p+LIMIT*w:
                check(width==w and (address-p)%w==0,"flag element width")
                self.log.append(("store",j,(address-p)//w,value&((1<<(8*w))-1),hex(pc)))
                return
        raise ValueError("unexpected flag write",hex(pc),hex(address))

    def seed_rows(self,rows):
        check(len(rows)<LIMIT,"no growth in this fixture")
        for j,(p,w) in enumerate(zip(self.arrays,WIDTH)):
            self.write(self.table+0x10+j*24,sim.q(p)+sim.pack(LIMIT,len(rows)))
            raw = b"".join(row[j].to_bytes(w,"little") for row in rows)
            self.write(p,raw+bytes([0x5a])*(LIMIT*w-len(raw)))

    def snapshot(self):
        n = self.get(self.table+0x1c,4)
        check(n<=LIMIT,"flag length")
        for j,p in enumerate(self.arrays):
            desc = self.table+0x10+j*24
            check(self.get(desc)==p and self.state(desc+8)==(LIMIT,n),"parallel vectors")
        return [tuple(self.get(p+w*i,w) for p,w in zip(self.arrays,WIDTH)) for i in range(n)]

    def one(self,start,put,erase,weights=(100000,),carry=False,*,eligible=True):
        before = self.snapshot()
        check(0<len(weights)<=4 and min(weights)>=0 and sum(weights)==100000,"fixture weights")
        vector = (*start,len(weights),0,0,0,0,*weights,*([0]*(4-len(weights))),put,erase,0)
        self.preserve = carry
        result,log,visits = self.event_run(vector)
        self.preserve = False
        prediction = decide(before,start,put,erase,weights,eligible=eligible)
        final = self.snapshot()
        check(final==prediction["final"],"live flag rows",final,prediction["final"])
        def rows(kind):
            return [row[1:] for row in log if row[0]==kind]
        check([r[:3] for r in rows("store")]==prediction["writes"],"flag write order",rows("store"))
        check([v for v, in rows("index")]==prediction["indices"],"flag search",rows("index"))
        check(rows("choice")==prediction["choices"],"inclusive choice",rows("choice"))
        check(rows("total")==[(prediction["total"],0)],"eligible weight")
        check(len(rows("fallback"))==int(prediction["fallback"]),"retry branch")
        check([r[0] for r in rows("return")]==prediction["lines"],"global call order")
        check(rows("compare")==prediction["comparisons"],"scope decisions",rows("compare"))
        check(result[:7]==prediction["result"],"selection or state",result[:7],prediction["result"])
        check(len(rows("set"))==int(prediction["set"]) and
              len(rows("remove"))==int(prediction["remove"]),"flag effect count")
        summary = dict(before=len(before),after=len(final),set=prediction["set"],
                       weights=weights,fallback=prediction["fallback"],
                       remove=prediction["remove"],indices=prediction["indices"],
                       present=any(r[0]==KEY for r in final),global_lines=prediction["lines"],
                       seed=result[0],choice_word=result[1],selected=result[2],
                       counter=result[3],scope=result[5],next_i31=result[6],
                       rolls=prediction["comparisons"],choices=prediction["choices"],
                       writes=rows("store"))
        return summary,log,visits


def decide(before,start,put,erase,weights,*,eligible=True):
    """Independent transition on three aligned columns and two streams."""
    rows,writes,comparisons,choices = list(before),[],[],[]
    counter,stream = start
    seed = i31(counter,stream)
    local = sim.word(seed,0x5ea6ba9f)

    def roll(label,threshold):
        nonlocal local
        r = i31(local,0)%100
        local = (local+1)&MASK
        comparisons.append((label,r,threshold,int(r<threshold)))
        return r<threshold

    def find():
        return next((i for i,row in enumerate(rows) if row[0]==KEY),-1)

    added = roll(1,put)
    if added:
        pos = find()
        n = len(rows)
        replacement = KEY,DATE,MASK
        if pos<0:
            rows.append(replacement)
            for j,x in enumerate(replacement):
                writes.extend([(j,n,x),(j,"size",n+1)])
        else:
            rows[pos] = replacement
            writes.extend([(1,pos,DATE),(2,pos,MASK)])
    # A preceding condition may short-circuit the flag query on both
    # passes. An earlier flag SET is still visible to the next event.
    hit = find() if eligible else -1
    check(len(weights)==1 or hit>=0,"multiple-option fixture requires all options")
    indices = [hit] if hit>=0 else [-1,-1]
    if not eligible:
        indices = []
    fallback = hit<0
    draw,selected,removed = -1,-1,False
    lines = [6838]
    if hit>=0:
        lines.append(1135)
        draw = i31((counter+1)&MASK,stream)
        bound = 0
        for index,weight in enumerate(weights):
            bound += weight//1000
            choices.append((index,draw%100,bound))
            if draw%100<=bound:
                selected = index
                break
        else:
            fallback = True
            indices.append(hit)
            selected = 0
        if roll(2+selected,erase):
            if selected==0:
                removed = True
                rows[hit] = rows[-1]
                last = rows.pop()
                for j,x in enumerate(last):
                    writes.extend([(j,hit,x),(j,"size",len(rows))])
            else:
                roll(12+selected,0)
    roll(6,0)
    counter = (counter+len(lines))&MASK
    result = seed,draw,selected,counter,counter,local,i31(counter,stream)
    return dict(set=added,remove=removed,writes=writes,final=rows,indices=indices,
                total=100000 if hit>=0 else 0,lines=lines,comparisons=comparisons,fallback=fallback,
                choices=choices,result=result)


def execute(g):
    events,logs,counts = {},{},{}
    def run(name,put,erase,weights=(100000,),start=BASELINE,rows=None,carry=False):
        if not carry:
            g.seed_rows(initial() if rows is None else rows)
        events[name],logs[name],counts[name] = g.one(start,put,erase,weights,carry)

    run("miss",17,4)
    for name,threshold in (("kept",3),("removed",4)):
        run(name,18,threshold)
        run(name+"_next",0,0,start=(events[name]["counter"],BASELINE[1]),carry=True)
    run("choice_equal",18,4,(42000,58000))
    run("choice_below",18,4,(41000,59000))
    run("zero_equal",100,100,(0,100000),start=ZERO_CHOICE)
    run("rounding_gap",100,100,(1999,1999,96002),start=HIGH_CHOICE)
    run("replace_swap",18,4,rows=initial(17,10))
    run("empty",18,4,rows=[])
    run("wrap",100,100,start=(MASK,BASELINE[1]))
    check(events["kept"]["scope"]==events["removed"]["scope"] and
          events["kept"]["counter"]==events["removed"]["counter"] and
          events["kept_next"]["counter"]==events["removed_next"]["counter"]+1 and
          events["kept_next"]["choice_word"]==events["removed_next"]["next_i31"],
          "cross-event dependence")
    return (events,logs,dict(g.imports)),counts


def verify(stock,v9,candidate):
    roles = dict(stock=stock,v9=v9,candidate=candidate)
    hashes = {k:rng.digest(v) for k,v in roles.items()}
    check(hashes["stock"]==rng.patch.SHA and hashes["v9"]==rng.V9,"reference images")
    visits = {}
    for name,image in roles.items():
        with Chain(image) as guest:
            modified = name!="stock"
            rng.core(stock,image)
            rng.logic(image,guest,modified)
            rng.chance(image)
            structure = paths.verify(image,guest,modified,stock)
            evidence,counts = execute(guest)
            visits[name] = {k:counts[k] for k in ("miss","removed","replace_swap")}
            check(counts["removed"]["search"]==(1 if modified else 9) and
                  counts["replace_swap"].get(guest.group_kind,0)==(2 if modified else 0),
                  "actual flag branches",name,counts)
            if not modified:
                reference,original = evidence,structure
            else:
                check(structure==original and evidence==reference,"decision trace",name)
    events,logs,imports = reference
    result = dict(sha256=hashes,structure=original,visits=visits,events=events,
                  complete_trace=logs["removed"],imports=imports,
                  assumptions=["valid stable literal flag table with matching counts and spare capacity",
                               "normal zero-mask paths, private stack, no concurrent observers",
                               "synthetic hidden event, modeled imports and diagnostics",
                               "two successive event invocations, no intervening game ticks"])
    return json.loads(json.dumps(result))


if __name__=="__main__":
    patch = rng.patch
    result = verify(patch.ORIGINAL.read_bytes(),(patch.OUT/"candidates/v9/stellaris").read_bytes(),
                    (patch.OUT/"candidates/v10ordered/stellaris").read_bytes())
    output = patch.OUT/"decision-effects.json"
    output.write_text(json.dumps(result,indent=2)+"\n")
    print(output,result["sha256"]["candidate"])
