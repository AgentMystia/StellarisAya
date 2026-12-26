"""Lift the finite logical-tree proof to NOT, NOR and NAND using real branch topology.

No script result is used as an oracle. Each extended event is paired with a
simpler original event by a Boolean identity. Check all non-structural effects
in order, including every draw and the two attempts on rejection.
"""
import json
from pathlib import Path
import sys

if __package__:
    from . import random_contract as rc, ordered_delta as od
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import random_contract as rc
    import ordered_delta as od

sim,check,expect = rc.sim,rc.check,rc.expect
NOT,NOR,NAND = 0x4730C50,0x4730D70,0x4730E90
TABLES = {
    "not":(NOT,0x2D75E10,0x2D809E0,219,NOT),
    "nor":(NOR,0x2D75FD0,0x2D80A20,37,0x471EB28),
    "nand":(NAND,0x2D766B0,0x2D80A60,110,NAND),
}


def negations(data):
    # NOT and NOR both mean "no successful child" here. Their complete
    # encodings match, with internal relative branches and virtual calls.
    p = TABLES["not"][1]
    end = expect(data,p,"push r15","push r14","push r12","push rbx","push rax",
                 "mov r15d, dword ptr [rdi + 0x84]","test r15d, r15d","jle 0x2d75e3f",
                 "mov r14, rsi","mov r12, rdi","mov rax, qword ptr [rdi + 0x78]",
                 "mov rdi, qword ptr [rax]","mov rax, qword ptr [rdi]",
                 "call qword ptr [rax + 0x10]","test al, al","je 0x2d75e43",
                 "xor eax, eax","jmp 0x2d75e78","mov al, 1","jmp 0x2d75e78",
                 "mov ecx, 1","nop dword ptr [rax + rax]","mov rbx, rcx","cmp r15, rcx",
                 "je 0x2d75e72","mov rax, qword ptr [r12 + 0x78]",
                 "mov rdi, qword ptr [rax + rbx*8]","mov rax, qword ptr [rdi]",
                 "mov rsi, r14","call qword ptr [rax + 0x10]","lea rcx, [rbx + 1]",
                 "test al, al","je 0x2d75e50","cmp rbx, r15","setae al","add rsp, 8",
                 "pop rbx","pop r12","pop r14","pop r15","ret")
    nor = TABLES["nor"][1]
    check(data[p:end]==data[nor:nor+end-p],"NOR body differs")
    # NAND is OR with just the two per-child stop tests complemented.
    # Use the original OR, as the compiled candidate redirects its child calls.
    return end-p


def nand(stock, image):
    p = TABLES["nand"][1]
    expect(stock,0x2D753ED,"jne 0x2d7542c")
    expect(stock,0x2D75420,"je 0x2d75400")
    expect(image,p+0x2D,"je 0x2d7671c")
    expect(image,p+0x60,"jne 0x2d766f0")
    size = expect(stock,0x2D75437,"ret")-0x2D753C0
    changed = [(i,x,y) for i,(x,y) in enumerate(
        zip(stock[0x2D753C0:0x2D753C0+size],image[p:p+size],strict=True)) if x!=y]
    check(changed==[(0x2D,0x75,0x74),(0x60,0x74,0x75)],"NAND body differs")
    return size


def routes(stock,data,modified):
    with sim.Guest(data) as g:
        # This also checks the wrapper, zero-mask scope branch, AND/OR loops
        # and the full-key comparison on each redirected route.
        rc.logic(data,g,modified)
        result = {}
        for name,(vt,body,getter,slot,stored) in TABLES.items():
            for off,pc in ((0x10,0x1248F30),(0x20,body),(0x78,getter),(0xC0,0x1249A50)):
                check(g.get(sim.BASE+vt+off)==sim.BASE+pc,"different method",name,off)
            expect(data,getter,"xor eax, eax","ret")
            delta = vt-0x44E9A10
            check(0<=delta<=0x2dc528 and (delta*0xf75df30d&sim.MASK)>>24==slot,
                  "bucket",name)
            if modified:
                check(g.get(sim.BASE+rc.trigger_table(data)+slot*4,4)==stored-0x44E9A10,
                      "stored offset",name)
            size = nand(stock,data) if vt==NAND else negations(data)
            result[name] = dict(vtable=hex(vt),method=hex(body),verified_bytes=size,
                                index=slot,optimized_bucket_owner=hex(stored),
                                shortcut_in_candidate=vt==stored)
        return result

class Extended(sim.Events):
    def __init__(self,data):
        super().__init__(data)
        self.extra = set()
        def node(vt,name,*children):
            self.extra.add(name)
            ptr = self.node(vt,name)
            self.vector(ptr+0x78,children)
            return ptr

        first,x,last,tail = self.leaves[0]
        # T = NOT(), U = NOR(), F = NAND(). Reuse the same three objects
        # at multiple depths. x remains the only adjustable input.
        t,u,f = node(NOT,"T"),node(NOR,"U"),node(NAND,"F")
        inv = node(NOT,"inv",x)
        same = node(NOT,"same",f,inv,f)
        flip = node(NAND,"flip",t,same,u)
        outer = node(NOR,"outer",f,flip,f)
        group = self.get(self.get(self.options[0]+0x160+0x78))
        check(self.nodes[group]=="or0","unexpected parent")
        self.vector(group+0x78,[first,outer,last])
        self.saved = self.cursor
        for _,body,_,_,_ in TABLES.values():
            self.watch(body,self.at_gate)
        # Count calls which truly reach the zero-mask validator on the
        # colliding class, independently of the result of its evaluation.
        self.watch(0x1249A50,self.at_check)

    def at_gate(self,u,ip,size,user):
        ptr = u.reg_read(sim.ARG[0])
        self.log.append(("predicate",self.nodes[ptr],None))

    def at_check(self,u,ip,size,user):
        ptr = u.reg_read(sim.ARG[0])
        if self.get(ptr)==sim.BASE+NOR:
            self.collisions.append(self.nodes[ptr])

    def sample(self,vector):
        self.collisions = []
        result,log,visits = self.event_run(vector)
        simple = tuple(r for r in log if r[0]!="predicate" or r[1] not in self.extra)
        order = [r[1] for r in log if r[0]=="predicate"]
        return result,simple,log,order,list(self.collisions)


def verify(stock,v9,candidate, *, v11=False):
    images = [stock,v9,candidate]
    hashes = [od.digest(image) for image in images]
    check(hashes==[od.blocks.patch.SHA,od.V9,od.candidate_hash(v11)],"unrecognized images")
    classes = routes(stock,stock,False)
    vectors = {name:v for name,v,_ in rc.event_cases() if name in ("equal","above","blocked")}
    check(len(vectors)==3,"missing chance case")
    with sim.Events(stock) as g:
        simple = {key:g.event_run(v)[:2] for key,v in vectors.items()}
    rows,full = {},{}
    for i,image in enumerate(images):
        if i:
            check(routes(stock,image,True)==classes,"dispatch discrepancy")
        with Extended(image) as g:
            for name,v in vectors.items():
                result,projected,log,order,collisions = g.sample(v)
                check((result,projected)==simple[name],"event projection",name)
                check(full.setdefault(name,log)==log,"changed internal observations",name)
                prefix = ["trigger0","or0","first0","outer","F","flip","T","same","F","inv","second0"]
                blocked = name=="blocked"
                wanted = 2*(prefix+["last0"]) if blocked else prefix+["F","U","F","tail0","allow0"]
                check(order==wanted,"short circuit",name,order)
                check(collisions==(["outer"]*2 if blocked else ["outer","U"]),
                      "unobserved NOR validation",name,collisions)
                summary = rc.check_event(v,result,projected)
                rows[name] = dict(predicates=order,colliding_validations=collisions,event=summary)
    check(rows["equal"]["event"]["counter"]==rows["blocked"]["event"]["counter"]+1,
          "no global counter control")
    return dict(images=hashes,operators=classes,cases=rows,
                scope="Finite ordinary logical evaluation with profile off, stable dispatch and "
                      "private adequate stack. The identity control uses pure children. "
                      "No removal or duplication of a stateful predicate is justified.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(p).read_bytes() for p in sys.argv[1:])),indent=2))
