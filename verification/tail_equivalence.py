"""Check the paired-tail instruction paths against the untouched local ELF.

The ordinary event theorem quantifies over independent values for every
successful read, even intervening writes to the same address. It is not
an exception theorem. Captured synchronous faults are separate observations.
"""
from collections import Counter
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_OP_REG
from . import register_machine as rm,paired_tail as t
from .root_flow import require
from .register_machine import DIS,word,inv,conjunction,disjunction

CUTS={t.KEY:{0xa2b231:"grow",0xa2b2eb:"shift"},
      t.RECORD:{0xa2b3d3:"grow",0xa2b4b5:"shift"}}
ENDS={t.KEY:0xa2b3a9,t.RECORD:0xa2b555}


def decode(v,start):
    lo=t.LEAVES[start]
    old=v.stock[lo:ENDS[start]]
    ops=list(DIS.disasm(old,lo))
    require(sum(i.size for i in ops)==len(old),"invalid A boundaries")
    if v.role!="A":
        ops+=v.code(start)
    code={i.address:i for i in ops}
    require(len(code)==len(ops),"overlapping code")
    return code


def same(a,b):
    return "true" if a==b else f"(= {a} {b})"


class Path:
    def __init__(self,private,leaf):
        self.state=rm.State.entry()
        self.vector="xmm0"
        self.tests=()
        self.events=()
        self.addresses=()
        self.slots={k:k for k in t.SAVED} if private and leaf==t.RECORD else {}
        self.private=private
        self.trace=()
        self.flags=None
        self.leaf=leaf

    def fork(self,test):
        nxt=Path(self.private,self.leaf)
        nxt.__dict__.update(vars(self))
        nxt.state=self.state.copy()
        nxt.slots=self.slots.copy()
        nxt.tests+=test,
        return nxt

    def issue(self,a,mode,addr,width,value=None):
        # Use the same variable at the same successful read event, never the
        # value of another load from that address. Equality of the event type,
        # address, payload and alignment of the two streams is a proof goal.
        if mode=="read":
            index=len(self.events)
            value=f"input_{index}_{width}"
            decl=f"(declare-const {value} (_ BitVec {width}))"
            if decl not in a.defs:
                a.defs.append(decl)
        self.events+=(mode,width,addr,value),
        return value

    def private_slot(self,a,name,address,write=False):
        require(name in t.SAVED,"invalid private slot")
        self.addresses+=same(address,f"(bvsub rsp {word(8+8*t.SAVED.index(name))})"),
        if write:
            self.slots[name]=self.state.reg(name)
        require(name in self.slots,"uninitialized private slot")
        return self.slots[name]

    def execute(self,a,i):
        s=self.state
        op=i.mnemonic
        args=i.operands
        require(i.addr_size==8 and not any(i.prefix),"unsupported prefix",i.op_str)
        if op=="nop" and i.bytes==b"\x90":
            return
        name=lambda x:i.reg_name(x.reg)
        def address(x):
            m=x.mem
            require(x.type==X86_OP_MEM and not m.segment and m.base and
                    i.reg_name(m.base) in rm.GPRS,"unexpected address",hex(i.address))
            term=s.reg(i.reg_name(m.base))
            if m.index:
                require(i.reg_name(m.index) in rm.GPRS and m.scale in (1,2,4,8),"index")
                factor=s.reg(i.reg_name(m.index))
                term=f"(bvadd {term} (bvmul {word(m.scale)} {factor}))"
            return a.bind(f"(bvadd {term} {word(m.disp)})")
        def get(x,width):
            if x.type==X86_OP_IMM:
                return word(x.imm,width)
            require(width==x.size*8,"wrong width")
            if x.type==X86_OP_REG:
                return self.vector if name(x)=="xmm0" else s.reg(name(x))
            if self.private and op=="mov" and i.reg_name(x.mem.base)=="rsp":
                require(width==64 and name(args[0]) in ("rbp","r15"),"bad private restore")
                return self.private_slot(a,name(args[0]),address(x))
            return self.issue(a,"read",address(x),width)
        def put(x,val):
            if x.type==X86_OP_MEM:
                self.issue(a,"write",address(x),8*x.size,val)
            elif x.type==X86_OP_REG and name(x)=="xmm0":
                self.vector=a.bind(val,128)
            else:
                require(x.type==X86_OP_REG,"unknown destination")
                s.put(a,name(x),val)
        sp=s.reg("rsp")
        if op in ("push","pop","ret"):
            if op=="ret":
                require(not args,"ret adjustment")
                self.issue(a,"read",sp,64)
                s.put(a,"rsp",f"(bvadd {sp} {word(8)})")
                return
            require(len(args)==1 and args[0].type==X86_OP_REG and args[0].size==8 and
                    name(args[0])!="rsp","unexpected stack instruction")
            k=name(args[0])
            if op=="push":
                s.put(a,"rsp",f"(bvsub {sp} {word(8)})")
                if self.private and k in t.SAVED:
                    self.private_slot(a,k,s.reg("rsp"),True)
                else:
                    self.issue(a,"write",s.reg("rsp"),64,s.reg(k))
            else:
                value=self.private_slot(a,k,sp) if self.private else self.issue(a,"read",sp,64)
                s.put(a,k,value)
                s.put(a,"rsp",f"(bvadd {sp} {word(8)})")
            return
        require(len(args)==2,"instruction arity",op)
        dst,src=args
        w=dst.size*8
        if op=="lea":
            s.execute(a,i)
        elif op=="movsxd":
            require(w==64 and src.size==4,"wrong sign extension")
            put(dst,f"((_ sign_extend 32) {get(src,32)})")
        elif op in ("mov","movups"):
            require(w in ((128,) if op=="movups" else (32,64)),"unsupported move")
            put(dst,get(src,w))
        else:
            require(op in ("cmp","add","sub","shl") and w in (32,64)
                    and dst.type==X86_OP_REG,"unmodelled instruction",hex(i.address),op)
            if op=="shl":
                require(src.type==X86_OP_IMM and 0<src.imm<w,"unsupported shift")
            x,y=get(dst,w),get(src,w)
            # Only CMP -> JE/JNE is permitted. At every cut require identical
            # last flag-producing operation and operands, covering all bits.
            self.flags=(op,w,x,y)
            if op!="cmp":
                put(dst,f"(bv{op} {x} {y})")


def enumerate_paths(a,v,leaf,private):
    start=t.LEAVES[leaf] if v.role=="A" else leaf
    code=decode(v,leaf)
    pending=[(start,Path(private,leaf))]
    exits=[]
    while pending:
        pc,p=pending.pop()
        if pc in CUTS[leaf]:
            exits.append((CUTS[leaf][pc],p))
            continue
        require(pc in code and pc not in p.trace and len(p.trace)<80,"missing edge or cycle",hex(pc))
        p.trace+=pc,
        i=code[pc]
        fall=pc+i.size
        if i.mnemonic in ("je","jne","jmp"):
            require(i.operands[0].type==X86_OP_IMM and i.bytes[0] in (0x74,0x75,0xeb,0xe9,0x0f),
                    "indirect branch")
            dest=i.operands[0].imm
            if i.mnemonic=="jmp":
                pending.append((dest,p))
                continue
            require(p.flags and p.flags[0]=="cmp","unproven condition")
            test=same(*p.flags[2:])
            if i.mnemonic=="jne":
                test=inv(test)
            pending.extend(((dest,p.fork(test)),(fall,p.fork(inv(test)))))
        else:
            p.execute(a,i)
            if i.mnemonic=="ret":
                exits.append(("return",p))
            else:
                pending.append((fall,p))
    return exits


def compare(l,r):
    if len(l.events)!=len(r.events) or l.flags[:2]!=r.flags[:2] or l.slots.keys()!=r.slots.keys():
        return "false"
    parts=[*l.addresses,*r.addresses,same(l.vector,r.vector)]
    for key in rm.GPRS:
        parts.append(same(l.state.reg(key),r.state.reg(key)))
    for key in l.slots:
        parts.append(same(l.slots[key],r.slots[key]))
    for (m,n,x,v),(o,p,y,w) in zip(l.events,r.events,strict=True):
        if (m,n)!=(o,p):
            return "false"
        parts.extend((same(x,y),same(v,w)))
    require(l.flags[0] in ("cmp","add"),"unknown flag generator")
    parts.extend(same(x,y) for x,y in zip(l.flags[2:],r.flags[2:],strict=True))
    return conjunction(*parts)


def proof(stock,candidate,leaf):
    require(candidate.role in ("C","Q") and stock.role=="A","roles")
    with rm.Arena() as a:
        a.defs.append("(declare-const xmm0 (_ BitVec 128))")
        # Caller computed RDX=S+16 before CALL. On entry RSP=S-8.
        premise=same("rdx",f"(bvadd rsp {word(24)})") if leaf==t.RECORD else "true"
        old,new=(enumerate_paths(a,v,leaf,candidate.role=="Q") for v in (stock,candidate))
        require(Counter(k for k,_ in old)==Counter(["return","shift","grow"]),"stock cuts")
        cases=[]
        for label,l in old:
            offered=[r for k,r in new if k==label]
            guard=conjunction(*l.tests)
            a.check(label+"_live",conjunction(premise,guard),"sat")
            choices=disjunction(*(conjunction(*r.tests) for r in offered))
            a.check(label+"_decision",conjunction(premise,f"(xor {guard} {choices})"))
            for j,r in enumerate(offered):
                condition=conjunction(premise,guard,*r.tests)
                test=conjunction(condition,inv(compare(l,r)))
                a.check(f"{label}_{j}_post",test)
                # An extra RET through the original shift path is unreachable.
                branch="sat" if len(offered)==1 or not any(
                    q in (0xa2b2da,0xa2b48f) for q in r.trace) else "unsat"
                a.check(f"{label}_{j}_reachability",condition,branch)
                cases.append(dict(out=label,possible=branch=="sat",events=[len(l.events),len(r.events)],
                                  instructions=[len(l.trace),len(r.trace)]))
        require(set(k for k,_ in new)==set(k for k,_ in old),"unmatched cut")
        return dict(paths=cases,queries=a.answers)
