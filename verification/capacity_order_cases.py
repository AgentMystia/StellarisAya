"""Full-register and access-order differential tests from the original signed count."""
from collections import Counter
from random import Random
from struct import pack

import unicorn as uc
from . import capacity_order as cap, blocks, serial_vectors as vectors
from .root_flow import require


START = {"dd":(0x14e7aaa,"rcx"), "de":(0x14e7c47,"rdi"), "last":(0x14e7ed1,"rbx")}
EMPTY = {"dd":0x14e7af4, "de":cap.JOIN_DE, "last":0x14e7f66}
OWNER = blocks.HEAP+0x1000


def guest(raw, page, parts):
    g = vectors.guest(raw, {"dd":cap.build.SITES["cap_dd"]})
    g.uc.mem_write(blocks.B+cap.ORIGIN, page)
    if parts:
        g.uc.mem_map(blocks.B+cap.BASE,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
        for k, part in parts.items():
            g.uc.mem_write(blocks.B+cap.SITES[k].dest, part)
    g.uc.mem_protect(blocks.HEAP,blocks.END-blocks.HEAP,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    g.publish = None
    def insert(vm, kind, start, size, value, context):
        if g.publish and start == g.publish[0]:
            vm.mem_write(g.publish[1],g.publish[2])
    g.uc.hook_add(uc.UC_HOOK_MEM_READ, insert)
    return g


def observe(g, k, count, address, data, publish=None):
    site = cap.SITES[k]
    pc, owner = START[k]
    g.enter = blocks.B+pc
    g.exits = sorted({blocks.B+x for x in (site.hit, EMPTY[k], cap.JOIN_DE if k=="de" else site.miss)})
    g.uc.ctl_set_exits(g.exits)
    state = blocks.registers(Random(27144646+count))
    state.update({owner:OWNER, "eflags":0xed7})
    g.uc.mem_write(OWNER+0x3630, pack("<QII",address,0,count&0xffffffff))
    g.publish = None
    if publish:
        after, dst = publish
        g.publish = address+4*after, address+4*dst, pack("<I",site.key)
    stop, trace, _ = vectors.run(g, state, address, data)
    require(all(op in (uc.UC_MEM_READ,uc.UC_MEM_READ_UNMAPPED) for op,_,_ in trace), "unexpected write")
    return stop, trace, {name:g.uc.reg_read(r) for name,r in blocks.REG.items()}


def cases(raw, page, parts):
    ref, test = guest(raw,cap.page(raw,{}),{}), guest(raw,page,parts)
    totals = {}
    for name,s in cap.SITES.items():
        tally = Counter()
        def case(kind, n, address, data, expected, publish=None):
            x,y = (observe(g,name,n,address,data,publish) for g in (ref,test))
            require(x == y, name,kind,n,hex(address),x[0],y[0], [r for r in x[2] if x[2][r]!=y[2][r]])
            require(x[0] == expected and (expected or x[2]["rip"] == blocks.B+s.head), "wrong exit", name,n)
            tally[kind] += 1
            return x
        key = pack("<I",s.key)
        miss = cap.JOIN_DE if name=="de" else s.miss
        for n in (0,-1,-2147483648):
            case("empty",n,blocks.END,b"",EMPTY[name])
        for n in (1,2,7,8,15,16,17,30,31,32,33,63,64,65,97,108,127,128,210,240,277,337,1025):
            for i in range(-1,n) if n <= 33 else (-1,0,1,17,n//2,n-2,n-1):
                data = bytearray(n*4)
                if i >= 0:
                    data[4*i:4*i+4] = data[-4:] = key
                address = blocks.END-8192-4*(n//2)+(n%4)
                x = case("normal",n,address,bytes(data),s.hit if i>=0 else miss)
                logical = [a for _,a,_ in x[1][2:] if (a-address)%4 == 0]
                require(logical == [address+4*j for j in range(n if i<0 else i+1)], "read order")
        for i in (0,1,7,8,15,16,17,31,32,63,64,127,128,210,337,1025):
            n = 2147483647 if i%2 else i+17
            for extra in range(4):
                data = bytes(4*i+extra)
                case("fault",n,blocks.END-len(data),data,None)
                if i:
                    case("before_fault",n,blocks.END-len(data),bytes(4*i-4)+key+bytes(extra),s.hit)
        for i in (0,1,7,8,15,16,17,31,32,63,64,127,128,210,335):
            for dst in (i+1,336):
                x = case("publish",337,blocks.END-4096-203,bytes(4*337),s.hit,(i,dst))
                require(x[2][s.cur]==4*dst,"future read")
        totals[name] = tally
    return totals


def negatives(raw, page, parts, width):
    original = guest(raw,cap.page(raw,{}),{})
    result = {}
    for name,site in cap.SITES.items():
        ops = list(cap.DIS.disasm(parts[name],site.dest))
        second = [op for op in ops if op.mnemonic=="cmp" and "ptr [" in op.op_str][1]
        group = next(op for op in ops if op.mnemonic=="test")
        require(group.operands[1].imm==4096-4*width and second.disp_size==1,"control offsets")
        changed = bytearray(page)
        at = site.head+13+len(site.low)-cap.ORIGIN
        require(changed[at]==0x7f,"signed branch")
        changed[at] = 0x77
        def edit(where,mask):
            data = bytearray(parts[name])
            data[where-site.dest] ^= mask
            return parts|{name:bytes(data)}
        bad_edge = edit(group.address+group.imm_offset,2*width)
        bad_read = edit(second.address+second.disp_offset,4)
        triple = bytes(8)+pack("<I",site.key)+bytes(4*30)
        rows = result[name] = {}
        for label, body, segments, addr, data in (
                ("unsigned",bytes(changed),parts,blocks.END-4,bytes(4)),
                ("edge",page,bad_edge,blocks.END-4,bytes(4)),
                ("skip",page,bad_read,blocks.HEAP+256,triple)):
            trial = guest(raw,body,segments)
            x,y = [observe(g,name,33,addr,data) for g in (original,trial)]
            regs = [r for r in x[2] if x[2][r]!=y[2][r]]
            if label=="unsigned":
                require(x[0] is y[0] is None and x[1]==y[1] and regs==["eflags"], "missing flag witness")
            elif label=="edge":
                require(x[0] is y[0] is None and x[1]==y[1] and "rip" in regs, "missing edge witness")
            else:
                require(x[0]==site.hit and x[1]!=y[1], "missing address witness")
            rows[label] = dict(changed=regs,trace=x[1]!=y[1],pc=[hex(t[2]["rip"]-blocks.B) for t in (x,y)])
    return result
