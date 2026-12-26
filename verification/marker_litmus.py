"""Finite FIFO store-buffer litmus for the two marker instructions.

This is an abstract execution model. It makes no claim that a given
interleaving occurs in hardware or on a reachable game path. The two
auxiliary words and the remote fence are explicit synthetic inputs.
"""
from collections import deque
from dataclasses import dataclass, replace
import json

BIT = 1 << 29
WORD = 0xffffffff
LOW = 0xff
FLAGS, X, Y = range(3)


def updated(values, at, value):
    return values[:at] + (value,) + values[at+1:]


def merge(old, mask, value):
    return (old & ~mask) | (value & mask)


@dataclass(frozen=True)
class State:
    memory: tuple
    next_pc: tuple = (0,0)
    pending: tuple = ((),())
    reads: tuple = (None,None)

    def load(self, cpu, address):
        value = self.memory[address]
        for dest,mask,bits in self.pending[cpu]:
            if dest==address:
                value = merge(value,mask,bits)
        return value

    def publish(self, cpu):
        head,*rest = self.pending[cpu]
        dest,mask,bits = head
        value = merge(self.memory[dest],mask,bits)
        return replace(self,memory=updated(self.memory,dest,value),
                       pending=updated(self.pending,cpu,tuple(rest)))

    def step(self, cpu, instruction):
        op,addr,mask,data = instruction
        pc = self.next_pc[cpu]+1
        pending = self.pending
        reads = self.reads
        if op=="fence":
            if pending[cpu]:
                return None
        elif op=="load":
            reads = updated(reads,cpu,self.load(cpu,addr))
        elif op=="test":
            if self.load(cpu,addr) & data:
                pc += 1  # Skip the OR only on a hit.
        elif op in ("or","store"):
            value = data
            if op=="or":
                value |= self.load(cpu,addr)
            entry = (addr,mask,value & mask)
            pending = updated(pending,cpu,pending[cpu]+(entry,))
        else:
            raise ValueError(op)
        return replace(self,next_pc=updated(self.next_pc,cpu,pc),pending=pending,reads=reads)


def programs(skip, competing_byte, fence):
    a = [("store",X,WORD,1)]
    if skip:
        a.append(("test",FLAGS,WORD,BIT))
    a.extend([("or",FLAGS,WORD,BIT),("load",Y,WORD,0)])
    b = [("store",Y,WORD,1)]
    # With competing_byte=False the other writer sets just the same
    # marker. With True it performs the low-byte OR at 0xe24a21.
    b.append(("or",FLAGS,LOW,64) if competing_byte else ("or",FLAGS,WORD,BIT))
    if fence:
        b.append(("fence",0,0,0))
    b.append(("load",X,WORD,0))
    return a,b


def outcomes(initial, skip, competing_byte=False, fence=True, *, buffered=True):
    """Enumerate program steps and FIFO drains until both queues are empty."""
    code = programs(skip,competing_byte,fence)
    stop = tuple(map(len,code))
    start = State((initial,0,0))
    work = deque([start])
    traces = {start:()}
    result = {}
    while work:
        s = work.popleft()
        def enqueue(child, description):
            if child not in traces:
                traces[child] = traces[s]+(description,)
                work.append(child)
        if s.next_pc==stop and not any(s.pending):
            result.setdefault((*s.reads,s.memory[FLAGS]),traces[s])
            continue
        for cpu,thread in enumerate(code):
            label = "AB"[cpu]
            if buffered and s.pending[cpu]:
                address = s.pending[cpu][0][0]
                enqueue(s.publish(cpu),label+" publish "+("flags","x","y")[address])
            if s.next_pc[cpu]==stop[cpu]:
                continue
            op = thread[s.next_pc[cpu]]
            following = s.step(cpu,op)
            if following is None:
                continue
            if not buffered and following.pending[cpu]:
                following = following.publish(cpu)
            enqueue(following,label+" "+op[0])
    if not result:
        raise ValueError("no complete schedule")
    return result


def study():
    cases = []
    for initial in (0,BIT):
        for other in (False,True):
            for fence in (False,True):
                for buffered in (False,True):
                    ref,test = [outcomes(initial,skip,other,fence,buffered=buffered)
                                for skip in (False,True)]
                    def differences(a,b):
                        return [dict(read_y=y,read_x=x,flags=hex(m),trace=list(a[y,x,m]))
                                for y,x,m in sorted(a.keys()-b.keys())]
                    cases.append(dict(initial=hex(initial),competing_byte=other,fence=fence,
                                      buffered=buffered,common=len(ref.keys()&test.keys()),
                                      original_only=differences(ref,test),
                                      release_only=differences(test,ref)))
    return cases


if __name__=="__main__":
    print(json.dumps(study(),indent=2))
