"""Conditional cross-function witness, using actual writes from both ELFs.

Pause the merge at its first common continuation. A separate context runs
the native clear with the marker store either already published or still
private. Resume the merge, then ask the native formatter for its result.
Only visibility of the observed marker write is modeled. This does not
demonstrate that either schedule occurs in a running game or on hardware.
"""
from dataclasses import dataclass
import struct

import unicorn as U
from unicorn import x86_const as X
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_AC_WRITE
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM

import hashlib
from . import flag_observation as obs
from .append_alias import check


def sha(data):
    return hashlib.sha256(data).hexdigest()

SITES = {100000:(0xA37D66,0xA37D71),200000:(0xA380F9,0xA381AD)}
CLEAR = 0xD4D450
CLEAR_SP = obs.ARENA+0x8000-8
GUARDS = ('already_clear','existing_key','first_mark')
DIS = Cs(CS_ARCH_X86,CS_MODE_64)
DIS.detail = True


def word(index):
    return obs.ARRAY+index*176+168


def number(data):
    return int.from_bytes(data,'little')


def marker_mask(raw,pc):
    ins = next(DIS.disasm(raw[pc:pc+15],pc))
    dest,source = ins.operands
    check(ins.mnemonic=='or' and dest.type==X86_OP_MEM and dest.size==4
          and source.type==X86_OP_IMM and source.imm.bit_count()==1,'native marker mask')
    return source.imm


@dataclass(frozen=True)
class Access:
    pc: int
    address: int
    before: bytes
    written: bytes | None

    def replay(self,u,*,private=False):
        check(self.written is not None,'read cannot be published')
        u.mem_write(self.address,self.before if private else self.written)

    def report(self):
        return dict(pc=hex(self.pc),width=len(self.before),read=hex(number(self.before)),
                    write=None if self.written is None else hex(number(self.written)))


def capture(u,accesses):
    """Keep every actual store, even if a memory diff would be empty."""
    pending = []
    for i,event in enumerate(accesses):
        raw = bytes(u.mem_read(obs.BASE+event.pc,15))
        ins = next(DIS.disasm(raw,event.pc))
        op = ins.operands[0]
        check(ins.mnemonic in ('or','test') and op.type==X86_OP_MEM
              and len(event.before)==op.size==4,'unexpected marker instruction')
        if event.written is not None:
            check(i>0 and op.access & CS_AC_WRITE and
                  accesses[i-1]==Access(event.pc,event.address,event.before,None) and
                  bytes(u.mem_read(event.address,op.size))==event.written,
                  'store without matching read and committed bytes')
            pending.append(event)
        elif op.access & CS_AC_WRITE:
            check(i+1<len(accesses) and accesses[i+1].written is not None,
                  'unrecorded marker write')
    check(len(pending)<=1,'multiple marker writes')
    return pending


class Schedule(obs.Formatter):
    def __init__(self,data,*,prefix=0):
        self.prefix = prefix
        self.accesses = []
        self.stop = None
        super().__init__(data)
        self.initial_context = self.u.context_save()
        for _,pc in SITES.values():
            self.u.hook_add(U.UC_HOOK_CODE,self.pause,begin=obs.BASE+pc,end=obs.BASE+pc)

    def pause(self,u,pc,size,user):
        if pc==self.stop:
            u.emu_stop()

    def touch(self,u,op,addr,size,value,user):
        super().touch(u,op,addr,size,value,user)
        if addr not in map(word,obs.ROWS):
            return
        pc = u.reg_read(X.UC_X86_REG_RIP)-obs.BASE
        before = bytes(u.mem_read(addr,size))
        written = None
        if op==U.UC_MEM_WRITE:
            written = (value & ((1<<(8*size))-1)).to_bytes(size,'little')
        self.accesses.append(Access(pc,addr,before,written))

    def clear(self):
        # The clear helper has no arguments. Give it its own stack and
        # preserve the interrupted merge's machine context separately.
        u = self.u
        self.accesses.clear()
        context = u.context_save()
        u.mem_write(CLEAR_SP,obs.q(obs.RETURN))
        expected = u.mem_read(obs.ARENA,0x40000)
        u.reg_write(X.UC_X86_REG_RSP,CLEAR_SP)
        u.emu_start(obs.BASE+CLEAR,obs.RETURN,count=100)
        check(u.reg_read(X.UC_X86_REG_RIP)==obs.RETURN and
              u.reg_read(X.UC_X86_REG_RSP)==CLEAR_SP+8,'clear did not return')
        u.context_restore(context)
        stores = [v for v in self.accesses if v.written is not None]
        check([(v.pc,v.address,len(v.written)) for v in stores]==
              [(0xD4D457,word(597),4),(0xD4D45E,word(598),1),(0xD4D465,word(599),1)],
              'clear destination')
        for event in stores:
            start = event.address-obs.ARENA
            end = start+len(event.written)
            check(expected[start:end]==event.before,'clear input bytes')
            expected[start:end] = event.written
        check(u.mem_read(obs.ARENA,0x40000)==expected,'clear affected other bytes')
        return stores

    def prepare(self,index,scale,mode,mask):
        u = self.u
        u.context_restore(self.initial_context)
        u.mem_write(obs.ARENA,bytes(0x40000))
        u.mem_write(obs.ARENA+0x1300,obs.q(obs.ARENA+0x1500))
        u.mem_write(obs.TLS,obs.q(obs.TLS))
        u.mem_write(obs.TLS-0x80,b'\x01')
        u.mem_write(obs.TLS-0xD0,obs.q(obs.ARENA+0x2000,8))
        # Only the first-mark control changes the initial use marker. Derive
        # its mask from the original instruction, never from expected output.
        initial = obs.INITIAL & ~mask if mode=='first_mark' else obs.INITIAL
        row = word(index)-168
        u.mem_write(row+0x10,obs.q(row+0x20,1))
        u.mem_write(row+0x20,b'A\0')
        u.mem_write(row+0x9C,struct.pack('<I',1))
        for key in obs.ROWS:
            u.mem_write(word(key),struct.pack('<I',initial))
        u.mem_write(obs.OPTIONS+0x10,obs.q(100000))
        u.mem_write(obs.OPTIONS+0x30,obs.q(obs.OPTIONS+0x40,0))
        for obj,k,r,count in ((obs.SOURCE,obs.KEY,obs.ROW,1),
                              (obs.RESULT,obs.KEY_OUT,obs.ROW_OUT,int(mode=='existing_key'))):
            prefix = self.prefix if obj == obs.RESULT else 0
            descriptor = (1 + prefix) + ((prefix + count) << 32)
            u.mem_write(obj,obs.q(obs.BASE+obs.VT))
            u.mem_write(obj+0x10,obs.q(k,descriptor))
            u.mem_write(obj+0x38,obs.q(r,descriptor))
            u.mem_write(obj+0xAC,struct.pack('<I',1))
            # Hidden, nonmatching rows make the merge search nontrivial
            # while keeping the text observation about a single key.
            for j in range(prefix):
                u.mem_write(k+4*j,struct.pack('<I',j))
                u.mem_write(r+16*j,struct.pack('<qII',100000,j,0))
                u.mem_write(word(j),struct.pack('<I',obs.INITIAL))
            if count:
                u.mem_write(k+4*prefix,struct.pack('<I',index))
                u.mem_write(r+16*prefix,struct.pack('<qII',100000 if obj==obs.SOURCE else 0,index,0))
        if mode=='already_clear':
            self.clear()
        self.accesses.clear()
        self.paths.clear()
        self.flags.clear()
        for reg,value in zip(obs.REGS,(obs.RESULT,obs.SOURCE,0,scale,1,0),strict=True):
            u.reg_write(reg,value)
        u.reg_write(X.UC_X86_REG_RSP,obs.STACK)
        u.mem_write(obs.STACK,obs.q(obs.RETURN))
        site,cut = SITES[scale]
        self.stop = obs.BASE+cut
        u.emu_start(obs.BASE+0xA37C90,obs.RETURN,count=10000)
        check(u.reg_read(X.UC_X86_REG_RIP)==self.stop,'missing marker continuation')
        self.stop = None
        check(all(a.address==word(index) for a in self.accesses),'misdirected marker')
        if mode=='existing_key':
            check(not self.paths and not self.accesses,'existing key unexpectedly marked')
        else:
            check(self.paths==[site] and self.accesses,'marker was not observed')
        return capture(u,self.accesses)

    def finish(self,index,scale,pending,late):
        u = self.u
        if late:
            # Undo just the private write before the other context runs.
            # No late store is invented for a marker that only read memory.
            for event in reversed(pending):
                event.replay(u,private=True)
        clear = self.clear()[index-obs.ROWS[0]]
        after_clear = bytes(u.mem_read(word(index),4))
        if late:
            for event in pending:
                event.replay(u)
        self.accesses.clear()
        u.emu_start(u.reg_read(X.UC_X86_REG_RIP),obs.RETURN,count=10000)
        check(u.reg_read(X.UC_X86_REG_RIP)==obs.RETURN and
              u.reg_read(X.UC_X86_REG_RSP)==obs.STACK+8 and not self.accesses,
              'merge tail changed the flags')
        check(u.mem_read(obs.ROW_OUT+16*self.prefix,16)==struct.pack('<qII',scale,index,0) and
              u.mem_read(obs.KEY_OUT+4*self.prefix,4)==struct.pack('<I',index),'different modifier input')
        for offset in (0x1c,0x44):
            check(number(u.mem_read(obs.RESULT+offset,4))==self.prefix+1,'wrong output length')
        # Include the merged object, both backing arrays, the other flags,
        # the auxiliary stack and the TLS fixture. Exclude only the target
        # word and scratch space used by the main call stack.
        memory = u.mem_read(obs.ARENA,obs.STACK-0x3000-obs.ARENA)
        offset = word(index)-obs.ARENA
        observed = memory[offset:offset+4]
        other = sha(memory[:offset]+memory[offset+4:])
        # Record what the actual consumer reads, without predicting the
        # expected text or the branch from the flag beforehand.
        check(self.invoke(obs.RELOCS[obs.VT+0x50],obs.OUTPUT,obs.RESULT,obs.OPTIONS)==obs.OUTPUT,
              'string return')
        ptr,length = struct.unpack('<QQ',u.mem_read(obs.OUTPUT+0x10,16))
        check(ptr==obs.OUTPUT+0x20 and length<16 and u.mem_read(ptr+length,1)==b'\0','string bounds')
        check(self.paths[:2]==[0xE9FAB0,0xA25C50] and self.paths[-1]==0x11EDDA0,
              'missing outer text wrapper')
        reader = self.accesses[0]
        check(reader.pc==0xA25DC7 and reader.address==word(index) and len(reader.before)==4
              and reader.before==observed and all(e.written is None for e in self.accesses),
              'wrong text consumer')
        return dict(clear=clear.report(),after_clear=hex(number(after_clear)),
                    observed=hex(number(reader.before)),text=bytes(u.mem_read(ptr,length)).hex()),other

    def pair(self,index,scale,mode,mask):
        pending = self.prepare(index,scale,mode,mask)
        trace = [e.report() for e in self.accesses]
        snapshot = bytes(self.u.mem_read(obs.ARENA,0x40000))
        context = self.u.context_save()
        early,other = self.finish(index,scale,pending,False)
        self.u.mem_write(obs.ARENA,snapshot)
        self.u.context_restore(context)
        late,after = self.finish(index,scale,pending,True)
        check(other==after,'other memory depends on schedule')
        return dict(marker=trace,early=early,late=late,other_sha256=other)


def validate(stock,v9,mode):
    check(stock['other_sha256']==v9['other_sha256'],'different non-target bytes')
    check(stock['early']==v9['early'],'disagreement before delayed publication')
    for case in (stock,v9):
        check(case['early']['after_clear']==case['early']['observed'],'early publication')
        writes = [op for op in case['marker'] if op['write'] is not None]
        expected = writes[-1]['write'] if writes else case['late']['after_clear']
        check(case['late']['observed']==expected,'wrong late publication')
        if mode=='existing_key':
            check(not case['marker'],'no-marker control')
        elif mode=='first_mark':
            check(len(writes)==1 and writes[0]['write']!=writes[0]['read'],'missing initial write')
        elif writes:
            check(writes[0]['write']==writes[0]['read'],'not a same-value write')
    if mode=='pending':
        check(stock['late']['after_clear']==v9['late']['after_clear'] and
              stock['late']['observed']!=v9['late']['observed'] and
              stock['late']['text']!=v9['late']['text'],'no visible witness')
    else:
        check(stock['late']==v9['late'],'unexpected difference in control')
        if mode!='first_mark':
            check(stock['late']==stock['early'],'control depends on schedule')


def verify(stock,product):
    masks = {}
    results = {}
    for name,data in (('stock',stock),('v9',product)):
        if name=='stock':
            masks = {scale:marker_mask(data,pc) for scale,(pc,_) in SITES.items()}
        machine = Schedule(data)
        for scale in SITES:
            for index in obs.ROWS:
                for mode in ('pending',*GUARDS):
                    pair = machine.pair(index,scale,mode,masks[scale])
                    key = scale,index,mode
                    if name=='stock':
                        results[key] = dict(row=index,scale=scale,mode=mode,stock=pair)
                    else:
                        validate(results[key]['stock'],pair,mode)
                        results[key]['v9'] = pair
        del machine,data
    return dict(scope='Visibility model only. Pending stores are captured from the actual merge. '
                      'The clear has its own stack and runs before or after publication. '
                      'The synthetic one-row input and serial CPU contexts do not demonstrate '
                      'that an overlapping schedule occurs in gameplay or on hardware.',
                input=hex(obs.INITIAL),cases=list(results.values()))
