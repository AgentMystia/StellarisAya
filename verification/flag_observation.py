"""Determine whether a difference in bit 2 can reach modifier text.

The fixture calls the real merge and virtual text wrapper on a synthetic
one-row modifier. Two identical calls to the wrapper bracket the native
three-row clear. There is no concurrent execution and no injected stale
write. These are conditional observations, not a reproduction of a race.
"""
from collections import Counter
import io
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_REG_RIP
from elftools.elf.elffile import ELFFile
import unicorn as U
from unicorn import x86_const as X

from patcher import build as patch
from .append_alias import check
TABLE = 0x47C7538

BASE = 0x10000000
ARENA = 0x20000000
SOURCE,RESULT,OPTIONS = ARENA+0x200,ARENA+0x900,ARENA+0x300
KEY,ROW = ARENA+0x400,ARENA+0x500
KEY_OUT,ROW_OUT = ARENA+0xA00,ARENA+0xB00
OUTPUT = ARENA+0x100
ARRAY = ARENA+0x10000
TLS,STACK,RETURN = ARENA+0x3C000,ARENA+0x40000-8,ARENA+0x800
VT = 0x45425F0
REGS = (X.UC_X86_REG_RDI,X.UC_X86_REG_RSI,X.UC_X86_REG_RDX,X.UC_X86_REG_RCX,
        X.UC_X86_REG_R8,X.UC_X86_REG_R9)
RELOCS = {0x44F7B58:0xA4B9E0,0x44F7BB8:0xA4BBD0,0x452E180:0xB23C40,
          0x452F360:0xB77D30,0x452F368:0xB77E90,0x458BB30:0xA68EB0,
          VT+0x48:0xA25C40,VT+0x50:0xE9F530,VT+0xA8:0xE9FAB0}
IMPORTS = {0x8002B0:'memset',0x8016F0:'strlen',0x801EB0:'memcpy',
           0x8021A0:'memchr',0x802270:'strchr'}
INITIAL = 0x20000107
ROWS = (597,598,599)


def q(*values):
    return struct.pack('<'+'Q'*len(values),*values)


def checks(data,elf):
    dis = Cs(CS_ARCH_X86,CS_MODE_64)
    dis.detail = True
    plt = elf.get_section_by_name('.rela.plt')
    sym = elf.get_section(plt['sh_link'])
    slots = {r['r_offset']:sym.get_symbol(r['r_info_sym']).name for r in plt.iter_relocations()
             if r['r_info_type']==7}
    for pc,name in IMPORTS.items():
        ins = next(dis.disasm(data[pc:pc+15],pc))
        check(ins.mnemonic=='jmp' and ins.operands[0].mem.base==X86_REG_RIP and
              slots.get(pc+ins.size+ins.operands[0].mem.disp)==name, ('import',name))
    refs = [(p,k,t) for p,k,t in struct.iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data())
            if p in RELOCS]
    check(sorted(refs)==sorted((p,8,t) for p,t in RELOCS.items()),'relocated virtual methods')
    code = [(i.mnemonic,i.op_str) for i in dis.disasm(data[0xA25DA9:0xA25DD3],0xA25DA9)]
    check(code==[('mov','rcx, qword ptr [rdx + 0x38]'),('mov','rax, r14'),('shl','rax, 4'),
                 ('movsxd','rdx, dword ptr [rcx + rax + 8]'),
                 ('mov',f'rbx, qword ptr [rip + {TABLE-0xA25DC0:#x}]'),
                 ('imul','r15, rdx, 0xb0'),('mov','eax, dword ptr [rbx + r15 + 0xa8]'),
                 ('test','al, 4'),('jne','0xa25d90')], 'bit 2 control flow')


class Formatter:
    def __init__(self,data):
        elf = ELFFile(io.BytesIO(data))
        checks(data,elf)
        self.u = u = U.Uc(U.UC_ARCH_X86,U.UC_MODE_64)
        for segment in elf.iter_segments():
            if segment['p_type']!='PT_LOAD' or segment['p_flags'] not in (4,5):
                continue
            start,size = segment['p_vaddr'],segment['p_filesz']
            if start==0 or start==patch.unwind.META:
                continue
            mode = U.UC_PROT_READ | (U.UC_PROT_EXEC if segment['p_flags']==5 else 0)
            u.mem_map(BASE+start,(size+4095)&-4096,mode)
            u.mem_write(BASE+start,segment.data())
        # Read-only vtables, null game/context globals and an empty
        # localization database. No task, script, or world objects.
        for page in {addr & -4096 for addr in (*RELOCS,TABLE,0x4AC32C8,0x4ACF698,0x551D960)}:
            u.mem_map(BASE+page,4096,U.UC_PROT_READ)
        for slot,dest in RELOCS.items():
            u.mem_write(BASE+slot,q(BASE+dest))
        u.mem_map(ARENA,0x40000)
        u.mem_write(BASE+TABLE,q(ARRAY,600+(600<<32)))
        u.mem_write(BASE+0x551D960,q(ARENA+0x1300))
        u.reg_write(X.UC_X86_REG_FS_BASE,TLS)
        self.calls = Counter()
        self.flags = []
        self.paths = []
        u.hook_add(U.UC_HOOK_CODE,self.libc,begin=BASE+0x800000,end=BASE+0x802B00)
        u.hook_add(U.UC_HOOK_MEM_READ | U.UC_HOOK_MEM_WRITE,self.touch,
                   begin=ARRAY+176*597+168,end=ARRAY+176*599+171)
        for addr in (0xA37D66,0xA380F9,0xE9FAB0,0xA25C50,0x3508370,0x3507F30,0x11EDDA0):
            u.hook_add(U.UC_HOOK_CODE,self.visit,begin=BASE+addr,end=BASE+addr)

    def visit(self,u,pc,size,user):
        self.paths.append(pc-BASE)

    def touch(self,u,op,addr,size,value,user):
        index,off = divmod(addr-ARRAY,176)
        if off<172 and off+size>168:
            self.flags.append((index,off,size,op==U.UC_MEM_WRITE,
                               (value & ((1<<(8*size))-1)) if op==U.UC_MEM_WRITE else None))

    def libc(self,u,pc,size,user):
        name = IMPORTS[pc-BASE]
        self.calls[name] += 1
        a,b,c = (u.reg_read(r) for r in REGS[:3])
        sp = u.reg_read(X.UC_X86_REG_RSP)
        ret, = struct.unpack('<Q',u.mem_read(sp,8))
        out = a
        if name in ('strlen','strchr'):
            length = 0
            while u.mem_read(a+length,1)[0]:
                length += 1
                check(length<=256,'unbounded string')
            if name=='strlen':
                out = length
            else:
                pos = bytes(u.mem_read(a,length+1)).find(bytes([b & 255]))
                out = a+pos if pos>=0 else 0
        else:
            check(c<=4096,'oversize libc call')
            if name=='memchr':
                pos = bytes(u.mem_read(a,c)).find(bytes([b & 255]))
                out = a+pos if pos>=0 else 0
            elif name=='memcpy':
                check(a+c<=b or b+c<=a,'overlapping memcpy')
                if c:
                    u.mem_write(a,bytes(u.mem_read(b,c)))
            elif name=='memset':
                u.mem_write(a,bytes([b & 255])*c)
            else:
                raise ValueError(name)
        u.reg_write(X.UC_X86_REG_RAX,out)
        u.reg_write(X.UC_X86_REG_RSP,sp+8)
        u.reg_write(X.UC_X86_REG_RIP,ret)

    def invoke(self,pc,*args):
        u = self.u
        self.flags.clear()
        self.paths.clear()
        for reg,value in zip(REGS,(*args,*([0]*(6-len(args)))),strict=True):
            u.reg_write(reg,value)
        u.mem_write(STACK-0x3000,bytes(0x3000))
        u.mem_write(STACK,q(RETURN))
        u.reg_write(X.UC_X86_REG_RSP,STACK)
        u.emu_start(BASE+pc,RETURN,count=100000)
        check(u.reg_read(X.UC_X86_REG_RIP)==RETURN and u.reg_read(X.UC_X86_REG_RSP)==STACK+8,
              'did not return normally')
        return u.reg_read(X.UC_X86_REG_RAX)

    def text(self,index,visible):
        u = self.u
        u.mem_write(OUTPUT,b'\xCC'*48)
        check(self.invoke(RELOCS[VT+0x50],OUTPUT,RESULT,OPTIONS)==OUTPUT,'string return')
        ptr,n = struct.unpack('<QQ',u.mem_read(OUTPUT+0x10,16))
        check(ptr==OUTPUT+0x20 and n<16 and u.mem_read(ptr+n,1)==b'\0','invalid output')
        check(self.paths==[0xE9FAB0,0xA25C50]+([0x3508370,0x3507F30] if visible else [])+
              [0x11EDDA0], 'unexpected text call sequence')
        check(self.flags and self.flags[0]==(index,168,4,False,None) and
              all(i==index and not write for i,_,_,write,_ in self.flags),'unexpected flag accesses')
        check(u.mem_read(TLS-0xC4,4)==bytes(4),'unbalanced localization stack')
        return bytes(u.mem_read(ptr,n))

    def compare(self,index,value,scale,release):
        u = self.u
        u.mem_write(ARENA,bytes(0x40000))
        u.mem_write(ARENA+0x1300,q(ARENA+0x1500))
        u.mem_write(TLS,q(TLS))
        u.mem_write(TLS-0x80,b'\x01')
        u.mem_write(TLS-0xD0,q(ARENA+0x2000,8))
        for key in ROWS:
            row = ARRAY+key*176
            u.mem_write(row+0x10,q(row+0x20,1))
            u.mem_write(row+0x20,b'A\0')
            u.mem_write(row+0x9C,struct.pack('<I',1))
            u.mem_write(row+0xA8,struct.pack('<I',INITIAL))
        for obj,k,r,n in ((SOURCE,KEY,ROW,1),(RESULT,KEY_OUT,ROW_OUT,0)):
            u.mem_write(obj,q(BASE+VT))
            u.mem_write(obj+0x10,q(k,1+(n<<32)))
            u.mem_write(obj+0x38,q(r,1+(n<<32)))
            u.mem_write(obj+0xAC,struct.pack('<I',1))
        u.mem_write(KEY,struct.pack('<I',index))
        u.mem_write(ROW,struct.pack('<qII',value,index,0))
        u.mem_write(OPTIONS+0x10,q(100000))
        u.mem_write(OPTIONS+0x30,q(OPTIONS+0x40,0))
        self.invoke(0xA37C90,RESULT,SOURCE,0,scale,1,0)
        expected = value*(scale//100000)
        check(self.paths==[0xA37D66 if scale==100000 else 0xA380F9],'wrong marker')
        writes = [] if release else [(index,168,4,True,INITIAL)]
        check(self.flags==[(index,168,4,False,None)]+writes,'unexpected marker operation')
        check(u.mem_read(KEY_OUT,4)==struct.pack('<I',index) and
              u.mem_read(ROW_OUT,16)==struct.pack('<qII',expected,index,0) and
              u.mem_read(RESULT+0x1C,4)==u.mem_read(RESULT+0x44,4)==struct.pack('<I',1),
              'wrong merged record')
        # Rewind the entire writable arena and CPU context between queries.
        # This excludes residue from the first lookup (including TLS) as
        # well as incidental differences in the caller's stack or flags.
        snapshot = bytes(u.mem_read(ARENA,0x40000))
        context = u.context_save()
        before = self.text(index,False)
        u.mem_write(ARENA,snapshot)
        u.context_restore(context)
        self.invoke(0xD4D450)
        check([event for event in self.flags if event[3]]==
              [(597,168,4,True,INITIAL & ~4),(598,168,1,True,3),(599,168,1,True,3)],
              'wrong clear operation')
        expected_memory = bytearray(snapshot)
        for key in ROWS:
            expected_memory[ARRAY-ARENA+key*176+168] &= ~4
        # The scratch stack and return address are initialized by invoke.
        check(u.mem_read(ARENA,STACK-0x3000-ARENA)==expected_memory[:STACK-0x3000-ARENA],
              'unexpected clear side effect')
        u.context_restore(context)
        after = self.text(index,value!=0)
        want = {0:b'',100000:b'A: \x11G+100%\x11!',200000:b'A: \x11G+200%\x11!',
                -100000:b'A: \x11R-100%\x11!',-200000:b'A: \x11R-200%\x11!'}
        check(before==b'' and after==want[expected],'formatter difference')
        return dict(row=index,value=value,scale=scale,before=before.hex(),after=after.hex())


def verify(stock,product):
    report = {}
    for name,data in (('stock',stock),('v9',product)):
        machine = Formatter(data)
        cases = [machine.compare(index,value,scale,name=='v9') for index in ROWS
                 for scale in (100000,200000) for value in (100000,-100000,0)]
        report[name] = dict(imports=dict(machine.calls),cases=cases)
        del machine,data
    check(report['stock']==report['v9'],'different observations on the same flags')
    return dict(initial=hex(INITIAL),cleared=hex(INITIAL & ~4),
                scope='Synthetic category 1, modifier A, empty localization, no game context. '
                      'Each executable independently merges then formats before and after a serial '
                      'three-row clear. No timing, race, real save, or screen rendering claim.',
                per_image=report['stock'])
