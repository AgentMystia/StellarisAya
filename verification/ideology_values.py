"""Counterexamples to treating the ideology rows as unreachable before a clear.

The stopped access traces do not record source amounts. Keep the real
pre-clear observations separate from a controlled merge with native
registrations, policy literals and isolated string storage.
"""
from collections import Counter
import io
import struct

import unicorn as U
from unicorn import x86_const as X
from elftools.elf.elffile import ELFFile
from . import flag_observation as obs
from .flag_consumers import dis
from .append_alias import check
from .marker_visibility import Schedule, SITES, capture, word, sha


KEYS = ("ideological_push_mult","foreign_ideological_push_mult","ideological_resistance_mult")
TOKENS = (0x471A,0x471B,0x471D)
CATEGORIES = (0x50000,0x100,0x100)
START,END = 0xE9909B,0xE991D9
ALLOC,DELETE,READ_AMOUNT = 0x34A1410,0x34A1470,0x3553CB0
REGISTRY = 0x4AC4F28
STATIC_VT = 0x4561AF0
BODY_VT = 0x4561B28
LOOKUP = 0x8023E0
EMPIRE = 0x3834EFA


def i32(value):
    return struct.pack("<I",value)


def bindings(data):
    elf = ELFFile(io.BytesIO(data))
    refs = {STATIC_VT+0x10:0x118E730,BODY_VT+0x48:0x1457000}
    actual = [(p,k,v) for p,k,v in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
              if p in refs]
    check(sorted(actual)==sorted((p,8,v) for p,v in refs.items()),"static method binding")
    jump = next(dis.disasm(data[LOOKUP:LOOKUP+15],LOOKUP))
    rel = elf.get_section_by_name(".rela.plt")
    syms = elf.get_section(rel["sh_link"])
    check(jump.mnemonic=="jmp" and "rip +" in jump.op_str and
          [(r["r_info_type"],syms.get_symbol(r["r_info_sym"]).name)
           for r in rel.iter_relocations() if r["r_offset"]==LOOKUP+jump.size+jump.disp]
          ==[(7,"bcmp")],"native string comparison")
    check(data[EMPIRE:EMPIRE+12]==b"empire_size\0","static modifier name")
    # The early return holds for any multiplier and input masks when
    # this is the selected callback and both of these lengths are zero.
    for pc,ops in (
        (0x1457000,["cmp qword ptr [rdi + 0xd0], 0","sete cl","cmp dword ptr [rdi + 0x44], 0",
                    "sete al","and al, cl","ret"]),
        (0xA37CB2,["mov rax, qword ptr [rsi]","mov rdi, rsi","call qword ptr [rax + 0x48]",
                   "test al, al","jne 0xa37f5a","movsxd r15, dword ptr [rbx + 0x44]",
                   "test r15, r15","je 0xa37f5a"]),
        (0xA37F5A,["add rsp, 0x58","pop rbx","pop r12","pop r13","pop r14","pop r15",
                   "pop rbp","ret"])):
        check([(i.mnemonic+" "+i.op_str).rstrip()
               for i in dis.disasm(data[pc:pc+64],pc,count=len(ops))]==ops,"empty branch")


class Definitions(Schedule):
    """Execute the actual registration block, script row reader and merge."""
    def __init__(self,data):
        bindings(data)
        super().__init__(data)
        for pc in (ALLOC,DELETE,READ_AMOUNT):
            self.u.hook_add(U.UC_HOOK_CODE,self.external,begin=obs.BASE+pc,end=obs.BASE+pc)
        self.alloc = {}
        self.end = obs.ARENA+0x3000
        self.amount = None
        for rva in (REGISTRY,STATIC_VT):
            self.u.mem_map(obs.BASE+(rva&-4096),4096,U.UC_PROT_READ)
        self.u.mem_write(obs.BASE+STATIC_VT+16,obs.q(obs.BASE+0x118E730))
        self.u.mem_write(obs.BASE+BODY_VT+0x48,obs.q(obs.BASE+0x1457000))
        self.u.hook_add(U.UC_HOOK_CODE,self.visit,begin=obs.BASE+0x1457000,end=obs.BASE+0x1457000)

    def libc(self,u,pc,size,user):
        if pc!=obs.BASE+LOOKUP:
            return super().libc(u,pc,size,user)
        self.calls["bcmp"] += 1
        a,b,n = [u.reg_read(r) for r in obs.REGS[:3]]
        check(0<n<=64,"comparison length")
        u.reg_write(X.UC_X86_REG_RAX,int(u.mem_read(a,n)!=u.mem_read(b,n)))
        sp = u.reg_read(X.UC_X86_REG_RSP)
        u.reg_write(X.UC_X86_REG_RIP,int.from_bytes(u.mem_read(sp,8),"little"))
        u.reg_write(X.UC_X86_REG_RSP,sp+8)

    def external(self,u,pc,size,user):
        which = pc-obs.BASE
        a,b,c = [u.reg_read(r) for r in obs.REGS[:3]]
        ret = u.reg_read(X.UC_X86_REG_RSP)
        answer = 0
        if which==ALLOC:
            check(0<b<=4096 and self.end+b<=obs.ARENA+0x7000,"fixture allocation size")
            answer = self.end
            self.alloc[answer] = b
            self.end += (b+15)&~15
        elif which==DELETE:
            check(b and self.alloc.pop(b,None)==c,"fixture deallocation")
        else:
            check(a==obs.ARENA+0x1000 and self.amount is not None,"unexpected amount read")
            u.mem_write(b,struct.pack("<q",self.amount))
            self.amount = None
            answer = 1
        u.reg_write(X.UC_X86_REG_RAX,answer)
        u.reg_write(X.UC_X86_REG_RIP,int.from_bytes(u.mem_read(ret,8),"little"))
        u.reg_write(X.UC_X86_REG_RSP,ret+8)

    def register(self):
        u = self.u
        u.context_restore(self.initial_context)
        u.mem_write(obs.ARENA,bytes(0x40000))
        u.mem_write(obs.ARENA+0x1300,obs.q(obs.ARENA+0x1500))
        u.mem_write(obs.TLS,obs.q(obs.TLS))
        u.mem_write(obs.TLS-0x80,b'\x01')
        u.mem_write(obs.TLS-0xd0,obs.q(obs.ARENA+0x2000,8))
        self.alloc = {}
        self.end = obs.ARENA+0x3000
        # In the recorded launches these rows already fit in the vector
        # when the three adjacent registration calls occur.
        u.mem_write(obs.BASE+obs.TABLE,obs.q(obs.ARRAY,607+(607<<32)))
        for index in obs.ROWS:
            for offset in (0,48,96):
                p = obs.ARRAY+index*176+offset
                u.mem_write(p+0x10,obs.q(p+0x20))
        sp = obs.STACK-0x178
        u.reg_write(X.UC_X86_REG_RSP,sp)
        u.reg_write(X.UC_X86_REG_R13,sp+0x58)
        self.accesses.clear()
        u.emu_start(obs.BASE+START,obs.BASE+END,count=20000)
        check(u.reg_read(X.UC_X86_REG_RIP)==obs.BASE+END and
              u.reg_read(X.UC_X86_REG_RSP)==sp,"registration continuation")
        stored = [(v.pc,v.address,v.written) for v in self.accesses if v.written is not None]
        check(stored==[(0xEA2F94,word(index),i32(7)) for index in obs.ROWS],"birth flags")
        rows = []
        for index,key,token,cat in zip(obs.ROWS,KEYS,TOKENS,CATEGORIES,strict=True):
            p = obs.ARRAY+index*176
            ptr,n = struct.unpack("<QQ",u.mem_read(p+16,16))
            expected = ("MOD_"+key.upper()).encode()
            check(self.alloc.get(ptr)==n+1 and n==len(expected) and
                  u.mem_read(ptr,n+1)==expected+b'\0',"wrong localization key")
            fields = struct.unpack("<IIIIqI",u.mem_read(p+144,28))
            check(fields[:2]==(token,index) and fields[3:]==(cat,0,7),"definition fields")
            rows.append(dict(index=index,key=key,token=hex(token),category=hex(cat)))
        return rows

    def read_one(self,index,value,key_out,row_out):
        u = self.u
        self.amount = value
        self.accesses.clear()
        result = self.invoke(0xA25A50,obs.SOURCE,obs.ARENA+0x1000,TOKENS[index-597])
        check(result&255==1 and self.amount is None,"policy row reader")
        check([(v.pc,v.address,v.before,v.written) for v in self.accesses if v.written is not None]
              ==[(0xA25BEF,word(index),i32(7),i32(obs.INITIAL))],"policy registration flag")
        check(u.mem_read(key_out,4)==i32(index) and
              u.mem_read(row_out,12)==struct.pack("<qI",value,index),"policy insertion")

    def reader(self,index,value,destination):
        u = self.u
        for obj,k,r in ((obs.SOURCE,obs.KEY,obs.ROW),(obs.RESULT,obs.KEY_OUT,obs.ROW_OUT)):
            u.mem_write(obj,obs.q(obs.BASE+obs.VT))
            u.mem_write(obj+0x10,obs.q(k,1))
            u.mem_write(obj+0x38,obs.q(r,1))
            u.mem_write(obj+0xAC,i32(0xffffffff if obj==obs.SOURCE else destination))
        self.read_one(index,value,obs.KEY,obs.ROW)
        u.mem_write(obs.OPTIONS+0x10,obs.q(100000))
        u.mem_write(obs.OPTIONS+0x30,obs.q(obs.OPTIONS+0x40,0))

    def rendered(self,index):
        self.accesses.clear()
        u = self.u
        check(self.invoke(obs.RELOCS[obs.VT+0x50],obs.OUTPUT,obs.RESULT,obs.OPTIONS)==obs.OUTPUT,
              "format did not return")
        p,n = struct.unpack("<QQ",u.mem_read(obs.OUTPUT+16,16))
        check(self.accesses[0].pc==0xA25DC7 and self.accesses[0].address==word(index) and
              not any(event.written is not None for event in self.accesses),"format reader")
        check((p==obs.OUTPUT+32 and n<16 or n<self.alloc.get(p,0))
              and u.mem_read(p+n,1)==b'\0',"output extent")
        return bytes(u.mem_read(p,n))

    def pair(self,index,value,scale,release):
        u = self.u
        self.register()
        for other in obs.ROWS:
            if other!=index:
                self.reader(other,value,0xffffffff)
        self.reader(index,value,0xffffffff)
        check(all(u.mem_read(word(i),4)==i32(obs.INITIAL) for i in obs.ROWS),"registration state")
        # A mask of one only sufficed for the synthetic category-one
        # fixture. The real definitions require their respective bits.
        self.accesses.clear()
        self.invoke(0xa37c90,obs.RESULT,obs.SOURCE,0,scale,1,0)
        check(not self.paths and not self.accesses and u.mem_read(obs.RESULT+0x44,4)==i32(0),
              "category-one mask did not reject actual category")
        self.accesses.clear()
        args = (obs.RESULT,obs.SOURCE,0,scale,0xffffffff,0)
        for reg,val in zip(obs.REGS,args,strict=True):
            u.reg_write(reg,val)
        u.reg_write(X.UC_X86_REG_RSP,obs.STACK)
        u.mem_write(obs.STACK,obs.q(obs.RETURN))
        self.stop = obs.BASE+SITES[scale][1]
        u.emu_start(obs.BASE+0xA37C90,obs.RETURN,count=10000)
        check(u.reg_read(X.UC_X86_REG_RIP)==self.stop and self.paths==[SITES[scale][0]],
              "missing marker")
        self.stop = None
        pending = capture(u,self.accesses)
        check(len(pending)==int(not release) and self.accesses[0].address==word(index) and
              self.accesses[0].before==i32(obs.INITIAL) and
              all(e.before==e.written for e in pending),"unmarked or different row")
        check(u.mem_read(obs.ROW_OUT,12)==struct.pack("<qI",value*(scale//100000),index),
              "actual merged payload")
        for other in obs.ROWS:
            check(u.mem_read(word(other),4)==i32(obs.INITIAL),"marker result")
        snapshot = bytes(u.mem_read(obs.ARENA,0x40000))
        alloc,cursor,context = dict(self.alloc),self.end,u.context_save()

        def finish(clear,late=False,repeat=None):
            u.mem_write(obs.ARENA,snapshot)
            u.context_restore(context)
            self.alloc,self.end = alloc.copy(),cursor
            if late:
                for event in pending:
                    event.replay(u,private=True)
            if clear:
                self.clear()
                check(u.mem_read(word(index),4)==i32(0x20000103),"effective clear")
            if repeat=="before":
                self.clear()
            if late:
                for event in pending:
                    event.replay(u)
            if repeat=="after":
                self.clear()
            self.accesses.clear()
            u.emu_start(u.reg_read(X.UC_X86_REG_RIP),obs.RETURN,count=10000)
            check(u.reg_read(X.UC_X86_REG_RIP)==obs.RETURN and
                  u.reg_read(X.UC_X86_REG_RSP)==obs.STACK+8 and not self.accesses,"merge tail")
            return self.rendered(index)
        check(not finish(False),"hidden modifier was visible")
        visible = finish(True)
        target = ("MOD_"+KEYS[index-597].upper()+": \x11G+"+str(value*(scale//100000)//1000)+"%\x11!").encode()
        check(visible==target,"wrong visible output")
        late = finish(True,True)
        check(late==(visible if release else b''),"deferred same-value publication")
        before = finish(True,True,"before")
        after = finish(True,True,"after")
        check(before==late and after==visible,"wrong last-publication behavior")
        return dict(visible_sha256=sha(visible),late_visible=bool(late),writes=len(pending),
                    repeat_before_visible=bool(before),repeat_after_sha256=sha(after))

    def worker(self,extra,size):
        """Replay native binding and the worker's first use of that slot.

        The synthetic named object has the empty fixed-array layout or,
        as a negative control, an injected resistance row. No assertion
        that the latter is a possible runtime mutation of the default file.
        """
        self.register()
        u = self.u
        registry,table,country = (obs.ARENA+k for k in (0x8200,0x8A00,0xA000))
        static = obs.SOURCE-0x78
        # Start inside the constructor after the database header. Poison
        # both row lengths and the auxiliary count before it runs.
        for off in (0x1c,0x44,0xd0):
            u.mem_write(obs.SOURCE+off,i32(0xbad))
        u.reg_write(X.UC_X86_REG_RBX,static)
        u.emu_start(obs.BASE+0x118B455,obs.BASE+0x118B5CB,count=200)
        check(u.reg_read(X.UC_X86_REG_RIP)==obs.BASE+0x118B5CB and
              u.mem_read(static,8)==obs.q(obs.BASE+STATIC_VT) and
              u.mem_read(obs.SOURCE,8)==obs.q(obs.BASE+BODY_VT) and
              all(u.mem_read(obs.SOURCE+off,4)==i32(0) for off in (0x1c,0x44,0xd0)),
              "static modifier initial state")
        if extra:
            self.read_one(599,5000,obs.SOURCE+0x20,obs.SOURCE+0x48)
        u.mem_write(static+0x20,obs.q(obs.BASE+EMPIRE,11))
        u.mem_write(table,obs.q(static))
        u.mem_write(registry+0x40,obs.q(table,1+(1<<32)))
        u.mem_write(obs.BASE+REGISTRY,obs.q(registry))
        u.mem_write(country+0x3410,i32(size))
        u.reg_write(X.UC_X86_REG_RSP,obs.STACK-0x178)
        u.reg_write(X.UC_X86_REG_RBX,registry)
        u.emu_start(obs.BASE+0x118D420,obs.BASE+0x118D433,count=1000)
        check(u.reg_read(X.UC_X86_REG_RIP)==obs.BASE+0x118D433 and
              u.mem_read(registry+0x78,8)==obs.q(static),"named slot binding")
        self.accesses.clear()
        self.paths.clear()
        sp = obs.STACK
        u.reg_write(X.UC_X86_REG_RSP,sp)
        u.reg_write(X.UC_X86_REG_RDI,country)
        u.emu_start(obs.BASE+0x14C75B0,obs.BASE+0x14C76AF,count=500)
        args = [u.reg_read(r) for r in obs.REGS]
        dest = sp-8-0x180
        check(args==[dest,obs.SOURCE,sp-8-0x80,size*100000,0xffffffff,0] and
              u.mem_read(dest+0xac,4)==i32(0xffffffff),"worker mask or adjusted source")
        # On the synthetic extra row stop before the retention callback.
        # In the empty case require return all the way to the caller.
        end = 0xA37F16 if extra else 0x14C76B4
        u.emu_start(obs.BASE+0x14C76AF,obs.BASE+end,count=10000)
        check(u.reg_read(X.UC_X86_REG_RIP)==obs.BASE+end,"worker continuation")
        expected = [0x1457000]+([SITES[size*100000][0]] if extra else [])
        check(self.paths==expected and bool(self.accesses)==extra and
              all(e.address==word(599) for e in self.accesses),"worker merge effects")
        return list(map(hex,self.paths))
