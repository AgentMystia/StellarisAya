"""Does the sign exhaust the 32-bit query? Only decoded paths on local data."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import x86_const as R

from .change_scope import require, sha
from .fixed_parent import frame, unwind, DIS
from .fixed_predicates import Solver, extract
from .stock_closure import identities, canonical

RANGES = {0x194c650:0x194c8fb, 0x1769e80:0x1769eac, 0x1769ae0:0x1769d4b,
          0x14fb170:0x14fb2a4, 0xdb7a60:0xdb7a96, 0x13c1980:0x13c1a33}
LINK = {0x194c66d:'test edx, edx', 0x194c66f:'jle 0x194c687', 0x194c677:'call 0x1769e80',
        0x1769e84:'mov dword ptr [rsp], edx', 0x1769e9d:'call 0x1769ae0',
        0x1769c32:'mov eax, dword ptr [rsp + 0x80]', 0x1769cba:'mov eax, dword ptr [rsp + 0x80]',
        0x1769c68:'call 0x14fb170', 0x1769c6d:'cmp eax, dword ptr [rsp + 0x80]',
        0x1769c78:'jl 0x1769b70', 0x14fb1ff:'jmp 0x13c1980', 0x14fb29f:'jmp 0xdb7a60',
        0xdb7a86:'cmovl eax, edi', 0x13c1a2e:'mov eax, dword ptr [rsi + 8]'}
CONTROL = {'unsigned':(0x194c66f,'7e','76'), 'treat_equal_as_less':(0x1769c78,'0f8c','0f8e'),
           'low_only':(0x1769e80,'504889f0891424be03000000','6a004889f08814246a035e90')}
STK = 0x7001008
END = 0x6200000
POWER, FLEET, EMPTY, COUNTRY, SYSTEM = (0x6000000,0x6001000,0x6003000,0x6005000,0x6009000)
DB, SETTINGS, VT, ARR = 0x600b000,0x600c000,0x600d000,0x600e000
MAPPED = 0x600f000
FIELDS = ('RAX','RBX','RCX','RDX','RSI','RDI','RBP','RSP','R8','R9','R10','R11','R12','R13','R14','R15')
REG = {k:getattr(R,'UC_X86_REG_'+k) for k in FIELDS}
SERVICES = {0x148c010:0,0x1a83580:0,0x1a7b400:1,0x1a7a510:0,0x1a95930:1,0x1aaf2d0:0,0x1a7a500:0,
            0xdc7780:FLEET,0x9d7b80:SETTINGS,0x1497280:3,0x1a7b820:0,0x14aaf60:1,0x1aab7a0:0,
            0xdbc190:2, END+32:0, END+48:0}


def check_ranges(raw):
    elf = ELFFile(BytesIO(raw))
    table = dict(unwind.index(elf))
    base, reader = unwind._info(elf)
    rows, covered = {}, {}
    for lo,hi in RANGES.items():
        require(frame(reader,table,base,lo)==hi,'different scope')
        code = raw[lo:hi]
        for op in DIS.disasm(code,lo):
            if op.address in LINK:
                covered[op.address] = op.mnemonic+' '+op.op_str
        rows[hex(lo)] = [hex(hi),sha(code)]
    require(covered==LINK,'different word consumer')
    return rows


def signed(v):
    n = v & 0xffffffff
    return n-(1<<32) if n>=1<<31 else n


def expected(word,value,how):
    """One fleet, one relevant system, no veto. A positive word is also a threshold."""
    threshold = signed(word)
    limit = max(0,signed(value)) if how=='list' else signed(value)
    consulted = threshold>0
    chosen = limit>=threshold if consulted else None
    return dict(compared=[limit,threshold] if consulted else None, chosen=chosen,
                result=int(chosen is False), read=how if consulted else None)


def contract(state):
    calls = []
    if state['compared']:
        calls.extend([0x148c010,0x1a83580,0x1a7b400,0x1a7a510,0x1a95930,0x1aaf2d0,0x1a7a500,
                      0xdc7780, END+32, 0xdbc190 if state['read']=='table' else 0x9d7b80])
        if state['chosen']:
            calls.extend([0x1a7a500,0x1497280])
        calls.append(END+48)
    if not state['result']:
        calls.extend([0x148c010,0x1a7b820,0x1a83580,0x1a7a500,0x14aaf60,0x1a7a510,0x1aab7a0])
    return [hex(pc) for pc in calls]


def conditions():
    s = Solver()
    score = extract('k',32)
    facts = {}
    def verify(name,expr,status='unsat'):
        result = s.result(expr)
        require(result==status,'unexpected word condition '+name)
        facts[name] = [result,sha(expr.encode())]
    try:
        for low in (6,7):
            def val(page):
                return f'(bvadd (bvand {extract(page,32)} #xfffff000) #x01a9760{low})'
            a,b = val('x'),val('y')
            floor = f'#x0000060{low}'
            pos = f'(and (bvsgt {a} #x00000000) (bvsgt {b} #x00000000))'
            delta = f'(distinct (bvslt {score} {a}) (bvslt {score} {b}))'
            verify(f'minimum_{low}',f'(and {pos} (bvslt {a} {floor}))')
            verify(f'small_{low}',f'(and {pos} (bvslt {score} {floor}) {delta})')
            verify(f'boundary_{low}',f'(and {pos} (= {score} {floor}) {delta})','sat')
    finally:
        s.close()
    return facts


class Test:
    def __init__(self,raw,mutation=None):
        u = self.u = uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
        pages = {v&-4096 for v in list(SERVICES)+list(RANGES)}
        for pc in pages:
            u.mem_map(pc,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
            u.mem_write(pc,b'\xcc'*4096)
        for lo,hi in RANGES.items():
            require(lo>>12 == (hi-1)>>12,'new cross page')
            u.mem_write(lo,raw[lo:hi])
        if mutation:
            at,before,after = CONTROL[mutation]
            require(raw[at:at+len(before)//2].hex()==before and len(before)==len(after),'wrong control')
            u.mem_write(at,bytes.fromhex(after))
        for pc in SERVICES:
            u.mem_write(pc,b'\xc3')
        u.mem_map(POWER,0x10000,3)
        u.mem_map(STK-4104,0x2000,3)
        for page in (0x4ac3000,0x4ace000):
            u.mem_map(page,0x1000,1)
        self.put(STK,END)
        self.put(POWER,43295744)
        self.put(SYSTEM+8,29,4)
        self.put(SYSTEM+0x1260,ARR)
        self.put(SYSTEM+0x126c,1,4)
        self.put(ARR,0,4)
        self.put(FLEET,VT)
        self.put(EMPTY,VT)
        self.put(VT+0x40,END+32)
        self.put(VT+0x60,END+48)
        self.put(0x4ac3128,DB)
        self.put(0x4ac3130,EMPTY)
        self.put(DB+0x18,DB+0x200)
        self.put(DB+0x20,1,4)
        self.put(DB+0x208,FLEET)
        self.put(0x4ace2d0,DB+0x300)
        self.put(DB+0x318,DB+0x500)
        self.put(DB+0x320,1,4)
        self.put(DB+0x508,COUNTRY)
        self.put(SETTINGS+0x73,1,1)
        self.put(COUNTRY+0x110,ARR+0x100)
        self.put(COUNTRY+0x11c,1,4)
        self.put(ARR+0x108,29,4)
        self.put(ARR+0x118,ARR+0x200)
        self.put(ARR+0x124,2,4)
        self.put(COUNTRY+0x1758+0x20,MAPPED)
        self.put(MAPPED,1,1)
        self.put(MAPPED+4,29,4)
        u.hook_add(uc.UC_HOOK_CODE,self.instruction)

    def put(self,at,num,n=8):
        self.u.mem_write(at,(num%(1<<(n*8))).to_bytes(n,'little'))

    def instruction(self,u,pc,size,unused):
        self.trace.append(pc)
        if pc in (0xdb7a60,0x13c1980):
            require(self.source is None,'second lookup')
            self.source = 'list' if pc==0xdb7a60 else 'table'
        if pc==0x1769c6d:
            a = signed(u.reg_read(R.UC_X86_REG_EAX))
            b = int.from_bytes(u.mem_read(u.reg_read(REG['RSP'])+128,4),'little',signed=True)
            require(self.test is None,'second compare')
            self.test = [a,b]
        if pc not in SERVICES:
            return
        self.calls.append(pc)
        val = SERVICES[pc]
        arg = u.reg_read(REG['RDI'])
        if pc==0x1aab7a0:
            require(STK-1024<=arg<STK,'output outside stack')
            self.put(arg,43295745)
        if pc==END+32:
            val = int(self.how=='table')
        if pc==END+48:
            require(arg in (FLEET,EMPTY),'different selection')
            self.chosen = arg==FLEET
            val = int(self.chosen)
        u.reg_write(REG['RAX'],val)

    def run(self,word,value,how):
        u = self.u
        self.how,self.test,self.source,self.chosen = how,None,None,None
        self.trace,self.calls = [],[]
        self.put(ARR+0x200+24+12,value,4)
        self.put(MAPPED+8,value,4)
        u.mem_write(STK-2048,b'\xa3'*2048)
        start = {k:0x100+i for i,k in enumerate(FIELDS)}
        start.update(RSP=STK, RDI=COUNTRY, RSI=POWER, RCX=SYSTEM, RDX=word&0xffffffff, R8=1)
        for k,v in start.items():
            u.reg_write(REG[k],v)
        u.reg_write(R.UC_X86_REG_EFLAGS,0x202)
        u.emu_start(0x194c650,END,count=1500)
        require(u.reg_read(R.UC_X86_REG_RIP)==END and u.reg_read(REG['RSP'])==STK+8 and
                all(u.reg_read(REG[k])==start[k] for k in ('RBX','RBP','R12','R13','R14','R15')),
                'wrong return')
        state = dict(compared=self.test, chosen=self.chosen, result=u.reg_read(R.UC_X86_REG_AL), read=self.source)
        return state, [hex(x) for x in self.calls], sha(canonical(self.trace))


def matrix():
    for low in (6,7):
        m = 0x600+low
        for how in ('list','table'):
            for value in (-0x80000000,-1,0,1,m-1,m,m+1,m+4095,m+4096,m+4097,0x7fffffff):
                for word in (m,m+4096,0x80000000+m,0,1,0x7fffffff):
                    yield low,how,word,value


def play(raw,mutation=None):
    p = Test(raw,mutation)
    mismatches,flipped,reordered,records,cases = [],0,0,[],[]
    for low,how,word,value in matrix():
        actual,service,trace = p.run(word,value,how)
        expected_state = expected(word,value,how)
        records.append([low,how,word,value,actual,service,trace])
        wanted = contract(expected_state)
        if actual != expected_state or service!=wanted:
            mismatches.append(dict(how=how,word=word,value=value,want=expected_state,actual=actual,
                                   calls=service,wanted=wanted))
            flipped += int(actual['result']!=expected_state['result'])
            reordered += int(service!=wanted)
        if value==0x600+low and word in (value,value+4096):
            cases.append(dict(how=how,word=word,value=value,actual=actual,callbacks=service,path=trace))
    return dict(count=len(records),traces=sha(canonical(records)),mismatch=len(mismatches),
                changes=flipped,callbacks_changed=reordered,first=mismatches[0] if mismatches else None),cases


def reproduce(a,j):
    certified = identities(a,j)
    ranges = check_ranges(a)
    require(check_ranges(j)==ranges and all(a[lo:hi]==j[lo:hi] for lo,hi in RANGES.items()),
            'different chain')
    original,cases = play(a)
    product,other = play(j)
    require(original==product and cases==other and not original['mismatch'],'changed traces')
    controls = {k:play(a,k)[0] for k in CONTROL}
    require(all(x['mismatch'] and x['callbacks_changed'] for x in controls.values()) and
            not controls['unsigned']['changes'] and
            controls['low_only']['changes'] and controls['treat_equal_as_less']['changes'],
            'insensitive control')
    return dict(images=certified,ranges=ranges,conditions=conditions(),original=original,product=product,
                controls=controls,cases=cases,source=sha(Path(__file__).read_bytes()))


if __name__=='__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('stock',type=Path)
    parser.add_argument('product',type=Path)
    args = parser.parse_args()
    print(json.dumps(reproduce(args.stock.read_bytes(),args.product.read_bytes()),indent=1,sort_keys=True))
