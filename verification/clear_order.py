"""Local ordering bounds for the three ideology definition flags.

Follow normal intraprocedural paths, with synchronous returning calls and
the System V register contract. A batch only covers the task records in
its stable vector. No assumption that every writer uses this scheduler.
"""
from collections import defaultdict
import io
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from patcher import build as patch
from .append_alias import check
from .contracts import register
from .flag_consumers import transfers


DAILY = 0xB9C3F0
COUNTRY = 0xBA58FA
ATTACH = 'call 0x34ff3c0'
JOINS = {'call 0x34ff680','call 0x34ff4f0'}
POLL = 'call 0x34ff8a0'
SLOT = '[rbp - 0x1490]'
CLEAR = {0xD4D3B0:0xD4D42C,0xD4D450:0xD4D457,0xD4F320:0xD4F4F6,0xD50390:0xD50580}
DIS = Cs(CS_ARCH_X86,CS_MODE_64)
DIS.detail = True


def expect(data,pc,*ops):
    for expected in ops:
        i = next(DIS.disasm(data[pc:pc+15],pc,count=1),None)
        check(i is not None and (i.mnemonic+' '+i.op_str).strip()==expected,
              (hex(pc),expected))
        pc += i.size
    return pc


def target(data,pc,reg,addr):
    i = next(DIS.disasm(data[pc:pc+15],pc,count=1))
    check(i.mnemonic=='lea' and i.op_str.startswith(reg+', [rip + ')
          and pc+i.size+i.operands[1].mem.disp==addr, (hex(pc),'callback address'))
    return pc+i.size


def reach(start,graph):
    work = [start]
    seen = set()
    while work:
        pc = work.pop()
        if pc in seen:
            continue
        seen.add(pc)
        work.extend(graph.get(pc,()))
    return seen


def graph(data,start,end):
    code = {}
    nexts = defaultdict(set)
    prev = defaultdict(set)
    for pc,size,op,args in DIS.disasm_lite(data[start:end],start):
        code[pc] = (op+' '+args).strip()
        if op.startswith('j'):
            check(args.startswith('0x'),(hex(pc),'indirect branch'))
            nexts[pc].add(int(args,16))
        terminal = pc+size==end and op=='call' and args in ('0x801890','0x973af0')
        if not terminal and op not in ('jmp','ret','ud2','int3'):
            nexts[pc].add(pc+size)
        for dest in nexts[pc]:
            prev[dest].add(pc)
    check(code and pc+size==end and prev.keys()<=code.keys(),'incomplete control flow')
    return code,nexts,prev


def batches(data,end):
    """Every attachment that can reach the country call must first join.

    A successful status poll ends a batch only along its taken edge. Track
    the stack address passed to each helper, including loop-carried values.
    """
    code,edges,prev = graph(data,DAILY,end)
    scope = reach(DAILY,edges) & reach(COUNTRY,prev)
    expect(data,DAILY,'push rbp','mov rbp, rsp')
    expect(data,COUNTRY,'call 0x1493950')
    check(DAILY in scope,'no path into country update')
    for pc in scope:
        if pc==DAILY+1:
            continue
        ins = next(DIS.disasm(data[pc:pc+15],pc))
        check(not any(register(ins.reg_name(r))=='rbp' for r in ins.regs_access()[1]),
              (hex(pc),'frame base changed'))
    # Track only pointers equal to the batch, including the saved pointer
    # used during polling. All other definitions kill the corresponding fact.
    work = [(DAILY,0,frozenset())]
    visited = set()
    checked = defaultdict(set)
    nested = set()
    while work:
        pc,active,ptrs = work.pop()
        state = pc,active,ptrs
        if pc not in scope or state in visited:
            continue
        visited.add(state)
        op = code[pc]
        if pc==COUNTRY:
            check(not active,(hex(active),'unjoined country call'))
        if op==ATTACH:
            check('rdi' in ptrs and not active,(hex(pc),'batch attachment'))
            active = pc
        elif op in JOINS or op==POLL:
            check('rdi' in ptrs and active,(hex(pc),'wrong task vector'))
            if op==POLL:
                ins = next(DIS.disasm(data[pc:pc+15],pc))
                branch = expect(data,pc+ins.size,'test al, al')
                check(code[branch].startswith('jne 0x') and len(prev[branch])==1
                      and prev[pc+ins.size]=={pc},'poll taken edge')
                passed = int(code[branch].split()[1],16)
                check(passed in scope,'missing completed path')
                checked[active].add(pc)
                work.append((passed,0,frozenset(ptrs-{'rdi'})))
                failed, = edges[branch]-{passed}
                work.append((failed,active,frozenset(ptrs-{'rdi'})))
                continue
            checked[active].add(pc)
            active = 0
        elif active and op=='call 0xb86b70':
            nested.add(pc)
        if op.startswith('call '):
            ptrs = ptrs & {'r12','r14'}
        elif op.startswith('lea ') and op.endswith(', '+SLOT):
            ptrs = ptrs | {op.split(' ')[1][:-1]}
        elif op in ('mov rdi, r12','mov rdi, r14'):
            ptrs = (ptrs-{'rdi'}) | ({'rdi'} if op[-3:] in ptrs else set())
        elif ptrs and not op.startswith('nop'):
            ins = next(DIS.disasm(data[pc:pc+15],pc))
            ptrs = ptrs - {register(ins.reg_name(r)) for r in ins.regs_access()[1]}
        work.extend((x,active,ptrs) for x in edges[pc])
    check(set(checked)=={pc for pc in scope if code[pc]==ATTACH} and len(checked)==14,
          'unexpected number of task attachments')
    return dict(normal_positions=len(scope),
                joins={hex(p):[hex(q) for q in sorted(checked[p])] for p in sorted(checked)},
                nested_pumps=list(map(hex,sorted(nested))))


def waiting(data):
    # Either null, an already completed record, or the masked state
    # predicate on a stable record. Incomplete polls loop even after timeout.
    expect(data,0xA00310,'push r14','push rbx','push rax',
           'mov r14, qword ptr [rdi + 0x10]','test byte ptr [rdi + 0x18], 1',
           'jne 0xa0032f','test r14, r14','je 0xa0032f','mov rbx, rdi',
           'call 0x34fee70','mov r14, qword ptr [rbx + 0x10]',
           'test r14, r14','je 0xa003d7','mov al, byte ptr [r14 + 0x2c]',
           'cmp al, 2','je 0xa003d7')
    expect(data,0xA003CD,'mov al, byte ptr [r14 + 0x2c]','and al, 0xfe','cmp al, 2',
           'jne 0xa003e0','add rsp, 8','pop rbx','pop r14','ret')
    expect(data,0xA003E0,'movzx eax, byte ptr [r14 + 0x2c]','and al, 0xfe','cmp al, 2',
           'je 0xa003d7','call 0x802930','jmp 0xa003e0')
    code,edges,prev = graph(data,0xA00310,0xA003F2)
    check([pc for pc in code if code[pc]=='ret']==[0xA003DE]
          and prev[0xA003D7]=={0xA00332,0xA0033E,0xA003D5,0xA003E9},
          'unguarded task return')
    for pc in reach(0xA00310,edges):
        if 0xA00344<=pc<0xA003CD:
            i = next(DIS.disasm(data[pc:pc+15],pc))
            check(not any(register(i.reg_name(r))=='r14' for r in i.regs_access()[1])
                  and all(0xA00344<=x<=0xA003CD for x in edges[pc]),
                  'wait escaped before status check')

    # Both join routines first try helping, then walk every slot. Starting at
    # zero, the induction step is exactly one pointer; the limit is count*8.
    for a,n,base,loop,exit_pc in ((0x34FF531,'r15','r14',0x34FF550,0x34FF562),
                                (0x34FF6D1,'r12','r15',0x34FF6F0,0x34FF72D)):
        pos = expect(data,a,f'movsxd {n}, dword ptr [r14 + 0x14]',f'test {n}, {n}',f'je {exit_pc:#x}',
                     f'mov {base}, qword ptr [r14 + 8]',f'shl {n}, 3','xor ebx, ebx')
        padding = list(DIS.disasm(data[pos:loop],pos))
        check(padding and all(i.mnemonic=='nop' for i in padding)
              and padding[-1].address+padding[-1].size==loop,'unexpected join padding')
        expect(data,loop,f'mov rdi, qword ptr [{base} + rbx]','call 0xa00310',
               'add rbx, 8',f'cmp {n}, rbx',f'jne {loop:#x}')
    expect(data,0x34FF4F0,'push r15','push r14','push rbx',
           'movsxd rbx, dword ptr [rdi + 0x14]','test rbx, rbx',
           'je 0x34ff562','mov r14, rdi')
    expect(data,0x34FF680,'push r15','push r14','push r12','push rbx','push rax',
           'mov r14, rdi','movsxd rbx, dword ptr [rdi + 0x14]',
           'test rbx, rbx','je 0x34ff72d')
    for a,b,c in ((0x34FF501,0x34FF531,0x34FF568),(0x34FF698,0x34FF6D1,0x34FF749)):
        code,edges,_ = graph(data,a,c)
        for pc in code:
            if pc>=b:
                break
            i = next(DIS.disasm(data[pc:pc+15],pc))
            check(not any(register(i.reg_name(r))=='r14' for r in i.regs_access()[1])
                  and edges[pc] and all(a<=q<=b for q in edges[pc]),'join bypass')


def poll(data):
    # A four-way unrolled search finds the first non-null, nonterminal
    # record. AL is true only if that position equals the end pointer.
    expect(data,0x34FF8A0,'mov rcx, qword ptr [rdi + 8]','movsxd rsi, dword ptr [rdi + 0x14]',
           'lea rdx, [rsi*8]','lea r8, [rcx + rsi*8]','cmp rsi, 4','jl 0x34ff957',
           'mov rsi, rdx','shr rsi, 5','add rsi, 1','jmp 0x34ff8e2')
    expect(data,0x34FF8D0,'add rcx, 0x20','add rsi, -1','add rdx, -0x20','cmp rsi, 1','jle 0x34ff957')
    pc = 0x34FF8E2
    for lane,(skip,miss) in enumerate(((0x34FF8FC,0x34FF9CB),(0x34FF917,0x34FF9C7),
                                        (0x34FF932,0x34FF9D5),(0x34FF8D0,0x34FF8D0))):
        dst = 'rax' if lane else 'rdi'
        addr = ('rcx','rcx + 8','rcx + 0x10','rcx + 0x18')[lane]
        jump = 'jne' if lane<3 else 'je'
        pc = expect(data,pc,f'mov {dst}, qword ptr [{addr}]',f'mov rdi, qword ptr [{dst} + 0x10]',
                    'test rdi, rdi',f'je {skip:#x}','movzx eax, byte ptr [rdi + 0x2c]',
                    'and al, 0xfe','cmp al, 2',f'{jump} {miss:#x}')
    finish = ('cmp rsi, r8','sete al','ret')
    expect(data,pc,'add rcx, 0x18','mov rsi, rcx',*finish)
    expect(data,0x34FF9C7,'add rcx, 8','mov rsi, rcx',*finish)
    expect(data,0x34FF9D5,'add rcx, 0x10','mov rsi, rcx',*finish)
    expect(data,0x34FF957,'sar rdx, 3','cmp rdx, 1','je 0x34ff9a2','cmp rdx, 2','je 0x34ff989',
           'mov rsi, r8','cmp rdx, 3','jne 0x34ff9c0')
    for pc,skip in ((0x34FF970,0x34FF985),(0x34FF989,0x34FF99E)):
        expect(data,pc,'mov rax, qword ptr [rcx]','mov rdx, qword ptr [rax + 0x10]',
               'test rdx, rdx',f'je {skip:#x}','mov al, byte ptr [rdx + 0x2c]',
               'and al, 0xfe','cmp al, 2','jne 0x34ff9cb','add rcx, 8')
    expect(data,0x34FF9A2,'mov rax, qword ptr [rcx]','mov rdx, qword ptr [rax + 0x10]',
           'mov rsi, r8','test rdx, rdx','je 0x34ff9c0','mov al, byte ptr [rdx + 0x2c]',
           'and al, 0xfe','mov rsi, rcx','cmp al, 2','jne 0x34ff9c0','mov rsi, r8',*finish)


def publication(data):
    # A normal callback returns before the implicit locked XCHG. State 3
    # is the separate release on the final reference, after the decrement.
    calls = (0x3500A8F,0x3502858,0x35029E8,0x35033B4,0x35034C4,0x35039A9,0x3503C3D)
    for pc in calls:
        expect(data,pc-3,'mov rdi, rbx','call qword ptr [rbx + 0x18]',
               'mov al, 2','xchg byte ptr [rbx + 0x2c], al')
    for pc,branch in ((0x35029F0,0x3502A31),(0x35033BC,0x350333C),(0x35034CC,0x350344C)):
        extra = ('mov qword ptr [rsp], r14','mov r14d, r12d') if pc==0x35029F0 else ()
        expect(data,pc,'lock sub dword ptr [rbx + 0x28], 1',f'jne {branch:#x}',
               *extra,'mov al, 3','xchg byte ptr [rbx + 0x2c], al')
    # Last parallel batch before the serial country loop. The same callback
    # is stored by all four constructor arms, at the actual dispatch offset.
    for pc,reg in ((0xC08205,'rbp'),(0xC0849E,'rbx'),(0xC08730,'rbp'),(0xC08980,'rbx')):
        end = target(data,pc,'rax',0xC08C00)
        end = expect(data,end,f'mov qword ptr [{reg} + 0x18], rax')
        end = target(data,end,'rax',0xC08CB0)
        expect(data,end,f'mov qword ptr [{reg} + 0x10], rax',f'mov qword ptr [{reg} + 0x20], r12',
               f'mov dword ptr [{reg} + 0x28], 1',f'mov byte ptr [{reg} + 0x2c], 0')
    expect(data,0x34FF3C0,'add rdi, 8','jmp 0x34ff9f0')
    expect(data,0xBA5521,'call 0xc07d80','jmp 0xba5553')
    expect(data,0xBA554E,'call 0xc07d80','lea rdi, [rbp - 0x1490]',
           'lea rsi, [rbp - 0x270]',ATTACH)
    expect(data,0xC07E44,'call 0xc07ef0')
    expect(data,0xC07E7A,'call 0xc07ef0')
    expect(data,0xC07EC0,'mov rax, qword ptr [r14 + rbp]','mov rdi, qword ptr [rax + 0x10]',
           'call 0x3500a70')
    return list(map(hex,calls))


def reentry(data):
    # While waiting, the main thread can pump the idler. The sampled
    # DailyUpdate chain needs the +0x60 recipient to take the nonzero arm.
    expect(data,0xB86BC2,'xor esi, esi','call 0x2eb6090')
    expect(data,0x2EB609B,'mov r14d, esi')
    expect(data,0x2EB6201,'movzx esi, r14b','call qword ptr [rax + 0x60]')
    expect(data,0xB81A4B,'test esi, esi','je 0xb81a69','mov rdi, qword ptr [r12 + 0x140]',
           'call 0x9fe560')
    code,edges,prev = graph(data,0x2EB6090,0x2EB638F)
    points = reach(0x2EB6090,edges) & reach(0x2EB6205,prev)
    check(0x2EB609B in points and prev[0x2EB6205]=={0x2EB6201},'idler argument')
    for pc in points:
        i = next(DIS.disasm(data[pc:pc+15],pc))
        if pc!=0x2EB609B:
            check(not any(register(i.reg_name(r))=='r14' for r in i.regs_access()[1]),
                  'idler argument changed')
        if pc<0x2EB609B:
            check(code[pc].startswith('push '),'idler prologue')
    expect(data,0xB81A30,'push rbp','push r15','push r14','push r13','push r12','push rbx',
           'sub rsp, 0x1a8','mov r12, rdi','mov dword ptr [rsp + 0xc4], esi')


def direct_inputs(elf,targets):
    """Check all executable segments independently of the analysis index."""
    entries = {entry:[] for entry in targets}
    for segment in elf.iter_segments():
        if segment["p_type"]!="PT_LOAD" or not segment["p_flags"]&1:
            continue
        for pc,target,op in transfers(segment.data(),segment["p_vaddr"],entries):
            check(op in ("e8","e9"),("unreviewed incoming reference",hex(pc),op))
            entries[target].append(hex(pc))
    return entries


def reader_and_effects(data,inputs=None):
    # These calls have no established global task barrier.
    direct = {}
    if inputs is None:
        inputs = direct_inputs(ELFFile(io.BytesIO(data)),CLEAR)
    for entry,pc in CLEAR.items():
        expect(data,pc-7,f'mov rax, qword ptr [rip + {0x47C7538-pc:#x}]',
               'and dword ptr [rax + 0x19b18], 0xfffffffb',
               'and byte ptr [rax + 0x19bc8], 0xfb','and byte ptr [rax + 0x19c78], 0xfb')
        direct[hex(pc)] = inputs[entry]
    check(list(map(len,direct.values()))==[0,0,4,5],'unexpected direct clear callers')
    expect(data,0x1475F4B,'call 0x157e3b0')
    expect(data,0x157E4D2,'mov rax, qword ptr [rbp]','mov rdi, rbp','mov rsi, rbx',
           'call qword ptr [rax + 0x20]')
    expect(data,0x354F223,'mov rax, qword ptr [rbx]','mov rdi, rbx','call qword ptr [rax + 0x30]')
    expect(data,0xD4D41C,'call 0xb68300','test al, al','je 0xd4d441')
    expect(data,0x1494271,'mov rdi, qword ptr [r14 + 0x2f58]','mov rax, qword ptr [rdi]',
           'call qword ptr [rax + 0x60]')
    expect(data,0xD4D560,'push rbx','mov rbx, rdi','call 0xd4d5a0')
    expect(data,0xD4D8C9,'call 0xd4f320')
    for pc,callee in ((0x149456C,0x11D0170),(0x11D136E,0x155CB00),(0x155CE45,0x10ADE60),
                      (0x10AE22B,0x10B0880),(0x10B09B5,0x10B7080),(0x1641B5A,0x163FE40),
                      (0x2A001C1,0xD50390),(0x1DCD94A,0xD50390)):
        expect(data,pc,f'call {callee:#x}')
    expect(data,0x10B7080,'add rdi, 0x3a8','jmp 0x1641b50')
    expect(data,0x163FEAE,'call qword ptr [rax + 0x60]')
    expect(data,0xD50574,'call 0xd4f320')
    return direct


def analyze(data,inputs=None):
    elf = ELFFile(io.BytesIO(data))
    addr,info = patch.unwind._info(elf)
    index = dict(patch.unwind.index(elf))
    def end(pc):
        record = info._parse_entry_at(index[pc]-addr)
        check(record['initial_location']==pc,'wrong frame')
        return pc+record['address_range']

    # Check actual relocated slots. Do not infer a unique dynamic type
    # from the slot displacement at an indirect dispatch.
    required = {ptr+off:fn for ptr in (0x4504638,0x45395F0,0x45399F8)
                for off,fn in ((0x20,0x354F200),(0x30,0xD4D3B0),(0x60,0xD4D560))}
    required.update({ptr+0x60:0xB81A30 for ptr in (0x452F778,0x4539E90,0x457A028,0x45B5D40)})
    required.update({0x46EEFE8+0x60:0x2A000A0,0x46EED38+0x60:0x29FDCE0})
    for key,kind,dest in struct.iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data()):
        if key in required:
            check(kind==8 and dest==required.pop(key),'wrong dispatch binding')
        check(dest!=0xD4D450,'additional clear entry')
    check(not required,'missing dispatch binding')

    waiting(data)
    poll(data)
    reentry(data)
    calls = publication(data)
    order = batches(data,end(DAILY))
    direct = reader_and_effects(data,inputs)
    # Syntactic direct path only. The job may not take these branches,
    # or may merge different rows. The terminal is the marker's function.
    path = [(0xC08C00,0xC08C77),(0x1490650,0x1490A10),(0x1493050,0x1493139),
            (0x14C3BD0,0x14C6EBB),(0x14C75B0,0x14C76AF)]
    for (a,pc),dest in zip(path,[p for p,_ in path[1:]]+[0xA37C90],strict=True):
        code,edges,_ = graph(data,a,end(a))
        check(pc in reach(a,edges) and code[pc]==f'call {dest:#x}',(hex(pc),'worker call'))
    return dict(direct_clear_callers=direct,task_order=order,completion_callbacks=calls,
                worker_call_sites=[hex(pc) for _,pc in path],merge_function='0xa37c90',
                scope='Normal returns of tasks present in the checked stable batches, before the '
                      'country call at 0xba58fa. Assumes live task records and a final reference '
                      'release only after all callback users finish. No bound on other task groups, '
                      'indirect reentry, loading or independent commands.')
