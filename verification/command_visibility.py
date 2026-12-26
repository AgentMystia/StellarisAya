"""Bind the 23 daily waits to all the tasks from their temporary vectors.

The inductive step starts with a fresh, empty stack vector of capacity
one. Both launch modes append exactly one newly owned handle. Copying
the head then dropping the temporary reference leaves one live owner.
The next step may reuse the vector but cannot reuse the saved handle.
No scheduling or progress bound is imposed on a queue or callback.
"""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from capstone.x86_const import X86_REG_RBP
from elftools.elf.elffile import ELFFile

if __package__:
    from . import command_order as co, task_completion as completion
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import command_order as co, task_completion as completion

expect,check,patch = co.expect,co.check,co.patch
CAPTURE,BEGIN,ARGS,WAIT = 0xB9D858,0xB9D8F7,0xBA09EC,0xBA0AAC
SOURCES = (0x270,0x3B0,0xE0,0x108,0xB0,0x78,0x88,0x60,0x90,0x110,0x280,0x3C0,
           0x4E8,0x498,*range(0x4E0,0x498,-8))


def submit(data,entry,end):
    """Check just the reachable specialization for capacity 1 and size 0."""
    check(end(entry)==entry+0x78a,"submission boundary")
    callback = entry+0x790
    manager = (end(callback)+15)&-16
    check(end(manager)==manager+0x26,"callback manager")
    # The node manager ignores destruction (op 3). Only the task's
    # one-word capture is copied on op 2.
    expect(data,manager,"cmp edx, 2",f"je {manager+23:#x}","cmp edx, 1",
           f"je {manager+32:#x}","test edx, edx",f"jne {manager+29:#x}")
    expect(data,manager+23,"mov rax, qword ptr [rsi]","mov qword ptr [rdi], rax",
           "xor eax, eax","ret")
    queued,local = entry+0x27f,entry+0x54f
    pc = expect(data,entry,"push rbp","push r15","push r14","push r13","push r12","push rbx",
                "push rax","mov r14, rcx","mov r15, rsi","mov r13, rdi",
                "mov eax, dword ptr [rcx + 8]","test r8d, r8d",f"je {entry+0x118:#x}")
    expect(data,pc,"mov r12, rdx","test eax, eax",f"jg {queued:#x}")
    expect(data,entry+0x118,"test eax, eax",f"jg {local:#x}")
    alloc = ("mov rax, qword ptr [r13]","mov esi, 0x40","mov rdi, r13",
             "mov edx, 0x40","call qword ptr [rax + 0x10]")
    for start,node,handle,store in ((queued,"rbp","rbx",entry+0x469),
                                    (local,"rbx","rbp",entry+0x6f5)):
        pc = expect(data,start,*alloc,f"mov {node}, rax","xorps xmm0, xmm0",
                    "movaps xmmword ptr [rax], xmm0","movaps xmmword ptr [rax + 0x10], xmm0",
                    "mov rax, qword ptr [r15]",f"mov qword ptr [{node}], rax")
        pc = expect(data,pc,f"lea rax, [rip + {callback-pc-7:#x}]",
                    f"mov qword ptr [{node} + 0x18], rax",
                    f"lea rax, [rip + {manager-pc-18:#x}]",
                    f"mov qword ptr [{node} + 0x10], rax",f"mov qword ptr [{node} + 0x20], r13",
                    f"mov dword ptr [{node} + 0x28], 1",f"mov byte ptr [{node} + 0x2c], 0",
                    *alloc,f"mov {handle}, rax","mov dword ptr [rax], 0",
                    "mov qword ptr [rax + 8], r13",f"mov qword ptr [rax + 0x10], {node}",
                    "mov byte ptr [rax + 0x18], 0","lock add dword ptr [rax], 1")
        if start==queued:
            # Exactly one successful null -> node exchange. The failure
            # cycle returns to XOR EAX, never to either reference increment.
            pc = expect(data,pc,"lock add dword ptr [rbp + 0x28], 1","mov eax, 1",
                        "lock xadd dword ptr [r12], eax","mov ecx, eax","shr ecx, 3",
                        "xor ecx, eax","and eax, 0x7ffff","and ecx, 7","xor eax, ecx",
                        "shl ecx, 3","xor ecx, eax","xor eax, eax",
                        "lock cmpxchg qword ptr [r12 + rcx*8 + 0x80], rbp",
                        f"je {entry+0x33e:#x}","pause","mov rax, qword ptr [r12 + rcx*8 + 0x80]",
                        "test rax, rax",f"jne {entry+0x32d:#x}",f"jmp {entry+0x31f:#x}")
            check(pc==entry+0x33e,"publication exit")
        # The private vector is not passed to the allocator or captured
        # by the task. Size is still zero. Thus JNE skips reallocation.
        expect(data,pc,"lea r12, [r14 + 0xc]","mov r13d, dword ptr [r14 + 0xc]",
               "cmp r13d, dword ptr [r14 + 8]",f"jne {store:#x}")
        expect(data,store,"movsxd rax, r13d","mov rcx, qword ptr [r14]",
               f"mov qword ptr [rcx + rax*8], {handle}",f"jmp {entry+0x773:#x}")
    stop = expect(data,entry+0x773,"add r13d, 1","mov dword ptr [r12], r13d","add rsp, 8",
                  "pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")
    check(stop==end(entry),"submission return")
    return callback


def launch(data,first,save,source,slot,entry):
    """Check both allocator choices, for either value of the queue flag."""
    pc = expect(data,first,"call 0x34feb90","mov r14, rax")
    inline = ("lea rax, [rbp - 0x1478]",)
    zero = ("xorps xmm0, xmm0","movaps xmmword ptr [rbp - 0x1490], xmm0")
    init = ("lea r13, [rip + 0x3990b9d]",) if first==BEGIN else ()
    expect(data,pc,*(inline+zero if init else zero+inline),"mov qword ptr [rbp - 0x1480], rax",
           "call 0x34f5aa0",*init,"mov qword ptr [rbp - 0x1478], r13",
           "mov qword ptr [rbp - 0x1468], rax","mov r15d, dword ptr [rbp - 0x1484]",
           "test r15d, r15d",f"jle {save-0x140:#x}")
    # The zero header rules out the old-element release loop. Its
    # allocator sees null here and the inline cell after the one drop.
    pc = expect(data,save-0x140,"mov dword ptr [rbp - 0x1484], 0",
                "mov rsi, qword ptr [rbp - 0x1490]","mov rdi, qword ptr [rbp - 0x1480]",
                "mov rax, qword ptr [rdi]","call qword ptr [rax + 0x18]",
                "lea rax, [rbp - 0x1470]","mov qword ptr [rbp - 0x1490], rax",
                "mov dword ptr [rbp - 0x1488], 1","call 0x35058b0","mov r12, rax","mov rbx, r14")
    short = 3 if source<=0x80 else 0
    alternate,mode = save-0x83-short,save-0x44-2*short
    args = ("movzx r8d, r15b",f"lea rsi, [rbp - {source:#x}]",
            "lea rcx, [rbp - 0x1490]",f"call {entry:#x}")
    pc = expect(data,pc,f"lea rax, [rip + {0x47E9DE8-pc-7:#x}]","cmp byte ptr [rax], 0",
                f"je {save-0xde:#x}","mov rdi, rbx","mov esi, 1","call 0x3501850",
                "test eax, eax","setg r15b",f"jmp {save-0xdb:#x}","xor r15d, r15d",
                "add r14, 0x400","mov rdi, r12","mov esi, 1","mov rdx, r14","call 0x3502d40",
                "mov rdi, qword ptr [rbx + 0x6d8]","sub rdi, -0x80","test al, al",
                f"je {alternate:#x}","call 0xb298d0","mov rdi, qword ptr [r12 + 8]",
                "sub rdi, -0x80","mov rdx, qword ptr [rbx + 0x6d8]","sub rdx, -0x80",
                *args,f"jmp {mode:#x}")
    check(pc==alternate,"allocator choice")
    pc = expect(data,pc,"call 0xb29a10","mov r12d, eax","mov rdi, qword ptr [rbx + 0x6d8]",
                "lea rdx, [rdi + 0x80]",*args,"test r12b, r12b",f"je {mode:#x}",
                "mov rdi, r14","mov esi, 1","call 0x34fe830")
    check(pc==mode,"second submission exit")
    pc = expect(data,mode,"test r15b, r15b",f"jne {save-10:#x}",
                "movsxd r15, dword ptr [rbp - 0x1484]","test r15, r15",f"je {save-10:#x}",
                "mov r14, qword ptr [rbp - 0x1490]","shl r15, 3","xor ebx, ebx")
    while pc<save-32:
        ins = co.decode(data,pc)
        check(ins.mnemonic=="nop","synchronous padding")
        pc += ins.size
    check(pc==save-32,"synchronous loop")
    # Synchronous limit = 1 << 3. The non-null head is retained once.
    # Size - 1 = 0 leaves no second iteration of the release loop.
    pc = expect(data,pc,"mov rax, qword ptr [r14 + rbx]","mov rdi, qword ptr [rax + 0x10]",
                "call 0x3500a70","add rbx, 8","cmp r15, rbx",f"jne {pc:#x}",
                "mov rsi, qword ptr [rbp - 0x1490]","mov rax, qword ptr [rsi]",
                f"mov qword ptr [rbp - {slot:#x}], rax","test rax, rax",f"je {save+28:#x}",
                "lock add dword ptr [rax], 1","mov rsi, qword ptr [rbp - 0x1490]",
                "test rsi, rsi",f"je {save+124:#x}","mov r14d, dword ptr [rbp - 0x1484]",
                "test r14d, r14d",f"jle {save+101:#x}","add r14, -1","xor ebx, ebx",
                "mov rdi, qword ptr [rsi + rbx*8]","test rdi, rdi",f"jne {save+84:#x}")
    return expect(data,save+84,"call 0xb23ba0","cmp r14, rbx",f"jne {save+64:#x}",
                  "mov rsi, qword ptr [rbp - 0x1490]","mov dword ptr [rbp - 0x1484], 0",
                  "mov rdi, qword ptr [rbp - 0x1480]","mov rax, qword ptr [rdi]",
                  "call qword ptr [rax + 0x18]")


def inspect(data):
    elf = ELFFile(io.BytesIO(data))
    idx = dict(patch.unwind.index(elf))
    addr,info = patch.unwind._info(elf)
    def end(pc):
        check(pc in idx,"missing task frame")
        f = info._parse_entry_at(idx[pc]-addr)
        check(f["initial_location"]==pc,"function entry")
        return pc+f["address_range"]
    rel = [(a,b,c) for a,b,c in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
           if a==0x452E4D8]
    check(rel==[(0x452E4D8,8,0xB29850)],"inline destructor")
    expect(data,0xB29850,"lea rax, [rdi + 8]","cmp rax, rsi","je 0xb29873")
    expect(data,0xB29873,"ret")
    code,edges,prev = co.graph(data,co.DAILY,end(co.DAILY))
    heads = co.preserved_slots(data,code,edges,prev)
    check(CAPTURE in co.reach(co.DAILY,edges)&co.reach(co.order.COUNTRY,prev),"daily path")
    check(all(CAPTURE<=p<WAIT for q in prev if CAPTURE<q<=WAIT for p in prev[q]),
          "entry bypasses initialization")
    # All captures contain the daily receiver, never an alias of the
    # local vector. Require the usual caller and callee stack separation.
    expect(data,co.DAILY,"push rbp","mov rbp, rsp","push r15","push r14","push r13",
           "push r12","push rbx","sub rsp, 0x2408","lea rax, [rip + 0x3f32b05]",
           "mov rax, qword ptr [rax]","mov rbx, qword ptr [rax + 0x140]",
           "mov qword ptr [rbp - 0x30], rdi")
    co.unique_path(code,prev,co.DAILY,0xB9C415)
    for pc in co.reach(co.DAILY,edges)&co.reach(CAPTURE,prev):
        ins = co.decode(data,pc)
        check(pc==co.DAILY+1 or not co.writes(ins,"rbp"),"receiver frame")
        check(pc==0xB9C415 or not co.direct_writes(ins,X86_REG_RBP,-0x30,-0x28),
              "daily receiver overwritten")
    start = expect(data,CAPTURE,"mov rax, qword ptr [rbp - 0x30]",
                   *(f"mov qword ptr [rbp - {s:#x}], rax" for s in SOURCES[:13]),
                   *(f"mov qword ptr [rbp - {s:#x}], rax" for s in range(0x4E0,0x490,-8)))
    check(start==BEGIN,"capture layout")
    launches = {}
    for n,(head,src) in enumerate(zip(heads["saved_heads"],SOURCES,strict=True)):
        save,slot = int(head,16),0x490-8*n
        site = save-(0x8d if src<=0x80 else 0x8a)
        entry = int(code[site].split()[1],16)
        start = launch(data,start,save,src,slot,entry)
        callback = submit(data,entry,end)
        launches[hex(entry)] = dict(callback=hex(callback),capture=hex(src),save=head,slot=hex(slot))
    check(start==ARGS and len(launches)==23,"submission count")
    co.order.waiting(data)
    completion.claims(data,end)
    completion.take_queue(data)
    completion.release(data)
    return dict(submissions=launches,vector_size=1,handle_count=[1,2,1],
                node_references_before_publication=dict(queued=2,local=1),
                wait=heads["wait"],wait_slots=heads["reverse_arguments"])


def verify(stock,product):
    a,b = inspect(stock),inspect(product)
    check(a==b,"different daily tasks")
    proof = completion.protocol()
    return dict(stock=hashlib.sha256(stock).hexdigest(),v9=hashlib.sha256(product).hexdigest(),
                **a,protocol=proof,scope="Ordinary SysV returns, private frame, fresh disjoint live "
                "allocations, valid queue ownership and no other task-field writers. All 23 "
                "callbacks have returned on successful join. Separate work submitted by them, "
                "later resource release and other day batches are outside this result.")


if __name__=="__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original",type=Path)
    parser.add_argument("v9",type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.original.read_bytes(),args.v9.read_bytes()),indent=2))
