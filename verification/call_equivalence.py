"""Check trigger call edges, including the extra frame on exceptional returns.

This is a structural proof for synchronous exceptions under the SysV ABI.
The callback is opaque. It may observe its arguments and external state, return
an arbitrary Boolean or throw. It must respect private stack storage, ignore the
call stack and preserve the ABI registers. The profile switch, object type and
table bindings must remain stable over a dispatch.
"""
import bisect
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if __package__:
    from patcher import trigger_slots, unwind
    from . import trigger_flow as flow
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"patcher"))
    import trigger_flow as flow
    import trigger_slots, unwind

check,decode,expect = flow.check,flow.decode,flow.expect
FILTER_TABLE = flow.FILTER_TABLE
dis = Cs(CS_ARCH_X86,CS_MODE_64)
dis.detail = True


WRAPPER, AND, OR = 0x1248F30,0x124AE10,0x2D753C0
VALIDATOR, SCOPE, DESTRUCTOR = 0x1249A50,0x1038EE0,0xB695D0
PERSONALITY = 0x47C75A8
DWARF = {"rbx":3,"rbp":6,"r12":12,"r13":13,"r14":14,"r15":15}
REDIRECTS = {0x1248F82:0x1248F88,0x124AE87:0x124AE8D,0x2D753DA:0x2D753E1,0x2D75408:0x2D75411}
PADS = {
    0x1248F55:0x1248FDE,  # name lookup before allocation
    0x1248F62:0x1248FDC,  # allocation failed
    0x1248F74:0x1248FCF,  # construction failed before ownership transfer
    0x1248F8B:0x1248FE0,0x1248F9E:0x1248FE0,  # validator / body
    0x124AEB5:0x124AF47,  # AND with temporary child context
    # Other validators may build a diagnostic on a nonzero mask.
    0x1249AE3:0x1249BFD,0x1249AEB:0x1249BFD,0x1249B06:0x1249BEE,
    0x1249B0E:0x1249BEE,0x1249B26:0x1249BDF,0x1249B49:0x1249B9C,
}


def bindings(image,elf,selected):
    """Bind all four slots on each accepted vptr, and the C++ personality."""
    required = {base+k for base in selected for k in (0x10,0x20,0x78,0xc0)}
    required.add(PERSONALITY)
    words = {}
    for addr,kind,addend in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data()):
        if addr not in required:
            continue
        check(addr not in words,"duplicate binding")
        if addr==PERSONALITY:
            sym = elf.get_section_by_name(".dynsym").get_symbol(kind>>32)
            check(kind&0xffffffff==1 and not addend and sym.name=="__gxx_personality_v0",
                  "wrong exception personality")
        else:
            check(kind==8 and struct.unpack_from("<Q",image,addr-4096)[0]==addend,"virtual slot")
        words[addr] = addend
    check(words.keys()==required,"missing binding")
    for base in selected:
        check(words[base+0x10]==WRAPPER and words[base+0xc0]==VALIDATOR,"wrapper binding")
        expect(dis,image,((words[base+0x78],("xor eax, eax","ret")),))
    return words


def native_paths(image):
    """Close the zero-mask implication and both possible ownership states.

    XOR EAX,EAX zero-extends to RSI via RAX. Thus the scope check takes JE
    before dereferencing RDI. MOV BL,1 and MOV BPL,1 suffice: each consumer
    tests AL, irrespective of the upper bits inherited through EBX or EBP.
    """
    expect(dis,image,(
        (VALIDATOR,("push rbp","push r15","push r14","push r12","push rbx","sub rsp, 0x70",
                    "mov r14, rsi","mov rbx, rdi","mov rax, qword ptr [rdi]",
                    "call qword ptr [rax + 0x78]","mov r15, rax","mov rdi, r14",
                    "mov rsi, rax","call 0x1038ee0","mov bpl, 1","test al, al","jne 0x1249b8d")),
        (SCOPE,("push rbx","mov bl, 1","test rsi, rsi","je 0x1038efa")),
        (0x1038EFA,("mov eax, ebx","pop rbx","ret")),
        (0x1249B8D,("mov eax, ebp","add rsp, 0x70","pop rbx","pop r12",
                    "pop r14","pop r15","pop rbp","ret")),
        (WRAPPER,("push r15","push r14","push r12","push rbx","push rax",
                  "mov r14, rsi","mov rbx, rdi","mov qword ptr [rsp], 0")),
        (0x1248F52,("mov edi, dword ptr [rbx + 0x30]","call 0x354a610","mov r12, rax",
                    "mov edi, 0x48","call 0x801f30","mov r15, rax","mov rdi, rax",
                    "mov rsi, r12","xor edx, edx","xor ecx, ecx","call 0x349dab0",
                    "mov qword ptr [rsp], r15","jmp 0x1248f82","xor r15d, r15d")),
        (0x1248F82,("mov rax, qword ptr [rbx]","mov rdi, rbx","mov rsi, r14",
                    "call qword ptr [rax + 0xc0]","test al, al","je 0x1248faa",
                    "mov rax, qword ptr [rbx]","mov rdi, rbx","mov rsi, r14",
                    "call qword ptr [rax + 0x20]")),
        (0x1248FAA,("xor ebx, ebx","test r15, r15","je 0x1248fc1",
                    "mov rdi, r15","call 0x349ea80","mov rdi, r15","call 0x800400")),
        (0x1248FCF,("mov rbx, rax","mov rdi, r15","call 0x800400","jmp 0x1248fe3",
                    "jmp 0x1248fe0","jmp 0x1248fe0","mov rbx, rax","mov rdi, rsp",
                    "call 0xb695d0","mov rdi, rbx","call 0x801890")),
        (DESTRUCTOR,("push r14","push rbx","push rax","mov r14, rdi",
                     "mov rbx, qword ptr [rdi]","test rbx, rbx","je 0xb695ef",
                     "mov rdi, rbx","call 0x349ea80","mov rdi, rbx","call 0x800400",
                     "mov qword ptr [r14], 0","add rsp, 8","pop rbx","pop r14","ret")),
        (0x124AE76,("movzx ecx, byte ptr [rbp + 8]","mov rax, qword ptr [rbp + 0x28]",
                    "test cl, cl","jne 0x124aea0","test rax, rax","jne 0x124aea0",
                    "mov rax, qword ptr [rbx]","mov rdi, rbx","mov rsi, r15",
                    "call qword ptr [rax + 0x10]")),
        (0x124AEA0,("test cl, cl","cmovne rax, qword ptr [rsp + 0x10]",
                    "mov qword ptr [rbx + 0x28], rax","mov rax, qword ptr [rbx]",
                    "mov rdi, rbx","mov rsi, r15","call qword ptr [rax + 0x10]")),
        (0x124AF47,("mov rbp, rax","cmp byte ptr [rbx + 8], 0","je 0x124af7c")),
        (0x124AF7C,("mov qword ptr [rbx + 0x28], 0","mov rdi, rbp","call 0x801890")),
        (0x2D753DA,("mov rax, qword ptr [rdi + 0x78]","mov rdi, qword ptr [rax]",
                    "mov rax, qword ptr [rdi]","call qword ptr [rax + 0x10]")),
        (0x2D75408,("mov rax, qword ptr [r12 + 0x78]","mov rdi, qword ptr [rax + rbx*8]",
                    "mov rax, qword ptr [rdi]","mov rsi, r14","call qword ptr [rax + 0x10]")),
    ))


def prologue(image,pc):
    """Offsets from the caller's pre-CALL RSP, independently of the CFI."""
    depth,rules = 8,{16:-8}
    while True:
        i = decode(dis,image,pc)
        if i.mnemonic=="push":
            depth += 8
            if i.op_str!="rax":
                reg = DWARF[i.op_str]
                check(reg not in rules,"duplicate spill")
                rules[reg] = -depth
        elif i.mnemonic=="sub" and i.op_str.startswith("rsp, "):
            depth += i.operands[1].imm
        else:
            check(depth%16==0,"unaligned call frame",hex(pc))
            return depth,rules
        pc += i.size


def check_personality(image,addr,frame):
    # This build uses a PC-relative signed displacement to a relocated
    # indirect pointer. The displacement is relative to its own first byte.
    cie = frame.cie
    check(cie["return_address_register"]==16,"return register")
    if frame.lsda_pointer is None:
        check(cie["augmentation"]==b"zR","unexpected personality")
        return
    data = cie.augmentation_bytes
    check(cie["augmentation"]==b"zPLR" and len(data)==7 and data[0]==0x9b and
          data[5:]==b"\x1b\x1b","personality encoding")
    start = addr+cie.offset
    record = image[start:start+4+cie["length"]]
    check(record.count(data)==1,"personality field")
    field = start+record.index(data)+1
    check(field+struct.unpack_from("<i",data,1)[0]==PERSONALITY,"personality pointer")
    # The personality can stop at the first range starting beyond a call.
    # A unique match in an unordered list would not suffice.
    at = frame.lsda_pointer
    check(image[at:at+3]==b"\xff\xff\x01","LSDA encoding")
    length,at = flow.read_uleb(image,at+3,len(image))
    end,prior = at+length,0
    while at<end:
        offset,at = flow.read_uleb(image,at,end)
        size,at = flow.read_uleb(image,at,end)
        pad,at = flow.read_uleb(image,at,end)
        action,at = flow.read_uleb(image,at,end)
        check(prior<=offset<offset+size<=frame["address_range"],"unsorted call table")
        check(not action and pad<frame["address_range"],"nonlocal handler")
        prior = offset+size


def frames(stock,image,elf):
    """Check each real call, including _Unwind_Resume and cleanup subcalls."""
    active, = [s for s in elf.iter_segments() if s["p_type"]=="PT_GNU_EH_FRAME"]
    hdr = elf.get_section_by_name(".eh_frame_hdr")
    check(active["p_vaddr"]==hdr["sh_addr"] and active.data()==hdr.data(),"active FDE table")
    table = unwind.index(elf)
    check(table==sorted(table),"unordered unwind table")
    addr,info = unwind._info(elf)
    rows = {}
    for entry in (WRAPPER,AND,OR,DESTRUCTOR,VALIDATOR,SCOPE):
        def frame_at(pc):
            start,record = table[bisect.bisect_right(table,(pc,1<<40))-1]
            check(start==entry,"wrong frame index",hex(pc))
            return info._parse_entry_at(record-addr)
        frame = frame_at(entry)
        check(frame["initial_location"]==entry,"wrong frame entry")
        check_personality(image,addr,frame)
        end = entry+frame["address_range"]
        # Decode the native boundaries on both sides. Only the four jump
        # sites themselves may differ. Their code is checked separately.
        expected = bytearray(stock[entry:end])
        for pc,after in REDIRECTS.items():
            if entry<=pc<end:
                expected[pc-entry:after-entry] = image[pc:after]
        check(image[entry:end]==expected,"unrelated edit in call chain",hex(entry))
        layout = prologue(stock,entry)
        calls = {}
        for i in dis.disasm(stock[entry:end],entry):
            if i.mnemonic!="call":
                continue
            pc = i.address
            point = pc+i.size-1
            check(frame_at(point).offset==frame.offset,"different call frame")
            check(unwind._state(frame,point)==layout,"incorrect recovery rule",hex(pc))
            pad = flow.landing(image,frame,point)
            check(pad==PADS.get(pc),"changed cleanup",hex(pc))
            calls[hex(pc)] = hex(pad) if pad else None
        check(i.address+i.size==end and calls,"incomplete frame disassembly",hex(entry))
        rows[hex(entry)] = dict(depth=layout[0],saved={str(k):v for k,v in layout[1].items()},
                                landing_by_call=calls)
    return rows


def verify(stock,product,prefetch=False):
    native_paths(stock)
    table = flow.locate_table(stock,product,trigger_slots)
    flow.verify_profiler(dis,stock,product,table,prefetch)
    selected = [trigger_slots.FIRST+k for k in trigger_slots.generate(stock) if k!=trigger_slots.EMPTY]
    records = []
    for image in (stock,product):
        elf = ELFFile(io.BytesIO(image))
        flow.imports(dis,image,elf)
        flow.verify_returns(dis,image,prefetch and image is product)
        records.append((bindings(image,elf,selected),frames(stock,image,elf)))
    check(records[0]==records[1],"different ABI contracts")
    words,rows = records[0]
    return dict(stock=hashlib.sha256(stock).hexdigest(),release=hashlib.sha256(product).hexdigest(),
                tables=len(selected),
                getters=len({words[t+0x78] for t in selected}),bodies=len({words[t+0x20] for t in selected}),
                calls=sum(len(row["landing_by_call"]) for row in rows.values()),frames=rows)


if __name__=="__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original",type=Path)
    parser.add_argument("v9",type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.original.read_bytes(),args.v9.read_bytes()),indent=2))
