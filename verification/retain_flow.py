"""Verify the retained-modifier loop, one successful step and the first miss.

The source range must remain readable, with valid objects at the time of
each native use. Assume nonnegative signed vector sizes, ordinary owned
storage, a private stack, stable dispatch during an identity call and the
SysV ABI. No assumption about the number of consecutive hits. A custom
callback may change the vectors or throw, subject to those same contracts.
"""
import bisect
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile

if __package__:
    from . import call_equivalence as abi
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import call_equivalence as abi

check,dis,unwind = abi.check,abi.dis,abi.unwind
ENTRY,INSERT = 0xA2AFC0,0xA2B560
RETAIN,LINK = 0xA2B0D9,0xA2B113
NAME,STATIC,COUNTED = 0xA28530,0xA35020,0xA2B1C0
EMPTY = 0x47C75F0
SPILLS = ("push rbp","push r15","push r14","push r13","push r12","push rbx")
RESTORE = ("pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")


def take(image,pc,*expected):
    for text in expected:
        op = abi.decode(dis,image,pc)
        check((op.mnemonic+" "+op.op_str).rstrip()==text,"retain instruction",hex(pc),text)
        pc += op.size
    return pc


def address(image,pc,reg,target):
    op = abi.decode(dis,image,pc)
    check(op.mnemonic=="lea" and op.op_str.startswith(reg+", [rip ") and
          op.size==7 and pc+op.size+op.disp==target,"address point",hex(pc))
    return pc+op.size


def block(image,site):
    """First instruction of the fast block installed at a site."""
    op = abi.decode(dis,image,site)
    check(op.mnemonic=="jmp" and op.operands[0].type==X86_OP_IMM,
          "retain block jump",hex(site))
    return op.operands[0].imm


def native(image):
    # Both ways into the loop compute the same one-past source pointer.
    # A preallocation can change the header, so that path reloads the
    # count and storage *after* the possible virtual release.
    take(image,ENTRY,*SPILLS,"sub rsp, 0x38","mov qword ptr [rsp + 0x28], rdx",
         "movsxd r14, dword ptr [rsi + 0x14]","test r14, r14","je 0xa2b155",
         "mov r13, rdi","mov eax, dword ptr [rdi + 0x10]","cmp eax, r14d",
         "jge 0xa2b098","mov qword ptr [rsp + 0x20], rsi",
         "cvtsi2ss xmm0, eax","mulss xmm0, dword ptr [rip + 0x2dff004]",
         "cvttss2si eax, xmm0","cmp r14d, eax","cmovl r14d, eax","mov rdi, r14",
         "shl rdi, 5","call 0x802200","mov rbx, rax","movsxd r12, dword ptr [r13 + 0x14]",
         "test r12, r12","je 0xa2b09e","mov rbp, qword ptr [r13 + 8]","shl r12, 5",
         "add r12, rbp","xor r15d, r15d","jmp 0xa2b051")
    at = take(image,0xA2B040,"lea rax, [r15 + rbp]","add r15, 0x20","add rax, 0x20",
              "cmp rax, r12","je 0xa2b09e","movups xmm0, xmmword ptr [rbp + r15]",
              "movups xmmword ptr [rbx + r15], xmm0","mov rax, qword ptr [rbp + r15 + 0x10]",
              "mov qword ptr [rbx + r15 + 0x10], rax")
    at = address(image,at,"rcx",EMPTY)
    take(image,at,"mov qword ptr [rbp + r15 + 0x10], rcx",
         "movzx eax, byte ptr [rbp + r15 + 0x1c]","mov byte ptr [rbx + r15 + 0x1c], al",
         "mov eax, dword ptr [rbp + r15 + 0x18]","mov dword ptr [rbx + r15 + 0x18], eax",
         "mov rdi, qword ptr [rbp + r15 + 0x10]","cmp rdi, rcx","je 0xa2b040",
         "mov rax, qword ptr [rdi]","call qword ptr [rax]","jmp 0xa2b040")
    at = take(image,0xA2B098,"mov r15, qword ptr [rsi + 8]","jmp 0xa2b0c6",
              "mov rax, qword ptr [r13]","mov rdi, r13","call qword ptr [rax + 0x20]",
              "mov qword ptr [r13 + 8], rbx","mov dword ptr [r13 + 0x10], r14d",
              "mov rax, qword ptr [rsp + 0x20]","movsxd r14, dword ptr [rax + 0x14]",
              "test r14, r14","je 0xa2b155","mov r15, qword ptr [rax + 8]",
              "shl r14, 5","add r14, r15","jmp 0xa2b0d9","nop",
              "add r15, 0x20","cmp r15, r14","je 0xa2b155")
    check(at==RETAIN,"loop entry")
    # The name is acquired first. Only after its result has a cleanup
    # slot may the modifier callback run, with the original pool pointer.
    at = take(image,at,*LOAD,"mov rax, qword ptr [rdi]","call qword ptr [rax + 8]",
              "mov qword ptr [rsp + 0x10], rax","movzx eax, byte ptr [r15 + 0x1c]",
              "mov qword ptr [rsp + 0x30], r12","mov dword ptr [rsp + 0x1c], ebp",
              "mov byte ptr [rsp + 0xf], al","mov rax, qword ptr [rbx]","mov rdi, rbx",
              "mov rsi, qword ptr [rsp + 0x28]","call qword ptr [rax + 0x58]")
    check(at==LINK,"modifier return")
    at = take(image,at,*LINK_INPUT,"mov qword ptr [rsp], rcx","mov rdi, r13","mov rdx, rax",
              "lea rcx, [rsp + 0x30]","lea r8, [rsp + 0x1c]","lea r9, [rsp + 0x10]",
              "call 0xa2b560","mov rdi, qword ptr [rsp + 0x10]")
    at = address(image,at,"rax",EMPTY)
    take(image,at,"cmp rdi, rax","je 0xa2b0d0","mov rax, qword ptr [rdi]",
         "call qword ptr [rax]","jmp 0xa2b0d0","add rsp, 0x38",*RESTORE)
    # The slow path also uses these original bodies. In particular an
    # atomic increment is not a candidate for either identity shortcut.
    take(image,NAME,"mov rax, rdi","ret")
    take(image,STATIC,"mov rax, rdi","ret")
    take(image,0xA35030,"ret")
    take(image,COUNTED,"mov rax, rdi","lock add dword ptr [rdi + 0xb4], 1","ret")
    take(image,0xA2B1D0,"lock sub dword ptr [rdi + 0xb4], 1","jne 0xa2b1f7",
         "mov eax, 0xb8","add rax, qword ptr [rsi + 8]","cmp qword ptr [rsi], 0",
         "cmove rax, rsi","mov qword ptr [rax], rdi","mov qword ptr [rsi + 8], rdi",
         "jmp 0xe9d740","ret")


LOAD = ("mov rbx, qword ptr [r15]","mov r12, qword ptr [r15 + 8]",
        "mov ebp, dword ptr [r15 + 0x18]","mov rdi, qword ptr [r15 + 0x10]")
LINK_INPUT = ("mov esi, dword ptr [r13 + 0x14]","lea rcx, [rsp + 0xf]")


def transfer(image,pc,base,values):
    """One commit in program order. Bytes +29..31 are never overwritten.

    The value registers are bound to the same five fields by the preceding
    loads in each caller. The stack slot is cleared only after the name
    becomes owned by the destination. R13 always points to the header.
    """
    mod,aux,name,tag,flag = values
    pc = take(image,pc,f"mov qword ptr [{base}], {mod}",f"mov qword ptr [{base} + 8], {aux}")
    if base=="rcx + rax":
        pc = take(image,pc,"mov rdx, qword ptr [rbx]")
    if base=="rdi":
        pc = take(image,pc,"mov rdx, qword ptr [rsp + 0x10]")
    pc = take(image,pc,f"mov qword ptr [{base} + 0x10], {name}")
    if base=="r9":
        clear = "mov qword ptr [rsp + 0x10], r8"
    else:
        pc = address(image,pc,"rdx",EMPTY)
        target = "rbx" if base=="rcx + rax" else "rsp + 0x10"
        clear = f"mov qword ptr [{target}], rdx"
    return take(image,pc,clear,f"mov dword ptr [{base} + 0x18], {tag}",
                f"mov byte ptr [{base} + 0x1c], {flag}")


def insert(image):
    # Caller writes [rsp] before CALL. The return address, six pushes and
    # 40 local bytes make that seventh argument [rsp+0x60] in the helper.
    take(image,INSERT,*SPILLS,"sub rsp, 0x28","mov rbx, r9","mov r14, rcx","mov r13, rdi",
         "mov r9, qword ptr [rsp + 0x60]","mov ebp, dword ptr [rdi + 0x14]",
         "cmp ebp, dword ptr [rdi + 0x10]","jne 0xa2b681")
    at = take(image,0xA2B681,"movsxd rax, ebp","mov rcx, qword ptr [r13 + 8]",
              "mov rbp, qword ptr [r14]","mov edi, dword ptr [r8]","mov r8b, byte ptr [r9]",
              "shl rax, 5")
    at = transfer(image,at,"rcx + rax",("rdx","rbp","rdx","edi","r8b"))
    # Position equals length n on entry. Both pointers used by JE are
    # storage + 32*n, because n+1 is representable. No swap is reachable.
    take(image,at,"movsxd r15, dword ptr [r13 + 0x14]","add r15, 1",
         "mov dword ptr [r13 + 0x14], r15d","mov r12, qword ptr [r13 + 8]",
         "movsxd rbp, esi","mov r14, rbp","shl r14, 5","add r14, r12",
         "mov rax, r15","shl rax, 5","lea rbx, [r12 + rax]","add rbx, -0x20",
         "cmp r14, rbx","je 0xa2b81b")
    take(image,0xA2B81B,"shl rbp, 5","add rbp, qword ptr [r13 + 8]","mov rax, rbp",
         "add rsp, 0x28",*RESTORE)
    # At allocation failure there has been no ownership transfer. After
    # success, moving into the new buffer installs the sentinel before
    # moving old rows or asking the old buffer to release its storage.
    at = take(image,0xA2B588,"lea edi, [rbp + 1]","cvtsi2ss xmm0, ebp",
              "mulss xmm0, dword ptr [rip + 0x2dfea6d]","cvttss2si eax, xmm0",
              "cmp edi, eax","cmovl edi, eax","mov qword ptr [rsp + 0x20], rdi",
              "shl rdi, 5","mov r15d, esi","mov qword ptr [rsp + 0x10], rdx",
              "mov qword ptr [rsp + 8], r8","call 0x802200","mov r12, rax",
              "movsxd rax, r15d","mov rsi, r13","mov qword ptr [rsp + 0x18], rax",
              "mov r13, rax","shl r13, 5","mov rax, qword ptr [r14]",
              "mov rcx, qword ptr [rsp + 8]","mov ecx, dword ptr [rcx]",
              "mov rdx, qword ptr [rsp + 0x60]","mov dl, byte ptr [rdx]",
              "mov rdi, qword ptr [rsp + 0x10]","mov qword ptr [r12 + r13], rdi",
              "mov qword ptr [r12 + r13 + 8], rax","mov rax, qword ptr [rbx]",
              "mov qword ptr [r12 + r13 + 0x10], rax")
    at = address(image,at,"r14",EMPTY)
    take(image,at,"mov qword ptr [rbx], r14","mov dword ptr [r12 + r13 + 0x18], ecx",
         "mov byte ptr [r12 + r13 + 0x1c], dl","mov qword ptr [rsp + 0x10], rsi",
         "mov rbx, qword ptr [rsi + 8]","test r15d, r15d","je 0xa2b76a",
         "mov dword ptr [rsp + 8], r15d","lea r15, [rbx + r13]","xor ebp, ebp","jmp 0xa2b645")
    take(image,0xA2B630,"lea rax, [rbx + rbp]","add rbp, 0x20","add rax, 0x20",
         "cmp rax, r15","je 0xa2b759","movups xmm0, xmmword ptr [rbx + rbp]",
         "movups xmmword ptr [r12 + rbp], xmm0","mov rax, qword ptr [rbx + rbp + 0x10]",
         "mov qword ptr [r12 + rbp + 0x10], rax","mov qword ptr [rbx + rbp + 0x10], r14",
         "movzx eax, byte ptr [rbx + rbp + 0x1c]","mov byte ptr [r12 + rbp + 0x1c], al",
         "mov eax, dword ptr [rbx + rbp + 0x18]","mov dword ptr [r12 + rbp + 0x18], eax",
         "mov rdi, qword ptr [rbx + rbp + 0x10]","cmp rdi, r14","je 0xa2b630")
    take(image,0xA2B759,"mov rax, qword ptr [rsp + 0x10]","mov rbx, qword ptr [rax + 8]",
         "mov ebp, dword ptr [rax + 0x14]","mov r15d, dword ptr [rsp + 8]",
         "cmp ebp, r15d","je 0xa2b7ea")
    take(image,0xA2B7EA,"add r15d, 1","mov r13, qword ptr [rsp + 0x10]",
         "mov dword ptr [r13 + 0x14], 0","mov rax, qword ptr [r13]","mov rdi, r13",
         "call qword ptr [rax + 0x20]","mov qword ptr [r13 + 8], r12",
         "mov rax, qword ptr [rsp + 0x20]","mov dword ptr [r13 + 0x10], eax",
         "mov dword ptr [r13 + 0x14], r15d","mov rbp, qword ptr [rsp + 0x18]")


def shortcuts(product,*,current=False):
    # Immediately after a real callback the next input is its actual RAX
    # result. Capacity and pointer are loaded afresh. Full capacity jumps
    # before the first store with ESI, RCX and RAX set up for the helper.
    # Both blocks are variant-dependent: read their start from the site jump.
    # Every inner offset is measured from that start, so the same proof covers
    # any layout that keeps the block bodies unchanged.
    link = block(product,LINK)
    take(product,LINK,f"jmp {link:#x}")
    at = take(product,link,*LINK_INPUT,"cmp esi, dword ptr [r13 + 0x10]","jae 0xa2b11c",
              "mov rdi, qword ptr [r13 + 8]","mov rdx, rsi","shl rdx, 5","add rdi, rdx",
              "mov r8, qword ptr [rsp + 0x30]","mov r9d, dword ptr [rsp + 0x1c]",
              "movzx r10d, byte ptr [rcx]")
    at = transfer(product,at,"rdi",("rax","r8","rdx","r9d","r10b"))
    take(product,at,"inc esi","mov dword ptr [r13 + 0x14], esi","jmp 0xa2b13a")
    # Induction at 'loop': R15 is the next unread row and R14 the original
    # limit. ECX equals committed length, R9 = storage + 32*ECX. The prefetch
    # pointer is discarded; reload every current field even after a hit.
    retain = block(product,RETAIN)
    take(product,RETAIN,f"jmp {retain:#x}")
    at = take(product,retain,"mov ecx, dword ptr [r13 + 0x14]","mov r9, rcx",
              "shl r9, 5","add r9, qword ptr [r13 + 8]")
    loop = address(product,at,"r8",EMPTY)
    hint = () if current else ("lea rbx, [r15 + 0x200]","cmp rbx, r14",f"jae {retain+0x28:#x}",
                               "mov rbx, qword ptr [rbx]","prefetcht0 byte ptr [rbx]")
    at = take(product,loop,*hint,*LOAD,"mov rax, qword ptr [rdi]")
    # Three exits, all before any mutation. RBX/R12/EBP/RDI hold the native
    # four loads. RAX is refreshed at 0xa2b0e8, including after a capacity
    # miss. The address of the name method alone is never enough to skip.
    at = address(product,at,"rdx",NAME)
    at = take(product,at,"cmp qword ptr [rax + 8], rdx","jne 0xa2b0e8",
              "mov rax, qword ptr [rbx]")
    at = address(product,at,"rdx",STATIC)
    at = take(product,at,"cmp qword ptr [rax + 0x58], rdx","jne 0xa2b0e8",
              "cmp ecx, dword ptr [r13 + 0x10]","jae 0xa2b0e8",
              "movzx edx, byte ptr [r15 + 0x1c]")
    at = transfer(product,at,"r9",("rbx","r12","rdi","ebp","dl"))
    # The old public length and both cursors advance once. Since
    # 0 <= n < capacity <= INT32_MAX, the new count cannot overflow.
    # On exhaustion restore the last input and let the native loop bump
    # it exactly once. No callback observes a partially committed prefix.
    take(product,at,"inc ecx","mov dword ptr [r13 + 0x14], ecx","add r9, 0x20",
         "add r15, 0x20","cmp r15, r14",f"jne {hex(loop)}","sub r15, 0x20",
         "mov rax, r8","mov rdi, r8","jmp 0xa2b0d0")


# A nonzero landing PC with action zero only runs cleanup. Action 1 is
# the sole catch-all type entry, leading directly to termination.
PADS = {0xA2B094:(0xA2B164,1),0xA2B110:(0xA2B174,0),0xA2B135:(0xA2B174,0),
        0xA2B14E:(0xA2B16C,1),0xA2B18B:(0xA2B195,1),0xA2B67D:(0xA2B83D,1),
        0xA2B7DD:(0xA2B835,1)}
# These call instructions are outside all protected ranges. Two calls
# terminate, two swap elements and are unreachable in end insertion.
UNCOVERED = {0xA2B167,0xA2B16F,0xA2B710,0xA2B747}


def actions(data,at,size):
    """Only the fixed unsigned call-table and indirect type format."""
    read = abi.flow.read_uleb
    check(data[at:at+2]==b"\xff\x9b","retain LSDA header")
    delta,at = read(data,at+2,len(data))
    stop = at+delta
    check(stop<=len(data) and data[at]==1,"retain call table encoding")
    length,at = read(data,at+1,stop)
    end = at+length
    check(end+6<=stop and data[end:end+2]==b"\x01\0" and
          not any(data[end+2:stop]),"retain catch-all type")
    prior,result = 0,[]
    while at<end:
        start,at = read(data,at,end)
        width,at = read(data,at,end)
        landing,at = read(data,at,end)
        action,at = read(data,at,end)
        check(prior<=start<start+width<=size and landing<size and
              (action==0 or action==1 and landing),"invalid retain call range")
        result.append((start,start+width,landing,action))
        prior = start+width
    return result


def personality(data,base,frame):
    cie = frame.cie
    aug = cie.augmentation_bytes
    check(cie["return_address_register"]==16 and cie["augmentation"]==b"zPLR" and
          len(aug)==7 and aug[0]==0x9b and aug[5:]==b"\x1b\x1b","retain personality")
    pc = base+cie.offset
    raw = data[pc:pc+4+cie["length"]]
    check(raw.count(aug)==1 and pc+raw.index(aug)+1+struct.unpack_from("<i",aug,1)[0]==
          abi.PERSONALITY,"retain personality address")


def bindings(image,elf):
    # Bind the actual null object and both sides of the counted pair.
    # Runtime checks compare full method addresses, not object identities.
    targets = {EMPTY:0x44F1468,0x44F1470:NAME,0x44F1528:COUNTED,0x44F1530:0xA2B1D0}
    for slot in (0x44F3300,0x4561B80,0x4586210):
        targets[slot],targets[slot+8] = STATIC,0xA35030
    names = {abi.PERSONALITY:(1,"__gxx_personality_v0")}
    for pc,external in ((0x8020D0,"__cxa_begin_catch"),(0x8028A0,"_ZSt9terminatev"),
                        (0x801890,"_Unwind_Resume"),(0x802200,"_Znam")):
        op = abi.decode(dis,image,pc)
        check(op.mnemonic=="jmp" and op.op_str.startswith("qword ptr [rip + "),"retain import")
        names[pc+op.size+op.disp] = (7,external)
    check(len(names)==5,"duplicated retain import")
    table = elf.get_section_by_name(".dynsym")
    required = set(names)|set(targets)
    for section in (".rela.dyn",".rela.plt"):
        for address,info,addend in struct.iter_unpack("<QQq",elf.get_section_by_name(section).data()):
            if address not in required:
                continue
            if address in names:
                kind,name = names.pop(address)
                check(info&0xffffffff==kind and table.get_symbol(info>>32).name==name and not addend,
                      "retain symbol",name)
            else:
                check(address in targets,"duplicate retain binding",hex(address))
                check(info==8 and targets.pop(address)==addend,"retain method",hex(address))
    check(not targets and not names,"missing retain bindings")


def cleanup(image):
    # Landing at 0xa2b174 owns the returned name iff it is not yet the
    # sentinel. There is no extra rollback of a modifier's refcount.
    at = take(image,0xA2B174,"mov rbx, rax","mov rdi, qword ptr [rsp + 0x10]")
    at = address(image,at,"rax",EMPTY)
    take(image,at,"cmp rdi, rax","je 0xa2b18d","mov rax, qword ptr [rdi]",
         "call qword ptr [rax]","mov rdi, rbx","call 0x801890")
    for pad,action in PADS.values():
        if action:
            take(image,pad,"mov rdi, rax","call 0x973af0")
    take(image,0x973AF0,"push rax","call 0x8020d0","call 0x8028a0")


def frames(stock,image):
    elf = ELFFile(io.BytesIO(image))
    bindings(image,elf)
    active, = [s for s in elf.iter_segments() if s["p_type"]=="PT_GNU_EH_FRAME"]
    hdr = elf.get_section_by_name(".eh_frame_hdr")
    check(active["p_vaddr"]==hdr["sh_addr"] and active.data()==hdr.data(),"active retain FDE table")
    table = unwind.index(elf)
    check(table==sorted(table),"unordered retain frames")
    base,info = unwind._info(elf)
    def lookup(pc):
        return table[bisect.bisect_right(table,(pc,1<<40))-1]
    calls = {}
    for start,end,depth in ((ENTRY,0xA2B19D,112),(INSERT,0xA2B845,96)):
        owner,offset = lookup(start)
        frame = info._parse_entry_at(offset-base)
        check(start==owner==frame["initial_location"] and
              end==start+frame["address_range"],"retain frame extent")
        expected = bytearray(stock[start:end])
        if start==ENTRY:
            for pc,stop in ((RETAIN,0xA2B0E8),(LINK,0xA2B11C)):
                expected[pc-start:stop-start] = image[pc:stop]
        check(expected==image[start:end],"unrelated retain changes")
        layout = abi.prologue(image,start)
        check(layout[0]==depth,"retain frame depth")
        personality(image,base,frame)
        entries = actions(image,frame.lsda_pointer,end-start)
        for op in dis.disasm(stock[start:end],start):
            if op.mnemonic!="call":
                continue
            pc = op.address
            point = pc+op.size-1
            check(lookup(point)==(start,offset) and unwind._state(frame,point)==layout,
                  "retain call unwinding",hex(pc))
            hits = [(start+pad if pad else None,act) for lo,hi,pad,act in entries
                    if lo<=point-start<hi]
            check(hits==([] if pc in UNCOVERED else [PADS.get(pc,(None,0))]),
                  "retain landing",hex(pc))
            calls[hex(pc)] = [hex(hits[0][0]) if hits[0][0] else None,hits[0][1]] if hits else []
        check(op.address+op.size==end,"retain frame decoding")
    check(len(calls)==20 and all(hex(p) in calls for p in (*PADS,*UNCOVERED)),"retain call set")
    return calls


def verify(stock,product,*,current=False):
    native(stock)
    insert(stock)
    shortcuts(product,current=current)
    for image in (stock,product):
        cleanup(image)
        for pc,n in ((NAME,4),(STATIC,4),(COUNTED,12),(0xA2B1D0,40),(0xA35030,1)):
            check(image[pc:pc+n]==stock[pc:pc+n],"changed method",hex(pc))
    calls = frames(stock,stock)
    check(calls==frames(stock,product),"changed retain unwind actions")
    return dict(stock=hashlib.sha256(stock).hexdigest(),release=hashlib.sha256(product).hexdigest(),
                fallback=dict(name="0xa2b0e8",modifier="0xa2b0e8",full="0xa2b0e8",
                              after_callbacks="0xa2b11c"),
                commit=["row+0:8","row+8:8","row+16:8","sentinel:8","row+24:4","row+28:1","length:4"],
                refcount=dict(method=hex(COUNTED),offset=180,width=4,atomic=True),
                cleanup="0xa2b174",landing_by_call=calls)


def negative(stock,product):
    """Change one fact at a time in a private copy, without touching either ELF."""
    # Fixture addresses are block-relative so the same counterexamples apply
    # to every variant whose retain/link bodies keep this instruction order.
    link = block(product,LINK)
    retain = block(product,RETAIN)
    tests = [
        (retain+0x20,0x73,0x77),  # prefetch one past end
        (retain+0x44,8,16),       # wrong name method
        (retain+0x58,88,96),      # release instead of retain
        (retain+0x5b,9,12),       # miss skips the name vtable reload
        (retain+0x64,0x83,0x87),  # accept an exactly full destination
        (retain+0x7d,16,24),      # fail to clear the name
        (retain+0x8f,32,16),      # overlap consecutive destination slots
        (retain+0x93,32,64),      # skip a source row
        (retain+0xa0,32,64),      # wrong final cursor
        (link+0x0e,0x83,0x87),    # no growth after a callback
        (link+0x25,48,40),        # pool pointer used as row data
        (link+0x42,0xEA,0xEB),    # install the wrong sentinel
        (link+0x58,20,16),        # publish length over capacity
    ]
    changed = bytearray(product)
    count = 0
    def reject(fn,pc,before,after):
        nonlocal count
        check(changed[pc]==before,"wrong negative fixture",hex(pc))
        changed[pc] = after
        try:
            fn(changed)
        except ValueError:
            count += 1
        else:
            raise AssertionError("accepted altered retain flow",hex(pc))
        finally:
            changed[pc] = before
    shortcuts(changed)
    for row in tests:
        reject(shortcuts,*row)
    original = frames(stock,changed)
    reject(lambda data:frames(stock,data),0x43103BC,0xB4,0xB5)
    check(original["0xa2b135"]==["0xa2b174",0],"cleanup control")
    cleanup(changed)
    reject(cleanup,0xA2B186,0x74,0x75)
    changed = bytearray(stock)
    native(changed)
    insert(changed)
    reject(native,0xA2B1C3,0xF0,0x90)  # remove LOCK
    reject(insert,0xA2B694,5,4)
    reject(insert,0xA2B6B8,28,29)
    reject(insert,0xA2B5FA,0xF2,0xF3)
    return count


if __name__=="__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original",type=Path)
    parser.add_argument("v9",type=Path)
    parser.add_argument("--negative",action="store_true")
    args = parser.parse_args()
    original,product = args.original.read_bytes(),args.v9.read_bytes()
    report = verify(original,product)
    if args.negative:
        print("rejected",negative(original,product),"counterexamples",file=sys.stderr)
    print(json.dumps(report,indent=2))
