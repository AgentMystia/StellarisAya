"""Specialize the two calls before a save progress sample.

Follow the actual save-session installation. The application constructor
also creates a session, but 171c630 explicitly replaces it before polling.
The CDummyServer poll is a single RET. A live transport dispatch is a
different case, even if the two poll wrappers look identical.
"""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from capstone.x86_const import X86_REG_RBX, X86_REG_R15
from elftools.elf.elffile import ELFFile
import unicorn as u
from unicorn import x86_const as reg

if __package__:
    from . import command_order as co
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import command_order as co

check,expect,reach = co.check,co.expect,co.reach
LAUNCH,GET,POLL = 0x171C630,0x171CE8F,0x171CE97
FRONT,APP,SESSION = 0x45B5D40,0x44ECE80,0x4787F48
PROXY,NETWORK,DUMMY = 0x478C138,0x478C018,0x478C258
STEAM,NAKAMA = 0x47BA828,0x47BADB0
TYPES = {
    FRONT:(0x45B5E80,0x3916AD0,"14CFrontEndIdler"),
    APP:(0x44ECF58,0x3859C00,"16CGameApplication"),
    SESSION:(0x4787F90,0x3A76138,"8CSession"),
    PROXY:(0x478C390,0x3A7B71A,"12CProxyServer"),
    NETWORK:(0x478C378,0x3A7B709,"14CNetworkServer"),
    DUMMY:(0x478C3A8,0x3A7B729,"12CDummyServer"),
    STEAM:(0x47BA8E0,0x3B0EC08,"16CSteamNetContext"),
    NAKAMA:(0x47BAE90,0x3B0F754,"17CNakamaNetContext"),
}
SLOTS = {APP+0x78:0xA042A0,APP+0x80:0x9FE720,FRONT+0x98:0x171DC70,
         FRONT+0x118:0x171AA10,DUMMY+0x40:0x2FB4440,PROXY+0x40:0x2FB0750,
         NETWORK+0x40:0x2FAB800,STEAM+0x20:0x3686B00,NAKAMA+0x20:0x3688D70}


def bindings(data,elf):
    required = SLOTS.copy()
    for table,(typeinfo,address,name) in TYPES.items():
        required[table-8] = typeinfo
        required[typeinfo+8] = address
        check(data[address:address+len(name)+1]==name.encode()+b"\0","reader receiver type")
    for slot,kind,target in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data()):
        if slot in required:
            check(kind==8 and required.pop(slot)==target,"reader receiver binding")
    check(not required,"missing reader binding")
    plt = elf.get_section_by_name(".rela.plt")
    syms = elf.get_section(plt["sh_link"])
    for pc,name in ((0x800D70,"gettimeofday"),(0x801B50,"_ZNSt6chrono3_V212steady_clock3nowEv"),
                    (0x801F30,"_Znwm")):
        i = co.decode(data,pc)
        check(i.mnemonic=="jmp" and i.op_str.startswith("qword ptr [rip + ") and
              [(r["r_info_type"],syms.get_symbol(r["r_info_sym"]).name) for r in plt.iter_relocations()
               if r["r_offset"]==pc+i.size+i.disp]==[(7,name)],"prefix import")


def path(data,end,start,stop,points=(),**definitions):
    """Dominance and reaching writes on every ordinary route to stop."""
    code,g,h = co.graph(data,start,end(start))
    scope = reach(start,g)&reach(stop,h)
    check(stop in scope,("missing reader path",hex(stop)))
    for point in points:
        check(stop not in reach(start,{k:g[k] for k in scope if k!=point}),
              ("reader bypass",hex(point)))
    for r,sites in definitions.items():
        actual = {pc for pc in scope if co.writes(co.decode(data,pc),r)}
        check(actual==set(sites),("lost receiver",r,hex(start)))
    return code,g,h


def stores(data,end,start,base,field,size,expected,required):
    code,g,h = co.graph(data,start,end(start))
    ret, = [p for p in reach(start,g) if code[p]=="ret"]
    scope = reach(start,g)&reach(ret,h)
    actual = {pc for pc in scope if co.direct_writes(co.decode(data,pc),base,field,field+size)}
    check(actual==set(expected),("receiver field stores",hex(start)))
    check(ret not in reach(start,{p:g[p] for p in scope if p!=required}),"constructor bypass")


def frontend(data,end):
    # Constructor arguments and global receiver. These are witnessed
    # origins, not an assertion that the receiver cannot be replaced.
    expect(data,0x9F6C14,"mov r15, rdi")
    expect(data,0x9F6CA4,"lea rax, [rip + 0x3af61d5]","mov qword ptr [r15], rax")
    path(data,end,0x9F6C00,0x9F6CAB,(0x9F6CA4,),r15=[0x9F6C14])
    expect(data,0x9F9B41,"mov r14, rdi")
    expect(data,0x9FA2A7,"mov rcx, r14","call 0x17189c0")
    path(data,end,0x9F9B30,0x9FA2AA,(0x9FA2A7,),r14=[0x9F9B41])
    expect(data,0x17189CE,"mov rbx, rdi","mov r8d, 1","call 0xb813a0",
           "lea rax, [rip + 0x2e9d35d]","mov qword ptr [rbx], rax")
    expect(data,0xB813B1,"mov r13, rcx","mov r15, rdx","mov rbp, rsi","mov rbx, rdi")
    expect(data,0xB81436,"mov qword ptr [rbx + 0x140], r13")
    path(data,end,0xB813A0,0xB81436,(0xB813B1,),r13=[0xB813B1],rbx=[0xB813BA])
    expect(data,0x171DC79,"mov r14, rdi")
    expect(data,0x171DCBE,"mov rdi, r14","call 0xb85790")
    path(data,end,0x171DC70,0x171DCC1,(0x171DCBE,),r14=[0x171DC79])
    expect(data,0xB85790,"mov qword ptr [rip + 0x3f49769], rdi")
    # Default mode at frontend +250 +30 +80. An external descriptor
    # or a prior write to this field must be handled by the actual mode.
    expect(data,0x1718A25,"lea r15, [rbx + 0x250]","mov rdi, r15",
           "mov qword ptr [rsp + 0x20], r14","call 0x13d6560")
    expect(data,0x13D658D,"lea r15, [rdi + 0x30]","mov rdi, r15","call 0x2f0c240")
    expect(data,0x2F0C251,"mov rbx, rdi")
    expect(data,0x2F0C28B,"mov dword ptr [rbx + 0x80], 2")
    path(data,end,0x17189C0,0x1718A34,(0x17189D7,0x1718A25),rbx=[0x17189CE])
    path(data,end,0x2F0C240,0x2F0C28B,(0x2F0C251,),rbx=[0x2F0C251])
    stores(data,end,0x9F6C00,X86_REG_R15,0,8,[0x9F6CAB],0x9F6CAB)
    stores(data,end,0x2F0C240,X86_REG_RBX,0x80,4,[0x2F0C28B],0x2F0C28B)
    stores(data,end,0x13D6560,X86_REG_RBX,0xB0,4,[],0x13D6594)
    stores(data,end,0x17189C0,X86_REG_RBX,0x300,4,[],0x1718A34)
    expect(data,0x171AA21,"mov r15, rdi")
    expect(data,0x171C147,"lea rdx, [r15 + 0x250]","lea rsi, [rsp + 0xf0]",
           "mov rdi, r15","call 0x171c630")
    path(data,end,0x171AA10,0x171C159,(0x171C147,),r15=[0x171AA21])
    expect(data,0x171E45E,"mov rbp, rdi")
    expect(data,0x171E4C9,"lea rdx, [rbp + 0x250]","mov rdi, rbp","mov rsi, rbx","call 0x171c630")
    path(data,end,0x171E450,0x171E4D6,(0x171E4C9,),rbp=[0x171E45E])
    expect(data,0x20D7803,"add r14, 0x320","lea rsi, [rsp + 0x30]",
           "mov rdx, r14","call 0x171c630")


def install(data,end):
    expect(data,0x171C641,"mov rbx, rdx","mov r14, rsi","mov r13, rdi")
    expect(data,0x171C67D,"lea rbp, [r13 + 0x250]","cmp rbp, rbx","je 0x171c6df")
    expect(data,0x171C6AF,"lea rdi, [r13 + 0x280]","lea rsi, [rbx + 0x30]","call 0x17221a0")
    expect(data,0x171C6DF,"mov qword ptr [rsp + 0x240], rbp","xor edi, edi","call 0xb86930",
           "mov edi, 0xa48","call 0x801f30","mov rbp, rax","add rbx, 0x30","mov rdi, rax",
           "mov rsi, rbx","call 0x2f045a0","mov esi, 0x1f0","add rsi, qword ptr [r13 + 0x140]",
           "mov rdi, rbp","call 0x2f09f80","mov rdi, rbp","call 0xb86930")
    path(data,end,LAUNCH,0x171C705,(0x171C67D,0x171C6DF),rbx=[0x171C641,0x171C6FB],r13=[0x171C647])
    c,g,h = path(data,end,LAUNCH,POLL,(0x171C6E9,0x171C705,0x171C721,0x171CBC1,GET))
    co.unique_path(c,h,0x171C6DF,0x171C721)
    check({pc for pc in reach(LAUNCH,g)&reach(POLL,h) if c[pc]=="call 0xb86930"}
          =={0x171C6E9,0x171C721},"extra session install")
    expect(data,0xB86930,"lea rax, [rip + 0x3f485c9]","mov rax, qword ptr [rax]","test rax, rax",
           "je 0xb86955","mov rsi, rdi","mov rdi, qword ptr [rax + 0x140]",
           "mov rax, qword ptr [rdi]","mov rax, qword ptr [rax + 0x80]","jmp rax","ret")
    expect(data,0x9FE720,"push r14","push rbx","push rax","mov r14, rsi","mov rbx, rdi",
           "mov rdi, qword ptr [rdi + 0x448]","test rdi, rdi","je 0x9fe752","test r14, r14",
           "je 0x9fe74c","call 0x2eb6ee0","mov rdi, qword ptr [rbx + 0x448]","test rdi, rdi",
           "je 0x9fe752","mov rax, qword ptr [rdi]","call qword ptr [rax + 8]",
           "mov qword ptr [rbx + 0x448], r14","add rsp, 8","pop rbx","pop r14","ret")


def session(data,end):
    expect(data,0x2F045AE,"mov r13, rsi","mov rbx, rdi")
    expect(data,0x2F045E1,"lea rax, [rip + 0x1883960]","mov qword ptr [rdi], rax")
    expect(data,0x2F045FA,"mov qword ptr [rdi + 0x60], 0")
    path(data,end,0x2F045A0,0x2F04992,(0x2F045E1,0x2F048B7,0x2F04967),
         r13=[0x2F045AE],rbx=[0x2F045B1])
    expect(data,0x2F0C8D0,"mov eax, dword ptr [rdi + 0x80]","ret")
    expect(data,0x2F048B7,"mov rdi, r13","call 0x2f0c8d0","cmp eax, 2","jne 0x2f048de",
           "mov edi, 0x170","call 0x801f30","mov rbp, rax","mov rdi, rax","mov rsi, rbx",
           "call 0x2fb31c0","jmp 0x2f04927","mov rdi, r13","call 0x2f0c8d0",
           "test eax, eax","je 0x2f04934","mov rdi, r13","call 0x2f0c8d0",
           "cmp eax, 1","jne 0x2f04967","mov edi, 0x180","call 0x801f30","mov rbp, rax",
           "lea rdx, [r13 + 0x20]","mov ecx, dword ptr [rbx + 0x114]",
           "mov r8d, dword ptr [rbx + 0x118]","mov r9d, dword ptr [rbx + 0x11c]",
           "mov rdi, rax","mov rsi, rbx","call 0x2faa360","mov qword ptr [rbx + 0x60], rbp",
           "mov dword ptr [rbx + 0x50], 4","jmp 0x2f04967","mov edi, 0x2a0","call 0x801f30",
           "mov r15, rax","lea rdx, [r13 + 0x20]","mov r8d, dword ptr [rbx + 0x118]",
           "mov r9d, dword ptr [rbx + 0x11c]","mov rdi, rax","mov rsi, rbx","mov ecx, 1",
           "call 0x2faea70","mov qword ptr [rbx + 0x60], r15","mov rdi, r13","call 0x2f0c8a0",
           "mov dword ptr [rbx + 0x58], eax","mov r15, qword ptr [rbx + 0x60]",
           "mov rdi, r13","call 0x2f0c8d0","mov ebp, eax","mov rdi, r13","call 0x2f0c8a0",
           "mov rdi, rbx","mov rsi, r15","mov edx, ebp","mov ecx, eax","call 0x2f04cf0")
    expect(data,0x2F04D01,"mov r15, rsi","mov rbx, rdi")
    expect(data,0x2F04E37,"mov qword ptr [rbx + 0x60], r15","mov qword ptr [r15 + 0x88], rbx")
    path(data,end,0x2F04CF0,0x2F04E37,(0x2F04D01,),r15=[0x2F04D01],rbx=[0x2F04D04])
    path(data,end,0x2F04CF0,0x2F04F32,(0x2F04E37,))
    stores(data,end,0x2F045A0,X86_REG_RBX,0x60,8,[0x2F04927,0x2F04963],0x2F04992)
    stores(data,end,0x2F04CF0,X86_REG_RBX,0x60,8,[0x2F04E37],0x2F04E37)
    modes = {}
    for mode,ctor,move,point in ((0,0x2FAEA70,0x2FAEA81,PROXY),(1,0x2FAA360,0x2FAA36E,NETWORK),
                                 (2,0x2FB31C0,0x2FB31C9,DUMMY)):
        expect(data,move,"mov rbx, rdi","call 0x2fa9850",f"lea rax, [rip + {point-move-15:#x}]",
               "mov qword ptr [rbx], rax")
        stores(data,end,ctor,X86_REG_RBX,0,8,[move+15],move+15)
        modes[str(mode)] = dict(server=TYPES[point][2].lstrip("0123456789"),table=hex(point),
                                poll=hex(SLOTS[point+0x40]))
    return modes


def poll(data):
    expect(data,0x171CE82,"mov al, byte ptr [rax + 0x2c]","and al, 0xfe","cmp al, 2",
           "je 0x171d033","call 0xb86960","mov rdi, rax","call 0x2f090c0",
           "movss xmm0, dword ptr [rsp + 0xc]","mulss xmm0, dword ptr [rip + 0x215bf42]",
           "movss dword ptr [rsp + 0xc], xmm0","call 0xe37720","mov esi, dword ptr [rsp + 0x50]")
    expect(data,0xB86960,"lea rax, [rip + 0x3f48599]","mov rax, qword ptr [rax]","test rax, rax",
           "je 0xb8697c","mov rdi, qword ptr [rax + 0x140]","mov rax, qword ptr [rdi]",
           "jmp qword ptr [rax + 0x78]","xor eax, eax","ret")
    expect(data,0xA042A0,"mov rax, qword ptr [rdi + 0x448]","ret")
    expect(data,0x2F090C0,"mov rdi, qword ptr [rdi + 0x60]","mov rax, qword ptr [rdi]",
           "jmp qword ptr [rax + 0x40]")
    expect(data,0x2FB4440,"ret")
    for pc in (0x2FAB800,0x2FB0750):
        expect(data,pc,"mov rdi, qword ptr [rdi + 0x80]","jmp 0x3685120")
    expect(data,0x3685120,"test rdi, rdi","je 0x368512b","mov rax, qword ptr [rdi]",
           "jmp qword ptr [rax + 0x20]","ret")


def contexts(data,end):
    # The context factory can consult the command registry during
    # construction. Its lookup is not a poll or a pending command drain.
    expect(data,0x2FA9906,"call 0x2eb6ee0","mov rax, qword ptr [rax + 0x438]",
           "mov r8d, dword ptr [rax + 0x10]","cmp r8, 3","ja 0x2fa9a4c",
           "lea rax, [rip + 0xad1cd1]","movsxd rcx, dword ptr [rax + r8*4]",
           "add rcx, rax","jmp rcx")
    table = 0x3A7B5F8
    check([table+n for n in struct.unpack_from("<4i",data,table)]==
          [0x2FA9A52,0x2FA9930,0x2FA9A52,0x2FA9989],"context selectors")
    # Values 0 and 2 fall straight through without redefining R8D.
    expect(data,0x2FA9A52,"lea rsi, [rip - 0x239]","lea rdx, [rip - 0x230]",
           "lea rcx, [rip - 0x227]","mov rdi, rbx","call 0x3684050",
           "mov qword ptr [rbx + 0x80], rax")
    expect(data,0x3684050,"push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0xb0","mov r14, rcx","mov r12, rdx","mov r13, rsi","mov rbx, rdi")
    expect(data,0x368406C,"cmp r8d, 3","je 0x368409f","cmp r8d, 1","jne 0x36841d7",
           "mov edi, 0x1c0","call 0x801f30","mov r15, rax","mov rdi, rax","mov rsi, rbx",
           "mov rdx, r13","mov rcx, r12","mov r8, r14","call 0x3685ed0","jmp 0x36840c0",
           "mov edi, 0x58","call 0x801f30","mov r15, rax","mov rdi, rax","mov rsi, rbx",
           "mov rdx, r13","mov rcx, r12","mov r8, r14","call 0x3688b80")
    path(data,end,0x3684050,0x36841DA,(0x368406C,),r15=[0x3684086,0x36840A9,0x36841D7])
    expect(data,0x36841D5,"jmp 0x36841da","xor r15d, r15d","mov rax, r15",
           "add rsp, 0xb0","pop rbx","pop r12","pop r13","pop r14","pop r15","ret")
    expect(data,0x3685EF5,"lea rax, [rip + 0x113492c]","mov qword ptr [rdi], rax")
    expect(data,0x3688B87,"lea rax, [rip + 0x1132222]","mov qword ptr [rdi], rax")
    # A disabled context still records a clock sample. Do not equate it
    # to the no-write dummy poll. The enabling byte may change after init.
    expect(data,0x3686236,"mov word ptr [rbp + 0x1b8], 0","mov rax, qword ptr [rbp]",
           "mov rdi, rbp","call qword ptr [rax + 0x10]")
    expect(data,0x3686A93,"mov byte ptr [rbx + 0x1b8], al")
    expect(data,0x3686B00,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x1d8","mov r13, rdi","lea rdi, [rsp + 0x48]","xor esi, esi",
           "call 0x800d70","imul ecx, dword ptr [rsp + 0x48], 0x3e8",
           "movabs rax, 0x20c49ba5e353f7cf","imul qword ptr [rsp + 0x50]",
           "mov rax, rdx","shr rax, 0x3f","shr rdx, 7","add edx, eax","add edx, ecx",
           "mov dword ptr [r13 + 0x194], edx","cmp byte ptr [r13 + 0x1b8], 0","je 0x3687270")
    expect(data,0x3687270,"add rsp, 0x1d8","pop rbx","pop r12","pop r13","pop r14",
           "pop r15","pop rbp","ret")
    expect(data,0x3688D70,"push rbp","push r15","push r14","push r13","push r12","push rbx",
           "sub rsp, 0x18","mov r13, rdi","call 0x801b50")
    expect(data,0x3688F7F,"call 0x36aff90","mov rdi, rax","call 0x36b09b0","call 0x36aff90",
           "mov rdi, rax","call 0x36b1e10")
    path(data,end,0x3688D70,0x3688FBC,(0x3688F87,0x3688F94))
    return dict(null_context_selectors=[0,2],null_return="0x368512b",
                clock_write="0x3686b46",clock_field="0x194",
                disabled_return="0x3687281",enable_field="0x1b8",later_setter="0x3686a93",
                open=["0x3686b5b","0x3688d70"])


def controls(data):
    """Run the two wrappers using synthetic non-overlapping objects.

    There is no mapped console, progress state or row table. Stop before
    all live transport implementations, the progress calculation or resume.
    """
    vm = u.Uc(u.UC_ARCH_X86,u.UC_MODE_64)
    for page in (0x171C000,0x171D000,0xB86000,0xA04000,0x2F09000,0x2FB4000,
                 0x2FAB000,0x2FB0000,0x3685000,0x3686000,0x3688000):
        vm.mem_map(page,4096,u.UC_PROT_EXEC|u.UC_PROT_READ)
        vm.mem_write(page,bytes(data[page:page+4096]))
    for page in (0x44EC000,0x478C000,0x47BA000,0x4ACE000):
        vm.mem_map(page,4096,u.UC_PROT_READ)
    base = 0x10000000
    vm.mem_map(base,0x3000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    frontend,app,session,server,context,node,stack = (base+p for p in
        (0,0x300,0x900,0x1400,0x1800,0x1A00,0x2F00))
    def put(addr,value):
        vm.mem_write(addr,struct.pack("<Q",value))
    for point in (APP+0x78,DUMMY+0x40,NETWORK+0x40,PROXY+0x40,STEAM+0x20,NAKAMA+0x20):
        put(point,SLOTS[point])
    put(0x4ACEF00,frontend)
    put(frontend+0x140,app)
    put(app,APP)
    put(app+0x448,session)
    put(session+0x60,server)
    writes = []
    vm.hook_add(u.UC_HOOK_MEM_WRITE,lambda cpu,op,addr,size,value,user:writes.append((addr,size)))
    vm.ctl_exits_enabled(True)
    vm.ctl_set_exits([0x171CE9C,0x171D033,0x3686B00,0x3688D70])
    results = {}
    for name,state,vptr,backend,stop in (
        ("completed",2,DUMMY,0,0x171D033),("dummy_queued",0,DUMMY,NAKAMA,0x171CE9C),
        ("dummy_running",1,DUMMY,STEAM,0x171CE9C),("empty_proxy",1,PROXY,0,0x171CE9C),
        ("empty_network",1,NETWORK,0,0x171CE9C),("live_proxy",1,PROXY,STEAM,0x3686B00),
        ("live_network",1,NETWORK,NAKAMA,0x3688D70)):
        put(server,vptr)
        put(server+0x80,context if backend else 0)
        put(context,backend)
        vm.mem_write(node+0x2C,bytes([state]))
        vm.reg_write(reg.UC_X86_REG_RAX,node)
        vm.reg_write(reg.UC_X86_REG_RSP,stack)
        writes.clear()
        vm.emu_start(0x171CE82,0,count=36)
        check(vm.reg_read(reg.UC_X86_REG_RIP)==stop,"prefix stop")
        check(writes==([] if state==2 else [(stack-8,8)]*2),"prefix side effect")
        results[name] = hex(stop)
    return results


def inspect(data):
    elf = ELFFile(io.BytesIO(data))
    idx = dict(co.patch.unwind.index(elf))
    addr,info = co.patch.unwind._info(elf)
    def end(pc):
        frame = info._parse_entry_at(idx[pc]-addr)
        check(frame["initial_location"]==pc,"prefix frame")
        return pc+frame["address_range"]
    bindings(data,elf)
    frontend(data,end)
    install(data,end)
    poll(data)
    return dict(get=hex(GET),poll=hex(POLL),receiver_slot="0x4acef00",
                session_install="0x171c721",default_store="0x2f0c28b",default_mode=2,
                internal=["0x171c159","0x171e4d6"],external="0x20d7812",
                modes=session(data,end),contexts=contexts(data,end),controls=controls(data))


def verify(stock,product):
    result = inspect(stock)
    check(result==inspect(product),"different reader prefix")
    return dict(stock=hashlib.sha256(stock).hexdigest(),v9=hashlib.sha256(product).hexdigest(),
                **result,scope="Live registered frontend and application, stable session after "
                "installation, valid immutable mode during construction, ordinary SysV and "
                "non-aliasing fields. Mode 2 only follows from an unchanged default or actual "
                "descriptor value. Both prefix calls are read-only outside private stack on "
                "that route. No lock, progress observation or pending command dispatch there. "
                "Active transport callbacks, other poll calls and independent tasks remain open.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(p).read_bytes() for p in sys.argv[1:])),indent=2))
