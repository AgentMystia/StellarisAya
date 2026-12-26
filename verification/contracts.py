"""Check the original continuations at each edit against their scratch sets."""
import struct

from capstone import CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM

# Hit and fallback can rejoin at different points in the caller. Intentionally
# live outputs (e.g. the initial Newton estimate or loaded getter byte) are
# checked by year.py. The assembly changes other registers only as listed.
VOLATILE = 'rax rcx rdx rdi rsi r8 r9 r10 r11'
VECTORS = ' '.join(f'xmm{i}' for i in range(16))
CALLER = f'{VOLATILE} {VECTORS}'
NAME_SCRATCH = f'{CALLER} rbp r12 r13 r15'
# The scalar serial searches touch only the stock registers and flags.
# A SIMD serial build also dirties these scratch registers.
SERIAL_SCRATCH = 'r10 xmm0 xmm1 xmm2'
# Serial searches that use the full-block SSE2 composition in a SIMD build.
SERIAL_SIMD = {
    "flag", "econ_category", "econ_resource", "combine", "scale", "ship_a",
    "ship_b", "cap_dd", "cap_de", "cap_fc", "cap_179", "cost_1", "cost_2",
    "cost_3", "cost_4", "cost_5", "scan_11e3870", "scan_1730e70",
}


def simd_sites(version):
    if version == "v20":
        return set()
    return SERIAL_SIMD - {"flag"} if version == "v19" else SERIAL_SIMD


PER_SITE = {
    'extract': ('xmm1',)*2,
    'append': (CALLER, 'rdx xmm1'),
    'rarity': (NAME_SCRATCH, NAME_SCRATCH + ' r14'),
}
SCRATCH = {
    'filter': ('rcx rdx rdi rsi r8 r9 r10 r11 xmm0 xmm1 xmm2 xmm3 xmm4 xmm5',)*2,
    'links': (CALLER, ''),
    'read_ahead': ('',''),
    'roots': ('rax rsi','rax rsi'),
    'ui_hint': ('',''),
    # The window read-ahead rejoins the stock JNE with the stock flags, so
    # flags are not scratch here; only the three dead registers are.
    'ui_prefetch': ('rdx rcx rsi','rdx rcx rsi'),
    'logic': ('rcx rdx r8','rcx rdx r8'),
    'mark': ('',''),
    'visibility': ('rcx rdx','rcx rdx'),
    'validate': ('rcx rdx r8','rcx rdx r8'),
    'merge_append': (CALLER + ' rbx', 'rdx'),
    'retain': ('rcx rdx r8 r9','rax rcx rdx r8 r9'),
}
# Integer parameter registers for calls at which the target could observe
# a scratch register. These are the native call PCs and the actual call
# signatures, not the set of all volatile registers.
ARGUMENTS = {
    # Integer-only calls reached from native lookup exits. Use a superset
    # of input registers for cost helpers, including the hidden result.
    0xA3802B:'rdi rsi rdx',
    0xDE0B23:'rdi rsi', 0xDE1B70:'rdi rsi',
    0xDE0D63:'rdi rsi', 0xDE1DBD:'rdi rsi',
    0x12E83A4:'rdi rsi rdx rcx r8 r9', 0x12E8967:'rdi rsi rdx rcx r8 r9',
    0x1528E5B:'rdi rsi rdx rcx r8 r9', 0x15290E7:'rdi rsi rdx rcx r8 r9',
    0x14E7A9D:'rdi rsi rdx rcx', 0x14E7C7F:'rdi rsi rdx rcx',
    0x14E7E78:'rdi', 0x14E8048:'rdi rsi', 0x14E81B8:'rdi rsi rdx',
    0x14E872A:'rdi',
    0x12C1B76:'rdi', 0x14E7938:'rdi', 0x14E7D4C:'rdi',
    0x14E82AC:'rdi', 0x14E853C:'rdi',
    0x107624D:'rdi', 0x107625E:'rdi rsi', 0x1076298:'rdi rsi rdx',
    0x1076170:'rdi', 0x107617E:'rdi', 0x1076195:'rdi rsi', 0x10761A0:'rdi rsi',
    0x1076221:'rdi rsi rdx',
    0x10761CC:'rdi rsi rdx rcx r8',  # release first_named, five integer inputs
    0xA2AE48:'rdi rsi rdx', 0xA2AE5A:'rdi rsi rdx',
    0xA2B0EB:'rdi', 0xA2B110:'rdi rsi', 0xA2B14E:'rdi',
    0xA37D2D:'rdi rsi rdx', 0xA37D4C:'rdi rsi rdx rcx',
    0xA37E7D:'rdi',  # optional modifier name clone, vtable slot 1
    0xA37F16:'rdi rsi',  # retain modifier and its pool, vtable slot 11
    0x1248F55:'rdi', 0x1248F8B:'rdi rsi', 0x1248F9E:'rdi rsi',
    0x124AE90:'rdi rsi', 0x2D753E4:'rdi rsi', 0x2D75417:'rdi rsi',
    0x3613741:'rdi', 0x361375B:'rdi',
    0x361384F:'rdi rsi', 0x361385C:'rdi', # clip rectangle setter, object query
    0xE9D77A:'rdi rsi',
    # Window-update loop reached from the stock loop head with rdx/rcx dirty.
    0x360DA54:'rdi rsi',  # the row's vtable +0x40 update, (row, context)
    0x360DAAA:'rdi',  # 0x3617770, the previous focused row [r14+0x1f8]
    0x360DAC9:'rdi',  # vtable +0xc8 of the focused row
    0x360DB16:'rdi',  # 0x353d330, the next list node
}


def verify_specializations(dis, raw, elf, sites):
    """Check the actual callees and fixed operands used by the shortcuts."""
    # The primary CStaticModifier vtable and its null-object specialization.
    # The loader adds the same PIE base to each R_X86_64_RELATIVE addend.
    required = {0x4561AF0 + 16: 0x118E730, 0x44F3270 + 16: 0xA34FE0}
    relocs = struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
    actual = [(address, kind, value) for address, kind, value in relocs if address in required]
    assert sorted(actual) == sorted((a, 8, v) for a, v in required.items()), actual
    # These fast paths would be unsound for a method with observable effects.
    identity = ("mov rax, rdi", "ret")
    leaves = {
        0x118E730: ("cmp byte ptr [rdi + 0x71], 0", "sete al", "ret"),
        0xA34FE0: ("xor eax, eax", "ret"),
        0xA28530: identity,
        0xA35020: identity,
        0xA35030: ("ret",),
        0x1E9BD00: ("mov al, byte ptr [rdi + 0xb9]", "ret"),
    }
    for pc, expected in leaves.items():
        instructions = dis.disasm(raw[pc:pc+16], pc, count=len(expected))
        body = tuple((i.mnemonic + " " + i.op_str).rstrip() for i in instructions)
        assert body == expected, (hex(pc), body)
    keys = {"cap_dd": 0xdd, "cap_de": 0xde, "cap_fc": 0xfc, "cap_179": 0x179}
    for name, key in keys.items():
        pc = sites[name][1]
        ins = next(dis.disasm(raw[pc:pc+15], pc, count=1))
        assert ins.mnemonic == "cmp" and ins.operands[0].size == 4
        assert ins.operands[1].type == X86_OP_IMM and ins.operands[1].imm == key, name
    print("checked 2 relocated validity slots, 6 pure methods and 4 native capacity keys")


# Track bits 0..7, 8..15, 16..31, 32..63 separately. A write to EAX
# clears the upper half. AL, AH and AX leave the other groups untouched.
ALIASES = {
    'rax': ('eax','ax','al','ah'), 'rbx': ('ebx','bx','bl','bh'),
    'rcx': ('ecx','cx','cl','ch'), 'rdx': ('edx','dx','dl','dh'),
    'rdi': ('edi','di','dil'), 'rsi': ('esi','si','sil'),
    'rbp': ('ebp','bp','bpl'), 'rsp': ('esp','sp','spl'),
    **{f'r{i}':(f'r{i}d',f'r{i}w',f'r{i}b') for i in range(8,16)},
}
PARTS = {}
for full, aliases in ALIASES.items():
    PARTS[full] = (full, '0123')
    for alias, parts in zip(aliases, ('012','01','0','1')):
        PARTS[alias] = (full, parts)


def register(name):
    """Return the full integer register for any supported alias."""
    return PARTS[name][0] if name in PARTS else name


def units(name, write=False):
    if name in ('eflags','rflags','flags'):
        return {'flags'}
    if name.startswith(('xmm','ymm','zmm')):
        return {f'xmm{name[3:]}.{i}' for i in range(4)}
    if name not in PARTS:
        return {name}
    full, parts = PARTS[name]
    if write and parts=='012':
        parts = '0123'
    return {full+'.'+p for p in parts}


def expand(names):
    return set().union(*(units(name) for name in names.split()))


def access(i):
    """Register parts observed and definitely replaced by one instruction."""
    read, write = i.regs_access()
    uses = set().union(*(units(i.reg_name(r)) for r in read))
    if i.mnemonic == 'nop':
        # Multi-byte NOPs encode a ModRM but do not read it.
        uses.clear()
    defs = set()
    for r in write:
        name = i.reg_name(r)
        changed = units(name,write=True)
        # Capstone 5 reports a write to EAX for accumulator TEST A9.
        # Neither TEST nor CMP writes an input register, including its
        # high half. A spurious 32-bit definition could hide later use.
        if i.mnemonic in ("test","cmp") and "flags" not in changed:
            continue
        if 'flags' in changed:
            if i.mnemonic in ('add','sub','cmp','and','or','xor','test'):
                defs.add('flags')
        elif not i.mnemonic.startswith('cmov'):
            if name.startswith('xmm') and i.mnemonic not in (
                    'movd','movq','movdqa','movdqu','movaps','movups','movapd','movupd',
                    'pxor','xorps','xorpd'):
                # Partial vector writes cannot kill a full register.
                continue
            defs.update(changed)
    if i.mnemonic == 'movhlps':
        # Only the high 64 bits of src are consumed. The high half of
        # dst survives unchanged, including any pending difference.
        dst, src = i.op_str.split(', ')
        uses = {src+'.2',src+'.3'}
        defs.update({dst+'.0',dst+'.1'})
    elif i.mnemonic in ('movd','movq') and i.op_str.split(', ')[-1].startswith('xmm'):
        src = i.op_str.split(', ')[-1]
        uses -= {src+'.2',src+'.3'}
        if i.mnemonic == 'movd':
            uses.discard(src+'.1')
    if i.mnemonic in ('xor','pxor','xorps','xorpd') and len(set(i.op_str.split(', ')))==1:
        uses.clear()
    return uses, defs


def inspect(dis, raw, pc, names, label, flags=True):
    """Walk every continuation until each dirty register is replaced.

    Flags count as dirty unless the edit hands the stock flags to a stock
    consumer, as the window read-ahead does with the original JNE.
    """
    pending = [(pc, frozenset(expand(names) | ({'flags'} if flags else set())))]
    seen = set()
    while pending:
        at, dirty = pending.pop()
        if not dirty or (at,dirty) in seen:
            continue
        seen.add((at,dirty))
        i = next(dis.disasm(raw[at:at+15],at,count=1))
        uses, defs = access(i)
        if i.mnemonic == 'call':
            if dirty-{'flags'}:
                assert at in ARGUMENTS, (label,hex(at),'unknown call args',dirty)
                uses.update(expand(ARGUMENTS[at]))
            defs.update(expand(CALLER) | {'flags'})
        assert not dirty & uses, (label,hex(at),i.mnemonic,i.op_str,dirty & uses)
        if i.group(CS_GRP_RET):
            assert not dirty & expand('rax rbx rbp r12 r13 r14 r15'), (label,hex(at),dirty)
            continue
        after = dirty-defs
        if i.group(CS_GRP_JUMP):
            assert i.operands[0].type == X86_OP_IMM
            pending.append((i.operands[0].imm,after))
        if i.mnemonic != 'jmp':
            pending.append((at+i.size,after))
    return len(seen)


def verify(dis, raw, actual, name, site, *, simd=False):
    kind, _, _, hit, miss = site
    if name in PER_SITE:
        first, second = PER_SITE[name]
    elif kind == "serial_scans":
        first = second = SERIAL_SCRATCH if simd else ""
    elif kind in SCRATCH:
        first, second = SCRATCH[kind]
    else:
        # Include the additional XMM5 scratch used by the audit code.
        first = second = 'r10 xmm0 xmm1 xmm2 xmm3 xmm4 xmm5'
    counts = [(inspect(dis, image, hit, first, name), inspect(dis, image, miss, second, name))
              for image in (raw,actual)]
    print(name,'scratch checked, stock and release states',*counts)


def verify_markers(dis, raw, actual, sites):
    """Bind the word-level model to both native addresses and both branches."""
    for name,base,index in (("mark_merge","rax","rcx"),("mark_scale","rcx","rax")):
        _,start,end,hit,miss = sites[name]
        if end!=hit or end!=miss:
            raise ValueError(name,"different marker continuations")
        # The sign-extended id and definition base establish the address
        # expression used in both versions. The x86 additions commute.
        for code in raw,actual:
            prefix = list(dis.disasm(code[start-18:start],start-18))
            if (len(prefix)!=3 or prefix[0].mnemonic!="movsxd" or
                    prefix[0].op_str!=f"{index}, dword ptr [r14 + 8]" or
                    prefix[1].mnemonic!="mov" or
                    not prefix[1].op_str.startswith(f"{base}, qword ptr [rip + ") or
                    prefix[1].address+prefix[1].size+prefix[1].operands[1].mem.disp!=0x47C7538 or
                    prefix[2].mnemonic!="imul" or prefix[2].op_str!=f"{index}, {index}, 0xb0"):
                raise ValueError(name,"definition addressing")
        original = list(dis.disasm(raw[start:end],start))
        operand = f"dword ptr [{base} + {index} + 0xa8], 0x20000000"
        if len(original)!=1 or (original[0].mnemonic,original[0].op_str)!=("or",operand):
            raise ValueError(name,"expected ordinary marker store")
        jump = next(dis.disasm(actual[start:end],start))
        if jump.mnemonic!="jmp" or jump.operands[0].type!=X86_OP_IMM:
            raise ValueError(name,"marker redirect")
        target = jump.operands[0].imm
        operand = "dword ptr [rax + rcx + 0xa8], 0x20000000"
        steps = [(i.mnemonic,i.op_str) for i in
                 dis.disasm(actual[target:target+48],target,count=4)]
        if steps!=[("test",operand),("jne",hex(hit)),("or",operand),("jmp",hex(miss))]:
            raise ValueError(name,"unexpected marker test or store",steps)
    print("both marker addresses, ordinary word operations and exits verified")
