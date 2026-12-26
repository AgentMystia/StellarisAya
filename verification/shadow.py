"""Test-only ELF. Replay the reference and candidate on the very same live inputs.

The audit ELF stays in temporary storage. Never use this image for
performance results or deployment. A mismatch stops execution immediately.
"""

import io
import json
import struct
import subprocess

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

from patcher import build as patch

from .blocks import ARG
from . import year_shadow

CODE = 0x5900000
COUNTERS = 0x5700000
dis = Cs(CS_ARCH_X86, CS_MODE_64)
dis.detail = True


def emit(bs):
    return ".byte " + ",".join(map(str, bs)) + "\n"


def relocated(raw, lo, hi):
    """Preserve the blocks verbatim except for external rel32 displacements."""
    asm = ""
    for ins in dis.disasm(raw[lo:hi], lo):
        rel = 0
        if (
            ins.mnemonic in ("call", "jmp", "je", "jne", "jz", "jnz")
            and ins.operands[0].type == X86_OP_IMM
        ):
            dst = ins.operands[0].imm
            if not lo <= dst <= hi:
                rel = ins.imm_size
        if ins.disp_size and any(
            getattr(o, "mem", None).base == X86_REG_RIP and o.type == 3 for o in ins.operands
        ):
            rel = ins.disp_size
            dst = ins.address + ins.size + ins.disp
        if rel:
            assert (
                rel == 4
                and dst
                == ins.address
                + ins.size
                + struct.unpack_from("<i", ins.bytes, len(ins.bytes) - 4)[0]
            )
            asm += emit(ins.bytes[:-4]) + f".long {dst} - . - 4\n"
        else:
            asm += emit(ins.bytes)
    assert ins.address + ins.size == hi
    return asm


def check_scan(name, raw):
    _, a, b, hit, miss = patch.SITES[name]
    src, key, off, end = ARG[name]
    cmp, je, add, test, jne = list(dis.disasm(raw[a : a + 32], a))[:5]
    assert cmp.mnemonic == "cmp" and je.mnemonic == "je" and je.operands[0].imm == hit
    assert add.mnemonic == "add" and test.mnemonic == "cmp"
    assert jne.mnemonic == "jne" and jne.operands[0].imm == a
    # Replay the original comparison, update and bound test. The production
    # scan then uses the same input base, key, count and initial zero offset.
    return f"""
    test {off},{off}
    jnz fail_{name}
1:
    {emit(cmp.bytes)}
    je 2f
    {emit(add.bytes)}
    {emit(test.bytes)}
    jne 1b
2:
    movq xmm5, {off}
    xor {off}, {off}
    jmp kernel_{name}
hit_{name}:
    movq r10, xmm5
    cmp {off}, r10
    jne fail_{name}
    cmp {end}, {off}
    jbe fail_{name}
    lock inc qword ptr [rip+count_{name}]
    cmp {off}, {off}
    jmp yes_{name}
miss_{name}:
    movq r10, xmm5
    cmp {off}, r10
    jne fail_{name}
    cmp {end}, {off}
    jne fail_{name}
    lock inc qword ptr [rip+count_{name}+8]
    cmp {end}, {off}
    jmp no_{name}
"""


def check_rarity(raw, candidate):
    # The original and the candidate each perform their own validity query
    # and membership check. Both stop before the one real string destructor.
    # [rsp .. rsp+12] is free in the 0x68-byte caller frame. No stack args.
    return f"""
    mov [rsp], rax
    mov [rsp+8], ebx
    mov dl, [rsp+0x10]
    mov [rsp+12], dl
    {relocated(raw, 0x10761B7, 0x107627B)}
    mov r12b, bl
    mov r13b, [rsp+0x10]
    mov dl, [rsp+12]
    mov [rsp+0x10], dl
    mov rax, [rsp]
    mov ebx, [rsp+8]
    {relocated(candidate, 0x10761B7, 0x107627B)}
    cmp bl, r12b
    jne fail_rarity
    cmp [rsp+0x10], r13b
    jne fail_rarity
    test bl,bl
    jnz 1f
    lock inc qword ptr [rip+count_rarity]
    jmp end_rarity
1:  lock inc qword ptr [rip+count_rarity+8]
    jmp end_rarity
"""


def check_append():
    # The addresses used by the two original end-insertions are each a
    # single cell. Translate those addresses to stack scratch, keeping the
    # original index, capacities, and record. Never write the live array twice.
    return """
    movaps [rsp+0x10], xmm0
    mov esi,[rbp+0x1c]
    cmp esi,[rbp+0x18]
    jae 1f
    mov edx,[rbp+0x44]
    cmp edx,[rbp+0x40]
    jae 1f
    sub rsp,0x80
    mov rax,[rbp+0x18]
    mov [rsp+0x10],rax
    lea rax,[rsi*4]
    neg rax
    lea rax,[rsp+rax+0x40]
    mov [rsp+8],rax
    mov rdi,rsp
    lea rdx,[rsp+0x8c]
    call insert_key
    mov rax,[rbp+0x40]
    mov [rsp+0x30],rax
    mov esi,[rbp+0x44]
    mov eax,esi
    shl rax,4
    neg rax
    lea rax,[rsp+rax+0x50]
    mov [rsp+0x28],rax
    lea rdi,[rsp+0x20]
    lea rdx,[rsp+0x90]
    call insert_record
    movd xmm5,[rsp+0x14]
    movd xmm6,[rsp+0x34]
    movd xmm7,[rsp+0x40]
    movdqu xmm8,[rsp+0x50]
    add rsp,0x80
    movaps xmm0,[rsp+0x10]
    pcmpeqd xmm9,xmm9
    jmp kernel_append
1:
    pxor xmm9,xmm9
    jmp kernel_append
hit_append:
    movd r10d,xmm9
    test r10d,r10d
    jz fail_append
    movd r10d,xmm5
    cmp r10d,[rbp+0x1c]
    jne fail_append
    mov r11,[rbp+0x10]
    movd eax,xmm7
    cmp [r11+r10*4-4],eax
    jne fail_append
    movd r10d,xmm6
    cmp r10d,[rbp+0x44]
    jne fail_append
    mov r11,[rbp+0x38]
    shl r10,4
    movdqu xmm5,[r11+r10-16]
    pcmpeqb xmm5,xmm8
    pmovmskb r10d,xmm5
    cmp r10d,65535
    jne fail_append
    lock inc qword ptr [rip+count_append]
    jmp yes_append
miss_append:
    movd r10d,xmm9
    test r10d,r10d
    jnz fail_append
    lock inc qword ptr [rip+count_append+8]
    jmp no_append
"""


def make(src, dst, raw):
    dst.mkdir()
    candidate = (src / "stellaris").read_bytes()
    manifest = json.loads((src / "manifest.json").read_text())
    assert patch.digest(candidate) == manifest["sha256"] and patch.digest(raw) == patch.SHA
    # Keep the actual candidate code and its unwind table. The comparison
    # image gets an additional test-only segment with the check code.
    image = bytearray(candidate)
    for r in manifest["regions"]:
        lo, hi = r["start"], r["end"]
        assert patch.digest(candidate[lo:hi]) == r["new_sha"]
    elf = ELFFile(io.BytesIO(image))
    fast = elf.get_section_by_name(".text.aya")
    assert patch.digest(fast.data()) == manifest["fast"]["sha256"]
    assert fast["sh_addr"] == patch.unwind.FAST
    symbols = {"insert_key": 0xA2B210, "insert_record": 0xA2B3B0, "end_rarity": 0x107627B}
    symbols.update(year_shadow.SYMBOLS)
    asm = ".intel_syntax noprefix\n.text\n"
    sites = {k: v for k, v in patch.SITES.items() if v[0] in manifest["features"]}
    kernel = {}
    counts = {}
    for i, (name, (_, a, b, h, m)) in enumerate(sites.items()):
        if name not in ("rarity", "extract"):
            assert image[a] == 0xE9
            kernel[name] = symbols["kernel_" + name] = (
                a + 5 + struct.unpack_from("<i", candidate, a + 1)[0]
            )
        symbols["count_" + name] = counts[name] = COUNTERS + 64 * i
        symbols["yes_" + name] = h
        symbols["no_" + name] = m
        asm += f".p2align 4\nenter_{name}:\n"
        if name == "rarity":
            asm += check_rarity(raw, candidate)
        elif name == "append":
            asm += check_append()
        elif name == "extract":
            asm += f"""
    {relocated(raw, a, b)}
    mov r10,rcx
    {relocated(candidate, a, b)}
    cmp r10,rcx
    jne fail_extract
    cmp [rsp+12],r10d
    jne fail_extract
    lock inc qword ptr [rip+count_extract]
    jmp yes_extract
"""
        elif name in ARG:
            asm += check_scan(name, raw)
        else:
            asm += year_shadow.check_site(name, raw)
        asm += f"fail_{name}:\n lock inc qword ptr [rip+count_{name}+16]\n ud2\n"
    (dst / "check.s").write_text(asm)
    script = "".join(f"{k} = {v:#x};\n" for k, v in symbols.items())
    (dst / "check.ld").write_text(script + f"SECTIONS {{ .text {CODE:#x} : {{ *(.text) }} }}\n")
    subprocess.run(["as", "--64", "check.s", "-o", "check.o"], cwd=dst, check=True)
    subprocess.run(["ld", "-T", "check.ld", "-o", "check.elf", "check.o"], cwd=dst, check=True)
    check = ELFFile(io.BytesIO((dst / "check.elf").read_bytes()))
    addresses = {s.name: s["st_value"] for s in check.get_section_by_name(".symtab").iter_symbols()}
    code = check.get_section_by_name(".text").data()
    for name, (_, a, b, h, m) in sites.items():
        image[a : a + 5] = b"\xe9" + struct.pack("<i", addresses["enter_" + name] - a - 5)
        if name in ("rarity", "extract"):
            continue
        k = kernel[name]
        is_fast = k >= fast["sh_addr"]
        last = fast["sh_addr"] + fast.data_size if is_fast else patch.LIMIT
        lim = min([v for v in kernel.values() if v > k] + [last])
        shift = fast["sh_offset"] - fast["sh_addr"] if is_fast else 0
        edges = set()
        for ins in dis.disasm(candidate[k + shift : lim + shift], k):
            if not ins.mnemonic.startswith("j") or ins.operands[0].type != X86_OP_IMM:
                continue
            target = ins.operands[0].imm
            if target in (h, m):
                assert ins.imm_size == 4
                end = ins.address + ins.size
                hit = ins.mnemonic == "jne" if name.startswith("mark_") else target == h
                dst_addr = addresses[("hit_" if hit else "miss_") + name]
                image[end + shift - 4 : end + shift] = struct.pack("<i", dst_addr - end)
                edges.add(target)
                if not is_fast and edges == {h, m} and ins.mnemonic == "jmp":
                    break
        assert edges == {h, m}, (name, edges)

    # Test-only counters live after the original zero-fill, per-site and padded.
    def ph(i):
        return elf["e_phoff"] + i * elf["e_phentsize"]

    (rw,) = [
        i
        for i, s in enumerate(elf.iter_segments())
        if s["p_type"] == "PT_LOAD" and s["p_flags"] == 6
    ]
    seg = elf.get_segment(rw)
    assert seg["p_vaddr"] + seg["p_memsz"] < COUNTERS and len(sites) <= 64
    struct.pack_into("<Q", image, ph(rw) + 40, COUNTERS + 0x1000 - seg["p_vaddr"])
    # Insert the check segment before the last load in virtual address order.
    n = elf.num_segments()
    v = n - 1
    assert elf.get_segment(v)["p_vaddr"] == patch.unwind.FAST
    assert CODE + len(code) <= patch.unwind.FAST and ph(n + 1) < patch.RX_START
    assert not any(image[ph(n) : ph(n + 1)])
    image[ph(n) : ph(n + 1)] = image[ph(v) : ph(n)]
    struct.pack_into("<H", image, 56, n + 1)
    length = ph(n + 1) - ph(0)
    struct.pack_into("<QQ", image, ph(0) + 32, length, length)
    struct.pack_into("<QQ", image, ph(2) + 32, ph(n + 1), ph(n + 1))
    image += bytes((-len(image)) % 4096)
    struct.pack_into(
        "<II6Q", image, ph(v), 1, 5, len(image), CODE, CODE, len(code), len(code), 4096
    )
    image += code
    (dst / "counts.json").write_text(json.dumps(counts, indent=2) + "\n")
    (dst / "audit.json").write_text(
        json.dumps(
            dict(
                sha256=patch.digest(image),
                candidate=manifest["sha256"],
                original=patch.SHA,
                entry=CODE,
                end=CODE + len(code),
            ),
            indent=2,
        )
        + "\n"
    )
    target = dst / "stellaris"
    tmp = dst / "new.elf"
    tmp.write_bytes(image)
    tmp.chmod(0o400)
    tmp.replace(target)
    print("test only", target, len(code), "bytes", patch.digest(image))
