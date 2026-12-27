"""Exercise first-touch SIGSEGV on identical, independently linked code pages."""
from io import BytesIO
import subprocess
from elftools.elf.elffile import ELFFile

from . import capacity_order as cap, page_scan_native as refs
from .root_flow import require


def link(directory, page, parts, prefix, driver, *, table=False, extra=()):
    directory.mkdir(mode=0o700)
    asm = [".intel_syntax noprefix", ".text", *prefix]
    linker = ["-Wl,--section-start=.test_table=0x6110000"] if table else []
    sections = [(cap.ORIGIN, page), *extra]
    if parts:
        sections.append((cap.BASE, b"".join(parts[name].ljust(512, b"\xcc") for name in cap.SITES)))
    for i, (addr, content) in enumerate(sections):
        (directory/f"part{i}").write_bytes(content)
        asm.extend([f'.section .code{i},"ax",@progbits', f'.incbin "part{i}"'])
        linker.append(f"-Wl,--section-start=.code{i}={addr:#x}")
    asm.append('.section .note.GNU-stack,"",@progbits')
    (directory/"loops.S").write_text("\n".join(asm)+"\n")
    (directory/"probe.cpp").write_text(driver)
    subprocess.run(["g++", "-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror", "-no-pie",
                    "-Wl,--build-id=none", *linker, "probe.cpp", "loops.S", "-o", "check"],
                   cwd=directory, check=True)
    path = directory/"check"
    data = path.read_bytes()
    elf = ELFFile(BytesIO(data))
    for addr, segment in sections:
        off, = elf.address_offsets(addr, len(segment))
        require(data[off:off+len(segment)] == segment, "wrong fixture bytes", addr)
        mapped, = [s for s in elf.iter_segments() if s["p_type"]=="PT_LOAD" and
                   s["p_vaddr"] <= addr and addr+len(segment) <= s["p_vaddr"]+s["p_filesz"]]
        require(mapped["p_flags"] == 5, "expected executable read-only section")
    return path


def sample(folder, page, parts):
    asm = []
    for name, spec in cap.SITES.items():
        asm.extend([f".globl {name}", name+":", "mov [rip+expected_rsp],rsp", "push rcx", "popfq",
                    "mov r8,rdi", "mov r9,rsi", "mov r10,rdx",
                    "mov eax,11", "mov ebx,12", "mov ecx,13", "mov edx,14", "mov esi,15", "mov edi,16",
                    f"mov {spec.base},r8", f"mov {spec.cur},r9", f"mov {spec.end},r10", "mov ebp,17",
                    *(f"mov r{i}d,{i+11}" for i in range(8,16)), f"jmp {spec.head:#x}"])
    cpp = refs.SOURCE.read_text().replace("econ_category", "dd").replace("econ_resource", "de").replace("cap_de", "last")
    path = link(folder, page, parts, asm, cpp, table=True)
    output = subprocess.check_output([path], cwd=folder, timeout=20)
    cases = list(refs.RECORD.iter_unpack(output))
    require(len(cases) == len(cap.SITES)*len(refs.SIZES)*24, "record count")
    for idx, (row, (_, n, tail, q, flags)) in enumerate(zip(cases, refs.cases(), strict=True)):
        s = list(cap.SITES.values())[idx//(len(refs.SIZES)*24)]
        expected = dict(zip(("rax","rbx","rcx","rdx","rsi","rdi","rbp"), range(11,18)))
        expected.update({s.base:(refs.END-4*n-tail-q)&refs.MASK, s.cur:(q+4*n)&refs.MASK,
                         s.end:(q+4*(n+17))&refs.MASK})
        require(row[:16] == (*expected.values(), *range(19,27), s.head) and row[18] == 14
                and row[20:] == (refs.END,2), "unexpected signal", s, n, tail)
        require(n or row[16]&0x8d5 == flags&0x8d5, "first status")
    return output
