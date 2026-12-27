"""Bind the <=32-byte name comparison to two offline libc bodies and test their actual loads."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import unpack_from
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

from benchmarks import name_parent as parent
from benchmarks.motion_parent import offset
from . import length_refinement as length
from .root_flow import require, take


SCRATCH = parent.ROOT.parent/"build/scratch"
CPP = parent.HERE/"name_exact.cpp"
LIBS = {
    "local_copy": (Path("/lib/x86_64-linux-gnu/libc.so.6"), 0x1721c0,
                   "c66a84daaeb6dc9e981282f22685037ba36914860f749c45dff6ab4273f4ffde"),
    "system_copy": (SCRATCH/"libc.so.6", 0x1ad900,
                    "d8fd6c5b012c320d7e8f033d3b9bf829d36e3be5825f04c8dabc2346c8f06473"),
}
SIZE = 62
PROOF = CPP.with_name("name_exact_proof.json")


def decode(raw, start, system):
    """No memory references on the short arms except these four operands and RET."""
    pc = take(length.DIS, raw, start, "endbr64") if system else start
    condition = start+(0x2b if system else 0x27)
    load = start+(0x18 if system else 0x14)
    require(take(length.DIS, raw, pc, "cmp rdx, 0x20", f"ja {start+64:#x}", "mov eax, 0xffffffff",
                 "bzhi eax, eax, edx", "kmovd k2, eax") == load, "mask construction")
    require(take(length.DIS, raw, load, "vmovdqu8 ymm18 {k2} {z}, ymmword ptr [rsi]",
                 "vpcmpnequb k1 {k2}, ymm18, ymmword ptr [rdi]", "kmovd eax, k1", "test eax, eax") ==
            condition, "compare read sequence")
    require(take(length.DIS, raw, condition, f"jne {start+0x30:#x}", "ret") <= start+0x30, "empty mask")
    require(take(length.DIS, raw, start+0x30, "bsf eax, eax", "movzx ecx, byte ptr [rsi + rax]",
                 "movzx eax, byte ptr [rdi + rax]", "sub eax, ecx", "ret") == start+SIZE,
            "scalar reread order")
    return [hex(x) for x in (load, load+6, start+0x33, start+0x37)]


def identify(elf):
    note, = elf.get_section_by_name(".note.gnu.build-id").iter_notes()
    return note["n_desc"]


def implementations():
    results = {}
    for key, (path, start, digest) in LIBS.items():
        data = path.read_bytes()
        elf = ELFFile(BytesIO(data))
        require(sha256(data).hexdigest() == digest and offset(elf, start, start+SIZE, 5) == start,
                "different libc", key)
        result = dict(sha256=digest, build_id=identify(elf), entry=hex(start),
                      loads=decode(data, start, key=="system_copy"),
                      body=sha256(data[start:start+SIZE]).hexdigest())
        if key == "system_copy":
            with (SCRATCH/"libc.debuginfo").open("rb") as handle:
                symbols = ELFFile(handle)
                require(identify(symbols) == result["build_id"], "different offline symbols")
                entry, = symbols.get_section_by_name(".symtab").get_symbol_by_name("__memcmp_evex_movbe")
                require(entry["st_value"] == start and entry["st_size"] >= SIZE, "offline symbol range")
                result["symbol"] = entry.name
        results[key] = result
    return results


def masks():
    """Partition every possible comparison mask by BSF. n=32 selects all bits."""
    classes = total = 0
    for n in range(33):
        mask = 0xffffffff if n == 32 else (1 << n)-1
        require(mask == (1 << n)-1 and mask.bit_count() == n, "wrong BZHI cutoff")
        count = 1
        for i in range(n):
            # The lower i bits must vanish, bit i is set and all higher
            # active bits are free. The masked result has no bits >=n.
            low = 1 << i
            high = mask & -low
            require(low <= high <= mask and low == high & -high, "out-of-range BSF")
            count += 1 << (n-i-1)
            classes += 1
        require(count == 1 << n, "missing mask")
        total += count
    return dict(lengths=33, positions=classes, masks=total)


def binding(raw):
    require(sha256(raw).hexdigest() == parent.ORIGINAL, "wrong game")
    length.original_loop(raw)
    elf = ELFFile(BytesIO(raw))
    plt = 0x8023e0
    require(take(length.DIS, raw, plt, "jmp qword ptr [rip + 0x3fc4e0a]", "push 0x23b",
                 "jmp 0x800020") == plt+16, "PLT layout")
    slot = plt+6+0x3fc4e0a
    relocation = elf.get_section_by_name(".rela.plt").get_relocation(0x23b)
    symbol = elf.get_section_by_name(".dynsym").get_symbol(relocation["r_info_sym"])
    require((relocation["r_offset"], relocation["r_info_type"], symbol.name) == (slot, 7, "bcmp"),
            "wrong bcmp relocation")
    disk = offset(elf, slot, slot+8, 6)
    relro, = [seg for seg in elf.iter_segments() if seg["p_type"] == "PT_GNU_RELRO"]
    stop = relro["p_vaddr"]+relro["p_memsz"]
    require(unpack_from("<Q", raw, disk)[0] == plt+6 and slot >= stop, "expected lazy slot")
    for tag in elf.get_section_by_name(".dynamic").iter_tags():
        key = tag.entry.d_tag
        require(key != "DT_BIND_NOW" and not (key=="DT_FLAGS" and tag.entry.d_val & 8) and
                not (key=="DT_FLAGS_1" and tag.entry.d_val & 1), "unexpected eager binding request")
    return dict(plt=hex(plt), slot=hex(slot), offset=hex(disk), initial=hex(plt+6), relro_end=hex(stop),
                binding_observed=False)


def shape():
    meta = json.loads(parent.META.read_bytes())
    record = parent.ROOT.parent/"build/static-recompile/live"/meta["tag"]/"static-comparisons.json"
    evidence = json.loads(record.read_bytes())
    digest = sha256(json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    require(digest == meta["comparisons"] and meta["image"] == parent.ORIGINAL and
            evidence["queries"] == [27,25,25,32] and len(evidence["rows"]) == 3320, "shape evidence")
    stats = []
    for i, (key, prior) in enumerate(zip(evidence["queries"], meta["queries"], strict=True)):
        count = Counter()
        for j, row in enumerate(evidence["rows"]):
            size, common = row[0], row[i+1]
            n = min(key, size)
            require(0 <= common <= n <= 32, "comparison range")
            count["rows"] += 1
            count["call"] += bool(n)
            count["equal_length"] += size == key
            count["omitted"] += n > 0 and size != key
            count["omitted_reread"] += common < n and size != key
            count["omitted_equal_prefix"] += n > 0 and common == n and size != key
            if size == key == common:
                break
        require(prior["hits"][0] == j and count["rows"] == prior["rows"] and
                count["equal_length"] == prior["equal_length"], "first match")
        stats.append(dict(count))
    return dict(source=digest, rows=stats)


def leaves():
    path = parent.ROOT/"evidence/ui-leaves.json"
    metadata = json.loads(path.read_bytes())
    sample = metadata["runs"][0]
    require(sample["product"] == parent.ORIGINAL, "original UI window")
    shown = sample["observations"]["top"]["external/libc.so.6"]
    return dict(source=parent.digest(path), main_thread_libc=shown["samples"],
                reported_offsets=shown["pc"], module_identity_observed=False, caller_observed=False)


def native(folder):
    asm, exe = folder/"test.S", folder/"test"
    lines = [".text"]
    for name, (path, start, _) in LIBS.items():
        require(not any(c in str(path) for c in ('"', "\\", "\n")), "assembly path")
        lines += [".p2align 6", f".globl {name}", name+":", f'.incbin "{path}",{start},{SIZE}', "ud2"]
    lines.append('.section .note.GNU-stack,"",@progbits')
    asm.write_text("\n".join(lines)+"\n")
    subprocess.run(["g++","-std=c++20","-Wall","-Wextra","-Werror","-O2","-fno-builtin",
                    "-Wl,--build-id=none",CPP,asm,"-ldl","-o",exe], check=True)
    raw = exe.read_bytes()
    elf = ELFFile(BytesIO(raw))
    for name, (path, start, _) in LIBS.items():
        label, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
        pc = label["st_value"]
        slot = offset(elf, pc, pc+SIZE, 5)
        require(raw[slot:slot+SIZE] == path.read_bytes()[start:start+SIZE], "fixture body")
    output = subprocess.check_output([exe], text=True)
    counts = [list(map(int, line.split())) for line in output.splitlines()]
    require(counts == [[8976,1056,528]]*3, "different native counts")
    return dict(binary=parent.digest(exe), source=parent.digest(CPP),
                controls=["resolved_container_bcmp", *LIBS], normal=8976, faults=1056, rereads=528)


def verify(folder, raw):
    return dict(game=binding(raw), solver=length.prove(), bodies=implementations(), proof=masks(),
                shapes=shape(), samples=leaves(), native=native(folder))


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--receipt", type=Path)
    args = cli.parse_args()
    root = args.folder.resolve()
    root.mkdir(mode=0o700, parents=True)
    with TemporaryDirectory(dir=root) as directory:
        result = verify(Path(directory), Path("../../bootstrap/stellaris").read_bytes())
    encoded = parent.blob(result)
    if args.receipt:
        require(encoded == args.receipt.read_bytes(), "different bounded comparison evidence")
    else:
        with (root/"proof.json").open("xb") as out:
            out.write(encoded)
    print(result["shapes"], result["native"])
