"""Use the unchanged root clock and Linux #DE harness with the appended code."""
from io import BytesIO
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile

from benchmarks import compact_roots as bench
from patcher import build, inplace, piecewise, unwind
from . import mutation_refinement_roots as roots, tangent_faults
from .root_flow import LOOPS, require


def extra(image, label, details):
    if label == "v9":
        result = {}
        for name, (reg, *_) in LOOPS.items():
            _, pc, end, *_ = build.SITES[name]
            dst = roots.redirect(image, pc, end)
            block = roots.seed_block(dst, end, reg)
            require(image[dst:dst+len(block)] == block, "reference seed", name)
            result[dst] = len(block)
        return result
    return {d["start"]: d["size"] for d in details.values()}


def seed_base(appended):
    if appended and max(appended) < build.LIMIT:
        return build.CODE & ~4095
    return unwind.FAST


def adapt(template, path, appended):
    """Retain every original register setup and return/measurement stub."""
    source = template.read_text()
    origin = str(bench.SOURCE["stock"])
    require(source.count(origin) in (3, 4), "unexpected native source")
    assembly = [source.replace(origin, str(path))]
    if appended:
        assembly.append('.section .seed,"ax",@progbits')
        for addr, size in sorted(appended.items()):
            assembly.extend([f".org {addr-seed_base(appended)},0xcc", f'.incbin "{path}",{addr},{size}'])
    return "\n".join(assembly)+"\n"


def check_regions(image, binary, appended, *, signals=False):
    elf, fixture = (ELFFile(BytesIO(data)) for data in (image, binary))
    regions = dict(appended)
    for name, (_, a, small, _, _, end) in LOOPS.items():
        if signals or name == "root_b":
            regions[a] = inplace.ROOTS[name][2]-a
            if not signals:
                regions[small] = end-small
        else:
            regions[a] = end-a
        if not signals:
            offset, = fixture.address_offsets(end, 5)
            require(binary[offset:offset+5] == bytes.fromhex("48 89 f0 5b c3"), "exit stub", name)
    for addr, size in regions.items():
        roots.rx(elf, addr, addr+size)
        offset, = fixture.address_offsets(addr, size)
        require(image[addr:addr+size] == binary[offset:offset+size], "wrong native bytes", hex(addr))
        require(any(seg["p_type"] == "PT_LOAD" and seg["p_flags"] == 5 and
                    seg["p_vaddr"] <= addr <= addr+size <= seg["p_vaddr"]+seg["p_filesz"]
                    for seg in fixture.iter_segments()), "wrong native permissions", hex(addr))
    return {hex(p): [s, bench.digest(image[p:p+s])] for p, s in sorted(regions.items())}


def fixture(root, label, path, image, details):
    """Build from the stock wrapper and the very same compiled clock object."""
    folder = root/label
    folder.mkdir(mode=0o700)
    appended = extra(image, label, details)
    assembly = adapt(root/"stock/sites.S", path, appended)
    (folder/"sites.S").write_text(assembly)
    script = root/("v9" if appended else "stock")/"link.ld"
    if seed_base(appended) != unwind.FAST:
        local = folder/"link.ld"
        local.write_text(script.read_text().replace(hex(unwind.FAST), hex(seed_base(appended))))
        script = local
    subprocess.run(["gcc", "-c", "sites.S", "-o", "sites.o"], cwd=folder, check=True)
    subprocess.run(["ld", "--build-id=none", "-T", script, "sites.o", root/"stock/runner.o",
                    "-o", "fixture"], cwd=folder, check=True)
    binary = (folder/"fixture").read_bytes()
    elf = ELFFile(BytesIO(binary))
    require(elf["e_entry"] == 0x6000000 and all(
        (s["p_type"], s["p_flags"]) in (("PT_LOAD", 5), ("PT_GNU_STACK", 6))
        for s in elf.iter_segments()), "native fixture")
    return dict(image=bench.digest(image), executable=bench.digest(binary),
                runner=bench.digest(elf.get_section_by_name(".runner").data()),
                regions=check_regions(image, binary, appended))


def contexts(root, sources, details):
    """Compare 57 faulting dividends, three sites and two entry flag masks."""
    values = tangent_faults.witnesses()
    stock = root/"signals-stock"
    tangent_faults.native(stock, sources["stock"], values)
    expected = (stock/"observed.bin").read_bytes()
    require(len(expected) == 22*8*len(values)*6, "native observation size")
    control = {}
    results = {}
    for label, path in sources.items():
        image = path.read_bytes()
        folder = root/("signals-"+label)
        if label != "stock":
            folder.mkdir(mode=0o700)
            appended = extra(image, label, details.get(label, {}))
            (folder/"fault.S").write_text(adapt(stock/"fault.S", path, appended))
            flags = [f"-Wl,--section-start=.seed={seed_base(appended):#x}"] if appended else []
            source = Path(tangent_faults.__file__).with_name("tangent_roots_native.c")
            subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-no-pie",
                            "-Wl,--build-id=none", "-Wl,--section-start=.coords=0x1c2b000",
                            *flags, source, "fault.S", "-o", "fault"], cwd=folder, check=True)
            check_regions(image, (folder/"fault").read_bytes(), appended, signals=True)
            report = subprocess.check_output([folder/"fault"], input=bench.packed(values), timeout=20)
            (folder/"observed.bin").write_bytes(report)
            require(report == expected, "native #DE context", label)
        results[label] = tangent_faults.emulate(image, values, control)
    return dict(records_per_image=len(values)*6, native=bench.digest(expected), emulator_af_of=results)


def frames(folder, raw, image, mode, layout):
    """Use the existing signal probe and unwinder, with this image's layout.

    The old driver hard-codes its own gap count by release name. Adjacent
    new FDEs can have no intervening padding, so give the unchanged test
    helpers a separate entry point for these three additional frames.
    """
    from . import native_samples
    sites, _, _ = piecewise.selection(mode)
    require(layout["old_frames"] == 147569 and layout["new_frames"] == 147572, "FDE count")
    bound = unwind.FAST+layout["unchanged_fast_bytes"]
    gaps = 141629  # previously checked v23s index, identical prefix
    for entry in sorted(layout["roots"].values(), key=lambda d: d["start"]):
        require(bound <= entry["start"], "overlap")
        gaps += int(bound != entry["start"])
        bound = entry["start"]+entry["size"]
    require(bound == unwind.FAST+layout["fast_bytes"], "unexpected trailing code")
    groups = native_samples.batches(raw, image, serial=True, selected=set(sites))
    selected = [[x for x in group if x.name in LOOPS] for group in groups]
    return sample_frames(folder, image, layout, selected, gaps)


def sample_frames(folder, image, layout, selected, gaps, *, shared=False):
    from . import native_frames
    folder.mkdir(mode=0o700)
    elf = ELFFile(BytesIO(image))
    tables = {}
    sections=(".eh_frame", ".eh_frame_hdr", ".gcc_except_table")
    if not shared:
        sections+=(".eh_frame.sre",)
    for name in sections:
        sec = elf.get_section_by_name(name)
        require(sec["sh_flags"] == 2, "unwind metadata permissions")
        tables[sec["sh_addr"]] = name, sec.data()
    entries = layout["new_frames"]
    expected={"shared"} if shared else set(LOOPS)
    require({x.name for group in selected for x in group} == expected, "missing root sample")
    common, marker, _ = (native_frames.SOURCE/"native_frames.cpp").read_text().partition(
        "int main(int argc, char** argv)")
    require(marker and "static void sample(" in common, "signal helper source")
    driver = r"""
int main(int argc, char** argv) {
    require(argc == 3, "fixture and expected gaps");
    auto* handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    require(handle, "load fixture");
    auto wrapper = entry(handle, "trial_wrapper");
    Dl_info info{};
    require(dladdr(reinterpret_cast<void*>(wrapper), &info), "load bias");
    const auto base = reinterpret_cast<Address>(info.dli_fbase);
    require(check_index(base, base + HEADER, ENTRIES) ==
            std::strtoul(argv[2], nullptr, 10), "gap count");
    exercise(base, entry(handle, "trial_and"), 0x124ae93, wrapper, Action::Pass, false);
    sample(handle, base);
    require(dlclose(handle) == 0, "fixture close");
}
"""
    hdr = elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]
    (folder/"driver.cpp").write_text(common + driver.replace("HEADER", hex(hdr)).replace("ENTRIES", f"{entries}u"))
    asm = native_frames.SOURCE/"native_frames.S"
    subprocess.run(["g++", "-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic",
                    "-DBRIDGE", "driver.cpp", asm, "-ldl", "-o", "runner"], cwd=folder, check=True)
    subprocess.run(["g++", "-c", asm, "-o", "stubs.o"], cwd=folder, check=True)
    total = 0
    for group in selected:
        if group:
            native_frames.link_fixture(folder, tables, group)
            native_frames.run_fixture(folder, str(gaps), group)
            total += sum(x.last-x.first for x in group)
    require(total == sum(d["size"] for d in layout["roots"].values()), "signal probe extent")
    return dict(index_entries=entries, gaps=gaps, signal_positions=total, root_ranges=len(expected))
