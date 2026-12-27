"""Test actual C++ unwinding in an isolated metadata-only ELF fixture.

Use the tables from the pinned image with newly assembled test functions.
No game instructions, constructors, data pointers or executable segments
enter the fixture. Deliberately use the loader's PT_GNU_EH_FRAME path.
"""
import argparse
import hashlib
import io
from pathlib import Path
import resource
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile


SOURCE = Path(__file__).resolve().parent
sys.path.insert(0,str(SOURCE))
import native_samples
import patcher

IMAGES = {
    **patcher.RESEARCH,
    "v21b": patcher.V21B,
    "v23s": patcher.V23S,
    "original": "b9ff7e827915ac048ed02a2837980c1b04df959a773563e71fbf9c564688efb1",
    "release": "da7ea1a6d57ea4445460715e658d37223ba274bb50411cc158884547ebde5975",
    "ordered": "7599d49059f60d456fa1b9b1b7348ec7029d3da926f1ae14cc3843a9438d35cf",
    "v11": "c6bfefb2966690f8ca13103a9e4d6a89839a2d2434a68013ae35f541510d766b",
}
# The synthetic functions and the one imported personality pointer must
# match the PC-relative encodings of the pinned CIE and call sites.
ADDRESSES = {
    ".trial_wrapper": 0x1248F30,
    ".trial_and": 0x124AE10,
    ".trial_or": 0x2D753C0,
    ".personality": 0x47C75A8,
}
SCRIPT = """
PHDRS {
    headers PT_LOAD FILEHDR PHDRS FLAGS(4);
    prepare PT_LOAD FLAGS(5);
    first PT_LOAD FLAGS(5);
    second PT_LOAD FLAGS(5);
    COLD_SEGMENT
    frames PT_LOAD FLAGS(4);
    writable PT_LOAD FLAGS(6);
    dynamic PT_DYNAMIC FLAGS(6);
    EXTRA
    HOT_SEGMENT
    LIMIT_SEGMENT
    search 0x6474e550 FLAGS(4);
    stack 0x6474e551 FLAGS(6);
}
SECTIONS {
    . = SIZEOF_HEADERS;
    .hash : { *(.hash) } :headers
    .gnu.hash : { *(.gnu.hash) } :headers
    .dynsym : { *(.dynsym) } :headers
    .dynstr : { *(.dynstr) } :headers
    .rela.dyn : { *(.rela.*) } :headers
    .prepare 0x10000 : { BYTE(0x90) *(.prepare) } :prepare
    .trial_wrapper 0x1248f30 : { *(.trial_wrapper) } :first
    .trial_and 0x124ae10 : { *(.trial_and) } :first
    .trial_or 0x2d753c0 : { *(.trial_or) } :second
    COLD_ROWS
    TABLES
    .personality 0x47c75a8 : { *(.personality) } :writable
    .dynamic : { *(.dynamic) } :writable :dynamic
    NEW_TABLES
    HOT_ROWS
    LIMIT_ROW
    /DISCARD/ : { *(.note.GNU-stack) }
}
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def compile_runner(directory):
    assembly = SOURCE / "native_frames.S"
    cpp = SOURCE / "native_frames.cpp"
    subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-pedantic",
                    "-DBRIDGE",cpp,assembly,"-ldl","-o","runner"],cwd=directory,check=True)
    subprocess.run(["g++","-c",assembly,"-o","stubs.o"],cwd=directory,check=True)


def metadata(data, mode):
    require(hashlib.sha256(data).hexdigest()==IMAGES[mode],"unsupported executable")
    elf = ELFFile(io.BytesIO(data))
    names = [".eh_frame",".eh_frame_hdr",".gcc_except_table"]
    if mode != "original":
        names.append(".eh_frame.sre")
    tables = {}
    for name in names:
        section = elf.get_section_by_name(name)
        require(section["sh_flags"]==2, "unwind section is not read-only data")
        tables[section["sh_addr"]] = name,section.data()
    return tables


def link_fixture(directory, tables, probes, corrupt=0):
    # Write the three original regions and, for v9, the extra FDE region.
    # The .eh_frame_hdr in v9 follows the added FDEs, above the old data.
    asm, low, high = [], [], []
    for number,(address,(name,data)) in enumerate(sorted(tables.items())):
        section = f".records{number}"
        source = f"table{number}.bin"
        (directory/source).write_bytes(data)
        asm.extend([f'.section {section},"a",@progbits', f'.incbin "{source}"'])
        above = address > ADDRESSES[".personality"]
        segment = ":more" if above else ":frames"
        if name==".eh_frame_hdr":
            segment += " :search"
        row = f"{section} {address:#x} : {{ *({section}) }} {segment}"
        (high if above else low).append(row)
    script = SCRIPT.replace("EXTRA","more PT_LOAD FLAGS(4);" if high else "")
    script = script.replace("NEW_TABLES","\n".join(high)).replace("TABLES","\n".join(low))
    script = script.replace("LIMIT_SEGMENT","limit PT_LOAD FLAGS(4);" if high else "")
    script = script.replace("LIMIT_ROW",".limit 0x5912000 : { BYTE(0) } :limit" if high else "")
    for key,upper in (("COLD",False),("HOT",True)):
        rows = []
        for probe in probes:
            if (probe.first>=0x5910000)!=upper:
                continue
            asm.append(probe.stub(corrupt))
            sec = f".probe_{probe.name}"
            rows.append(f"{sec} {probe.first-1:#x} : {{ *({sec}) }} :{key}")
        script = script.replace(key+"_SEGMENT",key+" PT_LOAD FLAGS(5);" if rows else "")
        script = script.replace(key+"_ROWS","\n".join(rows))
    (directory/"fixture.ld").write_text(script)
    (directory/"records.S").write_text("\n".join(asm)+"\n")
    subprocess.run(["g++","-c","records.S","-o","records.o"],cwd=directory,check=True)
    subprocess.run(["ld","-shared","-z","noexecstack","--no-eh-frame-hdr",
                    "-T","fixture.ld","stubs.o","records.o","-o","fixture.so"],
                   cwd=directory,check=True)
    elf = ELFFile(io.BytesIO((directory/"fixture.so").read_bytes()))
    stubs = ELFFile(io.BytesIO((directory/"stubs.o").read_bytes()))
    for name,address in ADDRESSES.items():
        section = elf.get_section_by_name(name)
        require(section["sh_addr"]==address,"fixture address")
        if name!=".personality":
            require(section.data()==stubs.get_section_by_name(name).data(),"unexpected test text")
    for number,(addr,(_,data)) in enumerate(sorted(tables.items())):
        section = elf.get_section_by_name(f".records{number}")
        require(section["sh_addr"]==addr and section.data()==data,"changed metadata")
    # Keep each metadata section confined to a non-executable segment.
    for address,(_,data) in tables.items():
        owner, = (s for s in elf.iter_segments() if s["p_type"]=="PT_LOAD" and
                  s["p_vaddr"]<=address and address+len(data)<=s["p_vaddr"]+s["p_filesz"])
        require(owner["p_flags"]==4,"metadata segment permissions")
    header, = (seg for seg in elf.iter_segments() if seg["p_type"]=="PT_GNU_EH_FRAME")
    require(tables[header["p_vaddr"]]==(".eh_frame_hdr",header.data()),"wrong index")
    for probe in probes:
        sec = elf.get_section_by_name(f".probe_{probe.name}")
        require(sec["sh_addr"]==probe.first-1 and
                sec.data().startswith(b"\xcc"*(probe.last-probe.first)), "missing probe")
    for seg in elf.iter_segments():
        if seg["p_type"]=="PT_LOAD":
            require(seg["p_flags"] in (4,5,6),"unsafe fixture permissions")


def run_fixture(directory, mode, group, *, expected_error=0):
    plan = "".join(f"probe_{r.name} {r.first:x} {r.last-r.first}\n" for r in group)
    result = subprocess.run(["./runner","./fixture.so",mode],cwd=directory,capture_output=True,
                            input=plan,text=True,timeout=30)
    if result.returncode!=expected_error:
        raise RuntimeError("unwind fixture",result.returncode,result.stdout,result.stderr)
    if expected_error==1:
        require(result.stderr.strip()=="unwind test failed at callback/cleanup/catch order",
                "wrong cleanup diagnostic")
    elif not expected_error:
        print(result.stdout,end="",flush=True)


def counterexamples(directory, tables, groups, mode="release"):
    # In the wrapper's LSDA, replace only the cleanup offset with zero,
    # using the same two-byte ULEB field. The original file is untouched.
    altered = dict(tables)
    address = 0x430BFF0
    name,data = altered[address]
    pos = 0x4368379-address
    require(name==".gcc_except_table" and data[pos:pos+2]==b"\xb0\x01","missing LSDA field")
    altered[address] = (name,data[:pos]+b"\x80\x00"+data[pos+2:])
    link_fixture(directory,altered,groups[0])
    run_fixture(directory,mode,groups[0],expected_error=1)
    # Exercise both old slots after the last POP and the one old slot
    # immediately before it. Require the specific failed register check.
    slots = 0
    for group in groups:
        for row in group:
            for distance in range(1,row.popped+1):
                link_fixture(directory,tables,[row],corrupt=distance)
                run_fixture(directory,mode,[row],expected_error=93)
                slots += 1
    expected = 0 if mode in ("v21b","v23s") else 3
    require(slots == expected,"incomplete red-zone diagnostics")
    print("detected omitted cleanup and", slots, "overwritten red-zone words")


def product_mode(data):
    digest = hashlib.sha256(data).hexdigest()
    for mode, expected in IMAGES.items():
        if mode != "original" and expected == digest:
            return mode
    raise ValueError("unsupported executable")


def verify(original, release):
    with tempfile.TemporaryDirectory(prefix="aya-frames-") as temp:
        directory = Path(temp)
        compile_runner(directory)
        raw = original.read_bytes()
        candidate = release.read_bytes()
        tag = product_mode(candidate)
        for mode,data in (("original",raw),(tag,candidate)):
            tables = metadata(data,mode)
            if mode in ("v21b","v23s"):
                from patcher import composed, refined
                features = refined.GROUPS if mode=="v21b" else composed.BASE_GROUPS
                selected = set(refined.selection(features)[0]) - {"rarity"}
                fixed = ()
                if mode=="v23s":
                    from verification import linear_roots, name_walk
                    linear_roots.shape(raw,data)
                    name_walk.check_flow(raw,data)
                    fixed = tuple(composed.inplace.ROOTS)
                groups = native_samples.batches(raw, data, serial=True, selected=selected, fixed=fixed)
            elif mode == "original":
                groups = [[]]
            else:
                groups = native_samples.batches(raw,data,serial=mode in patcher.SERIAL_BUILDS,
                                                current=mode in patcher.CURRENT_BUILDS,ordered=mode!="release")
            for group in groups:
                link_fixture(directory,tables,group)
                run_fixture(directory,mode,group)
            if mode!="original":
                counterexamples(directory,tables,groups,mode)


if __name__=="__main__":
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("release",type=Path)
    args = cli.parse_args()
    verify(args.original,args.release)
    sys.path.insert(0, str(SOURCE.parent))
    from verification import marker_exception
    print("Marker unwind controls", marker_exception.native(args.original.read_bytes(),
                                                             args.release.read_bytes()))
