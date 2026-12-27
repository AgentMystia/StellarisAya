"""Assemble independent, fixed-size Linux 27144646 research intervals.

The in-place family keeps the original file length, memory mappings,
constructors, data, exception tables and every original call address.
"""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile
from . import ORIGINAL, V22P, V22Q, build

WALK = ("name_walk",0x10761B7,0x1076230,0x1076230,0x1076240)
CONTEXT = ("trigger_context",0x124AE7E,0x124AE87,0x124AEA0,0x124AE87)
ROOTS = {
    "root_a": ("compact_roots", 0x1c2c6fd, 0x1c2c74c, 0x1c2c74c, 0x1c2c74c),
    "root_b": ("compact_roots", 0x1c2bb5e, 0x1c2bbb8, 0x1c2bce9, 0x1c2bce9),
    "root_c": ("compact_roots", 0x1c2cc5b, 0x1c2ccb4, 0x1c2ccc4, 0x1c2ccc4),
}
INSERT = {
    "insert_key": ("exact_insert", 0xa2b2e5, 0xa2b2eb, 0xa2b39a, 0xa2b2eb),
    "insert_copy": ("exact_insert", 0xa2b4a4, 0xa2b4ac, 0xa2b4ac, 0xa2b4ac),
    "insert_link": ("exact_insert", 0xa2b6dd, 0xa2b6e5, 0xa2b6e5, 0xa2b6e5),
    "insert_merge": ("exact_insert", 0xa382e5, 0xa382ed, 0xa382ed, 0xa382ed),
}
GROUPS = {
    "names":("name_walk.S",{"name_walk":WALK}),
    "context":("exact_trigger.S",{"trigger_context":CONTEXT}),
    "insert":("exact_insert.S",INSERT),
    "roots":("compact_roots.S",ROOTS),
}
VARIANTS = {
    "v22p": (V22P, ("context", "insert", "roots")),
    "v22q": (V22Q, ("context", "insert", "roots", "names")),
}


def compile_blocks(folder, groups, *, flags=(), definitions=None):
    definitions = GROUPS if definitions is None else definitions
    if not groups or set(groups)-set(definitions) or len(groups)!=len(set(groups)):
        raise ValueError("bad in-place selection", groups)
    sites={}
    objects=[]
    script=["native_bcmp = 0x8023e0;", "root_table = 0x3af7618;"]
    for key in groups:
        source, table=definitions[key]
        if sites.keys() & table.keys():
            raise ValueError("two implementations of the same site")
        sites.update(table)
        obj=key+".o"
        subprocess.run(["gcc","-c","-fPIC",*flags,build.PATCHES/source,"-o",obj],
                       cwd=folder,check=True)
        objects.append(obj)
    for name, (_, _, _, hit, miss) in sites.items():
        script.append(f"{name}_hit = {hit:#x}; {name}_miss = {miss:#x};")
    script.append("SECTIONS {")
    for name, (_, pc, *_) in sorted(sites.items(),key=lambda x:x[1][1]):
        script.append(f".site_{name} {pc:#x} : {{ KEEP(*(.site_{name})) }}")
    script.extend(["/DISCARD/ : { *(.note.GNU-stack) *(.comment) }","}"])
    (folder/"inplace.ld").write_text("\n".join(script)+"\n")
    subprocess.run(["ld","-T","inplace.ld","--build-id=none","--no-undefined",
                    "-o","inplace.elf",*objects],cwd=folder,check=True)
    linked=ELFFile(BytesIO((folder/"inplace.elf").read_bytes()))
    chunks={}
    for section in linked.iter_sections():
        if section["sh_flags"] & 2 and section.data_size:
            name=section.name.removeprefix(".site_")
            if name not in sites or section["sh_flags"]!=6 or name in chunks:
                raise ValueError("unexpected section",section.name)
            _,start,end,_,_=sites[name]
            if start!=section["sh_addr"] or end-start!=section.data_size:
                raise ValueError("interval does not fit",name)
            chunks[name]=(start,section.data())
    if set(chunks)!=set(sites):
        raise ValueError("missing block")
    return chunks


def replace(raw, chunks):
    data=bytearray(raw)
    regions=[]
    last=0
    for name,(pc,body) in sorted(chunks.items(),key=lambda x:x[1][0]):
        end=pc+len(body)
        if not max(last,build.RX_START)<=pc<end<=build.RX_END:
            raise ValueError("overlap or non-executable destination",name)
        for image in (raw[pc:end],body):
            if sum(i.size for i in build.DIS.disasm(image,pc))!=len(body):
                raise ValueError("partial instruction",name)
        data[pc:end]=body
        last=end
        regions.append(dict(name=name,start=pc,end=end,old_sha=sha256(raw[pc:end]).hexdigest(),
                            new_sha=sha256(body).hexdigest()))
    return bytes(data),regions


def make(folder, raw, groups=tuple(GROUPS)):
    if sha256(raw).hexdigest()!=ORIGINAL:
        raise ValueError("wrong build")
    data, regions=replace(raw,compile_blocks(folder,groups))
    if len(data)!=len(raw):
        raise ValueError("new layout")
    manifest=dict(original=ORIGINAL,sha256=sha256(data).hexdigest(),
                  features=sorted(groups),regions=regions)
    (folder/"manifest.json").write_text(json.dumps(manifest,indent=1,sort_keys=True)+"\n")
    path=folder/"stellaris"
    with path.open("xb") as out:
        out.write(data)
    path.chmod(0o500)
    print("In-place build",sorted(groups),manifest["sha256"])
    return data


if __name__=="__main__":
    args=ArgumentParser(description=__doc__)
    args.add_argument("stock",type=Path)
    args.add_argument("folder",type=Path)
    args.add_argument("--groups",nargs="+",choices=GROUPS,default=list(GROUPS))
    a=args.parse_args()
    a.folder.mkdir(mode=0o700,parents=True)
    make(a.folder,a.stock.read_bytes(),a.groups)
