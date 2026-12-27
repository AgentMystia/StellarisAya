"""Independent comparison using binutils' interpreted frame rows."""
from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from struct import pack
import subprocess
from tempfile import TemporaryFile

from patcher import ORIGINAL,V25I
from .root_flow import require


HDR=re.compile(rb"0x[0-9a-f]+ \(offset: 0x([0-9a-f]+)\) -> 0x[0-9a-f]+ fde=\[\s*([0-9a-f]+)\]")
ENTRY=re.compile(rb"([0-9a-f]+) [0-9a-f]+ [0-9a-f]+ (CIE|FDE) (.+)")
SPAN=re.compile(rb"cie=([0-9a-f]+) pc=([0-9a-f]+)\.\.([0-9a-f]+)")
CODE=0x3829680


def read_rows(lines):
    table={}
    ordered=False
    common={}
    frames={}
    current=None
    for line in lines:
        text=line.strip()
        if not ordered:
            if text==b"Contents of the .eh_frame section:":
                ordered=True
            elif b"fde=[" in text:
                row=HDR.fullmatch(text)
                require(row,"unrecognized header row",text[:80])
                pc,offset=(int(x,16) for x in row.groups())
                require(pc not in table,"duplicate header PC",hex(pc))
                table[pc]=offset
            continue
        if not text or text.endswith(b"ZERO terminator"):
            current=None
            continue
        row=ENTRY.fullmatch(text)
        if row:
            p,kind,info=row.groups()
            p=int(p,16)
            if kind==b"CIE":
                require(p not in common,"duplicate CIE")
                current=common[p]=[info]
            else:
                parsed=SPAN.fullmatch(info)
                require(parsed,"missing PC span",text)
                cie,pc,end=(int(s,16) for s in parsed.groups())
                require(cie in common and pc in table and table.pop(pc)==p and end>pc,
                        "header does not recover the frame",hex(pc))
                current=frames[pc]=[pack("<QQ",pc,end),*common[cie]]
        else:
            require(current is not None and (text.startswith(b"LOC") or re.match(rb"[0-9a-f]{16} ",text)),
                    "unclassified frame row",text[:80])
            current.append(b" ".join(text.split()))
    require(ordered and not table and len(common)==2,"unresolved table")
    return frames


def extract(path,identity):
    with path.open("rb") as f:
        import hashlib
        require(hashlib.file_digest(f,"sha256").hexdigest()==identity,"input identity")
    with TemporaryFile() as errors:
        with subprocess.Popen(["readelf","-W","--debug-dump=frames-interp",path],stdout=subprocess.PIPE,
                              stderr=errors,env=os.environ|{"LC_ALL":"C"}) as proc:
            try:
                result=read_rows(proc.stdout)
            finally:
                proc.stdout.close()
        errors.seek(0)
        require(proc.returncode==0 and not errors.read(1),"reader diagnostics")
    return result


def check(raw,product,*,identity=V25I,width=364):
    original=extract(raw,ORIGINAL)
    actual=extract(product,identity)
    require(len(original)==147531 and len(actual)==147532,"entry count")
    rows=actual.pop(CODE)
    require(original==actual,"changed original interpreted rows")
    require(rows[0]==pack("<QQ",CODE,CODE+width) and rows[-2].split()[0]==b"LOC","shared interval")
    keys=rows[-2].split()
    values=rows[-1].split()
    demand=dict(zip(keys,values,strict=True))
    require(demand=={b"LOC":b"0000000003829680",b"CFA":b"rsp+128",b"rbx":b"c-56",b"rbp":b"c-16",
                     b"r12":b"c-48",b"r13":b"c-40",b"r14":b"c-32",b"r15":b"c-24",b"ra":b"c-8"},
            "shared rule",demand)
    hashed=sha256()
    count=0
    for pc in sorted(original):
        for row in original[pc]:
            hashed.update(pack("<I",len(row)))
            hashed.update(row)
            count+=bool(re.match(rb"[0-9a-f]{16} ",row))
    return dict(original=ORIGINAL,product=identity,existing=len(original),rows_including_inherited=count,
                normalized=hashed.hexdigest(),shared={k.decode():v.decode() for k,v in demand.items()})


if __name__=="__main__":
    arg=ArgumentParser(description=__doc__)
    arg.add_argument("original",type=Path)
    arg.add_argument("product",type=Path)
    args=arg.parse_args()
    print(json.dumps(check(args.original,args.product),sort_keys=True,indent=1))
