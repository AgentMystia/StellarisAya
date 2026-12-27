"""A low-byte signed loop for the resource caller and an exact final-page return.

Local validation fixtures only. Enter through the actual zero-based setup,
with fixed 4 KiB page permissions and normal restoration of signals.
"""
from io import BytesIO
from argparse import ArgumentParser
from bisect import bisect_right
import json
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from unittest.mock import patch
import subprocess

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,build,unwind,page_scan
from . import resource_gate as prior,blocks,countdown,page_scan_cases as cases,serial_vectors
from . import page_scan_native as native
from . import resource_signed_paths as proof, scan_refinement as scans, page_scan_paths as grouped
from .register_machine import DIS
from .resource_gate import NAME,SITE,HEAD,HIT,MISS,SPLIT,PAD,END,TARGET
from .root_flow import require,take


TAIL=TARGET+512
RECOVER={8:TARGET+0xb3,16:TARGET+0x10a}
BEGIN=0xde1abe


def edge(op,pc,dest):
    return op+pack("<i",dest-pc-len(op)-4)


def selection(*,lost=False):
    # Both comparisons must have e in the first operand.
    done=b"\xeb" if lost else b"\x74"
    relay=bytes.fromhex("eb0a 4839f9")+done+b"\x61"+prior.near(HEAD-5)
    return relay+prior.STOCK[12:21]+bytes.fromhex("4038f9 7ff2 ebe6")


def finish(*,small=False):
    # With y = base+p+3 the load crosses from the previous last byte
    # precisely when the page offset of y is less than four.
    advance=bytes.fromhex("488d7c3e03 f7c7")+pack("<I",4094 if small else 4092)
    reset=bytes.fromhex("4829f7 4883ef03")
    cmp=bytes.fromhex("4839f9")
    body=reset+bytes.fromhex("392c3e")
    pc=TAIL+len(advance)+2
    body+=edge(b"\x0f\x84",pc+len(body),HIT)
    body+=bytes.fromhex("4883c704")+cmp
    body+=bytes((0x75,(TAIL-(pc+len(body)+2))%256))
    body+=edge(b"\xe9",pc+len(body),MISS)
    again=reset+cmp
    again+=edge(b"\xe9",pc+len(body)+len(again),HEAD)
    return advance+bytes([0x74,len(body)])+body+again


def fixture(blob,lanes,*,signal=False,lost=False,small=False,bypass=False):
    width=RECOVER[lanes]
    seq=selection(lost=lost)
    trailer=finish(small=small)
    elf=ELFFile(BytesIO(blob))
    def where(addr,n):
        pos,=elf.address_offsets(addr,n)
        return pos
    out=bytearray(blob)
    def change(addr,old,new):
        pos=where(addr,len(old))
        require(len(old)==len(new) and out[pos:pos+len(old)]==old,"different source",hex(addr))
        out[pos:pos+len(old)]=new
    prefix=b"\xcc"*12 if signal else prior.STOCK[:12]
    change(PAD,prefix+prior.STOCK[12:21]+prior.near(SPLIT)+prior.STOCK[-2:],seq)
    if not bypass:
        branch=b"\x0f\x85"
        change(width,edge(branch,width,HEAD),edge(branch,width,TAIL))
        change(TAIL,b"\x90"*len(trailer),trailer)
    return bytes(out)


def machines(*images):
    return [serial_vectors.guest(blob,{NAME:SITE}) for blob in images]


def counterexamples(raw,source,data,lanes,spec):
    bad=fixture(source,lanes,bypass=True)
    wrong=fixture(source,lanes,lost=True)
    shorter=fixture(source,lanes,small=True)
    stock,new,naive,lost,narrow=machines(raw,data,bad,wrong,shorter)
    _,hit,miss=cases.values(spec)
    def run(g,base,keys,count):
        return cases.observation(g,NAME,spec,base,keys,0,count*4)
    # 65 rows, only 34 readable. W returns before the last readable
    # row at p=132. Signed 4>−120, but 4-136 sets carry unlike 260-136.
    a,b,c=(run(vm,blocks.END-4*34,miss*34,65) for vm in (stock,new,naive))
    require(a==b and a[0] is c[0] is None and a[1]==c[1] and
            [k for k in a[2] if a[2][k]!=c[2][k]]==["eflags"] and
            a[2]["eflags"]^c[2]["eflags"]==1,"early return witness")
    flags=[hex(row[2]["eflags"]) for row in (a,c)]
    a,b,c=(run(vm,blocks.HEAP+0x800,miss+hit,65) for vm in (stock,new,lost))
    require(a==b and a[0]==HIT and c[0]==MISS,"missing full compare witness")
    a,b,c=(run(vm,blocks.END-5,miss+miss[:1],65) for vm in (stock,new,narrow))
    require(a==b and a[0] is c[0] is None and a[1]==c[1] and
            a[2]["rip"]==blocks.B+HEAD and c[2]["rip"]!=a[2]["rip"],"page mask witness")
    return dict(count=65,readable=34,flags=flags,stops=[hex(HIT),hex(MISS)],
                faults=[hex(row[2]["rip"]-blocks.B) for row in (a,c)])


def fault_inputs():
    for count in (*range(129),*range(1023,1028),2047):
        for tail in range(4):
            for more in (1,2,8,16,17,31,32,64,1<<20,0):
                for flags in (0x202,0xad7):
                    yield count,tail,count+more if more else 0x7fffffff,flags


def fault_trials(original,products):
    raw=original.read_bytes()
    require(build.digest(raw)==ORIGINAL,"wrong native control")
    ends={k:countdown.original(raw,k)[2] for k in native.page.SITES}
    header,sep,_=native.SOURCE.read_text().partition("static void exercise(")
    require(sep and "static void capture(" in header,"missing signal recorder")
    code=header+Path(__file__).with_suffix(".cpp").read_text()
    with TemporaryDirectory() as root:
        folder=Path(root).resolve()
        probe=folder/"probe.cpp"
        probe.write_text(code)
        with patch.object(native,"SOURCE",probe):
            stock,base=native.collect(folder/"O",original,ORIGINAL,ends)
            for row,(n,rem,size,flags) in zip(stock,fault_inputs(),strict=True):
                require(row[:7]==(11,12,4*size,14,native.END-4*n-rem,4*n,0xb471fad3)
                        and row[15]==HEAD and row[18]==14 and row[20:]==(native.END,2)
                        and (n or (row[16]&0x8d5)==(flags&0x8d5)),"stock fault")
            report=dict(cases=len(stock),original=base,probe=build.digest(probe.read_bytes()),tests={})
            for n in RECOVER:
                key="W"+str(n)
                records,ref=native.collect(folder/key,products/key/"stellaris",prior.expected(key),ends)
                require(records==stock,"W fault")
                binary=(folder/key/"check").read_bytes()
                result=report["tests"]["J"+str(n)]={"reference":ref}
                for bad in (False,True):
                    exe=fixture(binary,n,signal=True,bypass=bad)
                    test=folder/(key+("-naive" if bad else "-corrected"))
                    test.write_bytes(exe)
                    test.chmod(0o500)
                    answer=subprocess.check_output([test],timeout=60)
                    rows=list(native.RECORD.iter_unpack(answer))
                    diff=[]
                    for args,left,right in zip(fault_inputs(),stock,rows,strict=True):
                        if left==right:
                            continue
                        require(bad and left[:16]+left[17:]==right[:16]+right[17:],"unexpected fault",args)
                        diff.append([*args,hex(left[16]),hex(right[16])])
                    require(bool(diff)==bad,"early return control")
                    example=next((r for r in diff if r[:4]==[34,0,65,0x202]),None)
                    require(not bad or example and int(example[4],16)^int(example[5],16)==1,
                            "missing carry witness")
                    result["naive" if bad else "corrected"]=dict(program=build.digest(exe),
                        data=build.digest(answer),changed=len(diff),example=example)
    return report


def control_flow(raw,source,image,spec,lanes):
    """Specialize the proved W return edge and protect the caller's preconditions."""
    key="W"+str(lanes)
    older=json.loads((prior.EVIDENCE/("page-scan-"+key+".json")).read_bytes())
    require(older["candidate"]==build.digest(source) and older["original"]==build.digest(raw),"source")
    stock=ELFFile(BytesIO(raw))
    elf=ELFFile(BytesIO(image))
    index=unwind.index(stock)
    start,entry=index[bisect_right(index,(HEAD,1<<64))-1]
    base,info=unwind._info(stock)
    frame=info._parse_entry_at(entry-base)
    limit=start+frame["address_range"]
    require(start==0xde1a70 and frame["initial_location"]==start,"resource frame")
    path,origin=scans.entry(scans.instructions(raw,start,limit),{HEAD:(spec,END,HIT,MISS)},HEAD)
    require(origin==older["sites"][NAME]["upstream"] and min(path)==BEGIN and max(path)==HEAD,
            "caller setup",path)
    tail=TAIL+len(finish())
    fde=scans.extensions(elf)[TARGET]
    stop=TARGET+fde["address_range"]
    old=scans.instructions(source,TARGET,stop)
    recent=scans.instructions(image,TARGET,stop)
    require(stop<=TAIL and [o.address for o,j in zip(old,recent,strict=True) if o.bytes!=j.bytes]
            ==[RECOVER[lanes]],"changed W body")
    require(take(DIS,source,RECOVER[lanes],"jne 0xde1ae0")==RECOVER[lanes]+6 and
            take(DIS,image,RECOVER[lanes],"jne 0x5910200")==RECOVER[lanes]+6,
            "old and new continuation")
    require(raw[start:PAD]==image[start:PAD] and raw[END:limit]==image[END:limit],"other caller edits")
    upstream=scans.instructions(source,HEAD,page_scan.BRANCHES[NAME][2])
    checked=grouped.prove(upstream,old,spec,HIT,MISS,key)
    require(checked==older["sites"][NAME]["candidate"],"wrong W proof")
    caller=scans.instructions(image,start,limit)
    resume=scans.instructions(image,TAIL,tail)
    code={ins.address:ins for ins in caller+recent+resume}
    protected={p for p in code if BEGIN<=p<END or TARGET<=p<stop or TAIL<=p<tail}
    allowed={p for p in protected if p>=PAD}
    direct=scans.direct(image,elf,code,protected,allowed)
    return dict(entered=origin,head=hex(start),end=hex(limit),direct=direct,
                inherited=len(checked["answers"]),guard=hex(RECOVER[lanes]),
                extra=[hex(TAIL),hex(tail)],previous_end=hex(stop))


def audit(original,products):
    raw=original.read_bytes()
    require(__debug__ and build.digest(raw)==ORIGINAL and raw[PAD:END]==prior.STOCK,"wrong caller")
    _,spec,end=countdown.original(raw,NAME)
    require(end==END and spec.key=="ebp" and spec.base=="rsi" and spec.cursor=="rdi" and
            spec.limit=="rcx","unexpected table")
    output=dict(stock=ORIGINAL,gate=build.digest(selection()),tail=build.digest(finish()),
                native=fault_trials(original,products),checks={})
    for width in RECOVER:
        source=(products/("W"+str(width))/"stellaris").read_bytes()
        require(build.digest(source)==prior.expected("W"+str(width)),"unexpected source")
        data=fixture(source,width)
        record=output["checks"]["J"+str(width)]={}
        record["origin"]=control_flow(raw,source,data,spec,width)
        record["short"]=proof.body(data)
        record["tail"]=proof.finish(data)
        record["mutation"]=proof.finish(fixture(source,width,small=True),negative=True)["tail_or_head"]
        record["negative"]=counterexamples(raw,source,data,width,spec)
        record["history"]=prior.examples(raw,data,spec)
        print(width,record["history"],flush=True)
    return output


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("original",type=Path)
    parser.add_argument("products",type=Path)
    parser.add_argument("result",type=Path)
    args=parser.parse_args()
    data=audit(args.original,args.products)
    with args.result.open("x") as dst:
        print(json.dumps(data,sort_keys=True,indent=1),file=dst)
