"""Time ordered literal calls using the real country getter and a checked valid slot."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from struct import unpack_from
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
from patcher import ORIGINAL,V25RA,build
from verification import flag_cursor as proof
from verification.root_flow import require
from . import flag_page as old,flag_trace as driver,flag_trace_data as source


EVIDENCE=old.HERE.parent/"evidence"
HISTORY=EVIDENCE/"flag-country.json"
REPLAY=EVIDENCE/"flag-country-replay.json"
PLAN=old.HERE/"flag-country-time-plan.zh-CN.md"
HEADER=old.HERE/"flag_country.h"
GET=0x2d7f280
SCOPE,STOP=0x16c5dc0,0x16c6437
DISPATCH=0x391047c
DATABASE=0x4ace2d0
FALLBACK=0x4ac32c8
TAGS=("eq24cO","eq24cRA")
OFFSET=3680


def ingredients():
    return {p.name:build.digest(p.read_bytes()) for p in (PLAN,HISTORY,REPLAY,HEADER,Path(__file__),
            driver.MAIN,Path(driver.__file__),Path(old.__file__),Path(source.__file__),
            Path(proof.__file__),driver.CERT,driver.CONTROL)}


def histories():
    data=json.loads(HISTORY.read_bytes())
    replay=json.loads(REPLAY.read_bytes())
    require([r["identity"] for r in data["runs"]]==replay["programs"]==[ORIGINAL,V25RA],"programs")
    require(tuple(r["tag"] for r in data["runs"])==TAGS and
            {r["tag"]:r["file"] for r in data["runs"]}==replay["observations"],"history labels")
    return data["runs"],replay["per_program"]["histories"]


def literal(row):
    require(row["kind"]=="dispatch" and row["resolved"] and not row["cached"] and
            row["branch"]=="valid" and row["vtable"]==0x4736450 and row["mask"]==4 and
            not row["global_table"] and row["getter"]==GET and row["stable_header"] and
            row["same_mask"] and row["same_cache"],"unexpected getter")
    if not row["literal"]:
        return None
    items=tuple(row["items"])
    hit=items.index(row["key"]) if row["key"] in items else -1
    return source.Row(items,row["offset"],row["size"],row["key"],hit).validate()


def select(folder):
    records,replay=histories()
    for role,run in zip(("O","Ra"),records,strict=True):
        tag=run["tag"]
        data=(folder/tag/"home/flag-country.jsonl").read_bytes()
        require(build.digest(data)==run["file"],"different raw observations")
        lines=iter(data.splitlines())
        for step,info,expected in zip(source.STEPS,run["windows"],replay[tag]["windows"],strict=True):
            size=info["bounds"]["limit"] if step==31 else 512
            require(not info.get("bounds",{}).get("early") and not info["unmatched"] and
                    info["branches"]=={"valid":512},"unconfirmed return")
            window=[]
            for j in range(size):
                row=json.loads(next(lines))
                require(row["step"]==step and row["index"]==j,"observation order")
                if j<512:
                    item=literal(row)
                    if item is not None:
                        window.append(item)
            stop=step+(1 if step==31 else 100)
            require(json.loads(next(lines))==dict(kind="window",first=step,stop=stop,count=size),"alignment")
            require(len(window)==expected["literal"]["calls"] and sum(q.reads for q in window)==
                    expected["literal"]["reads"] and len({q.table for q in window})==1 and
                    window[0].offset==OFFSET and window[0].index==140 and
                    all(q.index<0 for q in window[1:]),"replay projection")
            yield f"{role}/{step}",window
        require(next(lines,None) is None,"extra windows")


def slices(raw,name):
    require(build.digest(raw)==old.PRODUCTS[name],"wrong input image")
    elf=ELFFile(BytesIO(raw))
    at=DISPATCH+12
    require(DISPATCH+unpack_from("<i",raw,at)[0]==0x16c63ec,"different country jump")
    # The getter and the flag predicate occupy the same page. Put them in
    # the same load segment. Only the table slot selected by mask 4 is used.
    areas={"get_table":(GET,raw[GET:proof.TAIL+13],5),
           "scope_route":(SCOPE,raw[SCOPE:STOP],5),
           "dispatch_entry":(at,raw[at:at+4],4),
           "country_database":(DATABASE,bytes(8),6),
           "empty_country":(FALLBACK,bytes(8),6)}
    if name=="Z8":
        n=old.TARGETS[name][0]
        areas["scan"]=(old.HELPER,raw[old.HELPER:old.HELPER+n],5)
    if name=="R":
        for part in ("sre","aya"):
            section=elf.get_section_by_name(".text."+part)
            require(section is not None and section["sh_flags"]==6,"missing reference code")
            areas[part]=(section["sh_addr"],section.data(),5)
    return areas


def compile_sections(temp,parts):
    assembly=[".text",".globl _start","_start:","call run","mov %eax,%edi","mov $60,%eax",
              "syscall","ud2",".globl predicate",f".set predicate, get_table+{proof.START-GET}"]
    headers=[]
    lines=[]
    for key,(addr,code,perm) in sorted(parts.items(),key=lambda pair:pair[1][0]):
        (temp/(key+".bin")).write_bytes(code)
        attrs={4:"a",5:"ax",6:"aw"}[perm]
        assembly.extend([f'.section .guest_{key},"{attrs}",@progbits',f".globl {key}",key+":",
                         f'.incbin "{key}.bin"'])
        headers.append(f"seg_{key} PT_LOAD FLAGS({perm});")
        lines.append(f".guest_{key} {addr:#x} : {{ *(.guest_{key}) }} :seg_{key}")
    assembly.append('.section .note.GNU-stack,"",@progbits')
    script=f"""
    ENTRY(_start)
    PHDRS {{ {' '.join(headers)} task PT_LOAD FLAGS(5); vars PT_LOAD FLAGS(6); data PT_LOAD FLAGS(4); }}
    SECTIONS {{
        {' '.join(lines)}
        .task 0x6000000 : {{ *(.text*) }} :task
        .vars 0x6100000 : {{ *(.data*) }} :vars
        .bss 0x6200000 : {{ *(.bss*) *(COMMON) }} :vars
        .observations 0x7000000 : {{ *(.rodata*) }} :data
        /DISCARD/ : {{ *(.comment) *(.eh_frame*) *(.note*) }}
    }}"""
    (temp/"units.S").write_text("\n".join(assembly)+"\n")
    (temp/"layout.ld").write_text(script)
    subprocess.run(["gcc","-c","units.S","-o","units.o"],cwd=temp,check=True)


def linked(image,parts,label):
    elf=ELFFile(BytesIO(image))
    addresses={}
    for key,(addr,data,mode) in parts.items():
        section=elf.get_section_by_name(".guest_"+key)
        require(section["sh_addr"]==addr and section["sh_size"]==len(data),"wrong guest",key)
        hit=section.data()
        if key=="get_table":
            lo=proof.START-GET
            require(hit[:lo]==data[:lo] and
                    (hit[lo:]==data[lo:] if label not in proof.CODE else
                     hit[lo:]==data[lo:proof.SHORT-GET]+proof.CODE[label]+data[proof.MISS-GET:]),
                    "different predicate")
            addresses[key]=build.digest(hit[:lo])
            addresses["predicate"]=build.digest(hit[lo:])
        else:
            require(hit==data,"different guest data")
            addresses[key]=build.digest(data)
        owners=[seg for seg in elf.iter_segments() if seg["p_type"]=="PT_LOAD" and seg["p_vaddr"]<=addr and
                addr+len(data)<=seg["p_vaddr"]+seg["p_filesz"]]
        require(len(owners)==1 and owners[0]["p_flags"]==mode,"wrong mapping")
    sym,=elf.get_section_by_name(".symtab").get_symbol_by_name("predicate")
    require(sym["st_value"]==proof.START,"caller destination")
    for sec,mode in ((".task",5),(".observations",4),(".bss",6)):
        fragment=elf.get_section_by_name(sec)
        owners=[p for p in elf.iter_segments() if p.section_in_segment(fragment)]
        require(len(owners)==1 and owners[0]["p_flags"]==mode,"runner permissions")
    return addresses


def programs(temp,folder,stock,z8,data,records):
    (temp/"recorded.inc").write_bytes(data)
    result={}
    base=None
    for mode,value in (("test",1),("trial",0)):
        subprocess.run(["gcc","-c","-ffreestanding","-fno-pic","-fno-builtin","-fno-stack-protector",
                        "-fno-tree-loop-distribute-patterns","-Wall","-Wextra","-Werror","-O2",
                        "-I.","-DCOUNTRY=1","-DCHECK_ONLY="+str(value),driver.MAIN,"-o",mode+".o"],
                       cwd=temp,check=True)
    for name,path in (("O",stock),("R",old.PRIVATE/"v9/stellaris"),("Z8",z8)):
        areas=slices(path.read_bytes(),name)
        if base is None:
            base=areas
        require(all(areas[k]==base[k] for k in base if k!="get_table") and
                areas["get_table"][1][:16]==base["get_table"][1][:16],"changed lookup before predicate")
        compile_sections(temp,areas)
        for mode in ("test","trial"):
            subprocess.run(["ld","--build-id=none","-T","layout.ld","units.o",mode+".o","-o","assembled"],
                           cwd=temp,check=True)
            original=(temp/"assembled").read_bytes()
            elf=ELFFile(BytesIO(original))
            at,=elf.address_offsets(proof.SHORT,len(proof.CODE["O"]))
            for key in (tuple(proof.CODE) if name=="O" else (name,)):
                image=original
                if key in proof.CODE:
                    code=proof.CODE[key]
                    require(image[at:at+len(code)]==proof.CODE["O"],"different scalar body")
                    image=image[:at]+code+image[at+len(code):]
                pieces=linked(image,areas,key)
                slot=result.setdefault(key,dict(parent=old.PRODUCTS[name],pieces=pieces))
                require(pieces==slot["pieces"],"different dry and timing code")
                target=folder/key/mode
                target.parent.mkdir(exist_ok=True)
                with target.open("xb") as out:
                    out.write(image)
                target.chmod(0o500)
                slot[mode]=build.digest(image)
                slot[mode+"_code"]=build.digest(elf.get_section_by_name(".task").data())
                slot[mode+"_data"]=build.digest(elf.get_section_by_name(".observations").data())
                if mode=="test":
                    driver.collect(target,slot[mode],records,True)
    return {k:result[k] for k in driver.KEYS}


def expected_series():
    records,replay=histories()
    for role,run in zip(("O","Ra"),records,strict=True):
        for step,info,expected in zip(source.STEPS,run["windows"],replay[run["tag"]]["windows"],strict=True):
            count=expected["literal"]["calls"]
            total=expected["literal"]["reads"]
            groups=[g for g in info["groups"] if g["literal"]]
            length,={n for g in groups for n in g["lengths"]}
            require(count==sum(g["queries"] for g in groups) and count in (424,445,512)
                    and all(g["offsets"]==[OFFSET] for g in groups) and expected["literal"]["hits"]==1
                    and total==141+length*(count-1) and OFFSET+2*141<=4096<OFFSET+2*length,
                    "unexpected literal distribution")
            yield dict(name=f"live/{role}/{step}",calls=count,reads=total,hits=1,first=0,
                       answer=1,affected=total-1,changes_page=count-1,spans=1,
                       total=count*((source.QUERIES+count-1)//count))
    for label,rows in source.tasks([]):
        yield source.signature(label,rows)


def validate(data):
    require(data["ingredients"]==ingredients() and data["cpu"]==old.CPU and
            data["queries"]==source.QUERIES,"changed country procedure")
    records=data["records"]
    require(records==list(expected_series()) and len(records)==78,"different country input")
    versions=data["programs"]
    require(tuple(versions)==driver.KEYS,"expected seven versions")
    cert=json.loads(driver.CERT.read_bytes())["variants"]
    for mode in ("test","trial"):
        require(len({v[mode] for v in versions.values()})==len(driver.KEYS),"same program")
        for label in ("_code","_data"):
            require(len({v[mode+label] for v in versions.values()})==1,"different driver or table")
    depend=("get_table","country_database","empty_country","dispatch_entry","scope_route")
    for part in depend:
        require(len({v["pieces"][part] for v in versions.values()})==1,"different getter")
    for name,record in versions.items():
        require(record["parent"]==old.PRODUCTS["O" if name in proof.CODE else name],"wrong image")
        if name in proof.CODE:
            require(record["pieces"]["predicate"]==cert[name]["predicate"] and
                    cert[name]["queries"]["reads_and_exits"]["status"]=="unsat","missing scalar certificate")
    return records


def prepare(folder,stock,z8,live):
    encoded,records=source.header(select(live))
    require(records==list(expected_series()),"wrong order, answer or working set")
    folder.mkdir(mode=0o700)
    with TemporaryDirectory(dir=folder) as tmp:
        cases=programs(Path(tmp),folder,stock,z8,encoded,records)
    data=dict(ingredients=ingredients(),programs=cases,records=records,cpu=old.CPU,
              queries=source.QUERIES,header=build.digest(encoded))
    validate(data)
    with (folder/"inputs.json").open("x") as f:
        print(json.dumps(data,indent=1),file=f)
    print(len(cases),len(records),data["header"])


def report(data):
    return driver.summary(data,validate_data=validate)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--live",type=Path,default=old.PRIVATE.parent/"live")
    cli.add_argument("--original",type=Path)
    cli.add_argument("--z8",type=Path)
    args=cli.parse_args()
    if args.action=="prepare":
        if not args.original or not args.z8:
            cli.error("need --original and --z8")
        prepare(args.path,args.original,args.z8,args.live)
    elif args.action=="time":
        driver.measure(args.path,validate_data=validate)
    else:
        print(json.dumps(report(json.loads(args.path.read_bytes())),indent=1))
