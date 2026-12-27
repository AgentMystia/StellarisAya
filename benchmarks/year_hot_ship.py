"""Build and test both ship searches. Timing is an independent opt-in command."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
import subprocess
from unittest.mock import patch

from patcher import ORIGINAL,RELEASE,angle_product,build,year_hot_ship as patcher
from verification import year_hot_ship as proof
from verification.root_flow import require
from . import year_hot as base,year_hot_select as previous


ROLES = ("O","M","R",*patcher.VERSIONS)
LENGTHS = sorted(set(previous.LENGTHS)|{2,3,7,9,15,30,33,34,62,63,64,65,66,106,109,113,115})
PAIRED = (1,4,8,16,31,32,33,47,60,63,64,65,107,108,114,126,214,252)
SIGNAL = (*LENGTHS,1023,1024,1025,0x7fffffff,0x80000000,0xffffffff)
SOURCE = Path(__file__).resolve().with_suffix(".cpp")
SETUP = base.fault_setup


def source():
    old,split,_ = base.SOURCE.read_text().partition("int main(")
    require(split,"different parent harness")
    def values(name,items):
        return "static constexpr U "+name+"[]={"+",".join(map(str,items))+"};"
    require(values("sizes",previous.PRIOR) in old,"wrong reference sizes")
    old = old.replace(values("sizes",previous.PRIOR),values("sizes",LENGTHS))
    for title in ("static int faults()","static void trial(bool timed)"):
        old = old.replace(title,"[[maybe_unused]] "+title)
    return "\n".join((old,values("signal_lengths",SIGNAL),values("paired_lengths",PAIRED),
                      SOURCE.read_text()))


def setup(name,address):
    lines = SETUP(name,address)
    if name=="ship_a":
        lines += [".global bad_ship","bad_ship:","lea rax,[rsp-16]","mov [rip+expected_rsp],rax"]
        lines += [f"mov {r},{i}" for i,r in enumerate(base.REGISTERS,11)
                  if r not in ("rdi","rsi","rdx")]
        lines.append("jmp ship")
    return lines


def cases():
    for n in SIGNAL:
        if 0<n<=0x7fffffff:
            for q in range(min(n,1026)):
                if q>65 and q not in (n-1,107,108,114) and q<1022:
                    continue
                for _ in range(4):
                    yield "first",n,q,patcher.HEAD
                    if q:
                        yield "second",n,q,patcher.SECOND
        if 1025<n<=0x7fffffff:
            continue
        yield "mask",n,0,proof.MASK
        yield "relation",n,0,None
        if 0<n<=1025:
            yield "first_row",n,0,None
            yield "second_row",n,0,None
    yield "count",0,0,patcher.FIRST+2


def signals(path,reference,aliases,receipts):
    name = path.parent.name
    R = base.native.RECORD
    packet = subprocess.check_output([path,"ship_signals"],timeout=60)
    old = reference.setdefault("O",packet)
    counts,changed,locations = Counter(),Counter(),{}
    normalized = bytearray()
    maps = {}
    for scope in ("short","long"):
        forward = {int(k,16):int(v,16) for k,v in aliases.get(name,{}).get(scope+"_faults",{}).items()}
        inverse = {v:k for k,v in forward.items()}
        require(len(forward)==len(inverse),"ambiguous fault mapping")
        maps[scope] = forward,inverse
    for row,stock,(mode,n,q,site) in zip(R.iter_unpack(packet),R.iter_unpack(old),cases(),strict=True):
        pc = stock[15]
        require((site is None or site==pc) and stock[18]==14 and
                stock[20:]==(base.native.END,2),"wrong reference fault",mode,n,q,hex(pc))
        if mode in ("first","second"):
            require(stock[0 if mode=="first" else 5]==q*4,"wrong cursor",mode,n,q)
        scope = "long" if 63<n<=0x7fffffff else "short"
        forward,inverse = maps[scope]
        expected = forward.get(pc,pc)
        require(row[:15]==stock[:15] and row[15]==expected and row[16:]==stock[16:],
                "wrong native signal",name,mode,n,q,hex(pc),hex(row[15]),hex(expected),
                [i for i,(x,y) in enumerate(zip(row,stock,strict=True)) if x!=y])
        key = scope+"/"+mode
        counts[key] += 1
        changed[key] += int(pc!=row[15])
        locations.setdefault(key,set()).add((hex(pc),hex(row[15])))
        normalized.extend(R.pack(*row[:15],inverse.get(row[15],row[15]),*row[16:]))
    receipts[name] = dict(raw=build.digest(packet),reference=build.digest(old),counts=dict(counts),
                          changed=dict(changed),locations={k:sorted(v) for k,v in locations.items()})
    return bytes(normalized)


def keys():
    return ({f"ship/0/{n}/{k}" for n in LENGTHS for k in range(4 if n else 1)}
            |{f"paired/0/{n}/{k}" for n in PAIRED for k in range(8)})


def outputs(path):
    result = subprocess.check_output([path],timeout=30)
    seen = set()
    for row in result.decode().splitlines():
        a,b,c,d,reps,total,elapsed = row.split()
        key = "/".join((a,b,c,d))
        require(key not in seen and int(reps)==32 and int(total)>=0 and int(elapsed)==0,
                "incorrect fixture",key)
        seen.add(key)
    require(seen==keys(),"missing ship workload")
    return result


def cohort(folder):
    folder.mkdir(mode=0o700,parents=True)
    versions = Path("../build/static-recompile/candidates").resolve()
    stock = Path("../../bootstrap/stellaris").resolve()
    path,v9 = (versions/k/"stellaris" for k in ("v28m","v9"))
    raw,m = stock.read_bytes(),path.read_bytes()
    roles = {"O":(stock,ORIGINAL),"M":(path,angle_product.PRODUCT),"R":(v9,RELEASE)}
    aliases = {}
    for kind in patcher.VERSIONS:
        place = folder/kind
        trial = patcher.construct(raw,m,place,kind)
        record = aliases[kind] = proof.check(raw,m,trial,kind)
        with (place/"year_hot_ship.json").open("x") as file:
            print(json.dumps(record,sort_keys=True,indent=1),file=file)
        roles[kind] = place/"stellaris",record["candidate"]
        print(kind,record["candidate"],record["complete"],record["publication"],flush=True)
        del trial
    del raw,m
    driver = folder/"year_hot_ship.cpp"
    driver.write_text(source())
    reference,records = {},{}
    with patch.object(base,"SOURCE",driver),patch.object(base,"fault_setup",setup),\
            patch.object(base,"outputs",outputs),\
            patch.object(base,"signals",lambda p:signals(p,reference,aliases,records)):
        builds = base.validate(folder/"native",roles)
    for k,evidence in records.items():
        evidence["program"] = builds[k]["program"]
    with (folder/"year_hot_ship_signals.json").open("x") as file:
        print(json.dumps(records,sort_keys=True,indent=1),file=file)
    print("paired signals",sum(records["O"]["counts"].values()),"groups",len(keys()),flush=True)


def measure(folder,cpu):
    output = folder/"year_hot_ship_times.json"
    require(not output.exists(),"previous receipt present")
    with patch.object(previous,"ROLES",ROLES),patch.object(previous,"outputs",outputs),\
            patch.object(previous,"expected_keys",keys):
        previous.measure(folder,cpu)
    (folder/"year_hot_select_times.json").rename(output)


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stage",choices=("cohort","time"))
    cli.add_argument("folder",type=Path)
    cli.add_argument("--cpu",type=int,default=31)
    args = cli.parse_args()
    if args.stage=="cohort":
        cohort(args.folder.resolve())
    else:
        measure(args.folder.resolve(),args.cpu)
