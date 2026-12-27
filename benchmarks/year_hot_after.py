"""Stage E1 using the exact same 317 normal inputs as the shared length trial."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
import subprocess
from unittest.mock import patch

from patcher import ORIGINAL,RELEASE,angle_product,build,year_hot_after as emit
from verification import year_hot_after as proof
from verification.root_flow import require
from . import year_hot as base,year_hot_select as paired,year_hot_ship as prior


ROLES = ("O","M","R","E1")


def source():
    text = prior.source()
    old = """                        std::memcpy(ptr,&target,sizeof target);
                        trap(&v,&vec);"""
    require(text.count(old)==1,"different fault fixture")
    return text.replace(old,old+"""
                        if (q>=2) {
                            std::memset(ptr,0x33,4);
                            std::memcpy(ptr+4,&target,sizeof target);
                            trap(&v,&vec);
                        }""")


def cases():
    for group,n,q,pc in prior.cases():
        yield group,n,q,pc
        if group=="second" and q>=2:
            yield "second_after_miss",n,q,pc


def scope(group,n,q):
    if group in ("first_row","second","count") or (group=="first" and not q):
        return "original"
    if not 1<n<=0x7fffffff:
        return "original"
    return "long" if n>63 else "short"


def signals(path,reference,proofs,records):
    name = path.parent.name
    R = base.native.RECORD
    packet = subprocess.check_output([path,"ship_signals"],timeout=60)
    old = reference.setdefault("O",packet)
    maps = {}
    for route in ("original","short","long"):
        aliases = proofs.get(name,{}).get(route+"_faults",{})
        fwd = {int(a,16):int(b,16) for a,b in aliases.items()}
        rev = {v:k for k,v in fwd.items()}
        require(len(fwd)==len(rev),"ambiguous RIP mapping")
        maps[route] = fwd,rev
    normalized = bytearray()
    counts,changed,sites = Counter(),Counter(),{}
    for row,stock,(group,n,q,pc) in zip(R.iter_unpack(packet),R.iter_unpack(old),cases(),strict=True):
        require((pc is None or pc==stock[15]) and stock[18]==14 and stock[20:]==(base.native.END,2),
                "wrong original fault",group,n,q)
        if group in ("first","second","second_after_miss"):
            require(stock[0 if group=="first" else 5]==4*q,"wrong original cursor",group,n,q)
        route = scope(group,n,q)
        fwd,rev = maps[route]
        expected = fwd.get(stock[15],stock[15])
        require(row[:15]==stock[:15] and row[15]==expected and row[16:]==stock[16:],
                "wrong fault state",name,group,n,q,hex(expected),hex(row[15]))
        key = route+"/"+group
        counts[key] += 1
        changed[key] += int(row[15]!=stock[15])
        sites.setdefault(key,set()).add((hex(stock[15]),hex(row[15])))
        normalized.extend(R.pack(*row[:15],rev.get(row[15],row[15]),*row[16:]))
    records[name] = dict(raw=build.digest(packet),reference=build.digest(old),counts=dict(counts),
                         changed=dict(changed),locations={k:sorted(v) for k,v in sites.items()})
    return bytes(normalized)


def cohort(folder):
    folder.mkdir(mode=0o700,parents=True)
    versions = Path("../build/static-recompile/candidates").resolve()
    stock = Path("../../bootstrap/stellaris").resolve()
    path,v9 = (versions/k/"stellaris" for k in ("v28m","v9"))
    raw,m = stock.read_bytes(),path.read_bytes()
    trial = emit.construct(raw,m,folder/"E1")
    result = proof.check(raw,m,trial)
    with (folder/"E1/year_hot_after.json").open("x") as file:
        print(json.dumps(result,sort_keys=True,indent=1),file=file)
    print(result["candidate"],result["paths"],result["publication"],flush=True)
    roles = {"O":(stock,ORIGINAL),"M":(path,angle_product.PRODUCT),"R":(v9,RELEASE),
             "E1":(folder/"E1/stellaris",result["candidate"])}
    del trial,raw,m
    driver = folder/"year_hot_after.cpp"
    driver.write_text(source())
    proofs = {"E1":result}
    records,reference = {},{}
    with patch.object(base,"SOURCE",driver),patch.object(base,"fault_setup",prior.setup),\
            patch.object(base,"outputs",prior.outputs),\
            patch.object(base,"signals",lambda p:signals(p,reference,proofs,records)):
        builds = base.validate(folder/"native",roles)
    old = json.loads(Path("benchmarks/year-hot-ship.json").read_bytes())["roles"]
    for k in ROLES:
        require(builds[k]["outputs"]==old["O"]["outputs"],"changed checksums",k)
        if k!="E1":
            require(builds[k]["regions"]==old[k]["regions"],"different control",k)
    for k,record in records.items():
        record["program"] = builds[k]["program"]
    with (folder/"year_hot_after_signals.json").open("x") as file:
        print(json.dumps(records,sort_keys=True,indent=1),file=file)
    print("signals",sum(records["E1"]["counts"].values()),
          "only PC differs",sum(records["E1"]["changed"].values()),flush=True)


def measure(folder,cpu):
    output = folder/"year_hot_after_times.json"
    require(not output.exists(),"previous timing receipt")
    with patch.object(paired,"ROLES",ROLES),patch.object(paired,"outputs",prior.outputs),\
            patch.object(paired,"expected_keys",prior.keys):
        paired.measure(folder,cpu)
    (folder/"year_hot_select_times.json").rename(output)


if __name__=="__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("stage",choices=("cohort","time"))
    parser.add_argument("folder",type=Path)
    parser.add_argument("--cpu",type=int,default=31)
    args = parser.parse_args()
    if args.stage=="cohort":
        cohort(args.folder.resolve())
    else:
        measure(args.folder.resolve(),args.cpu)
