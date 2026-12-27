"""Two same-site arithmetic trials with full ship calls and immediate page faults."""
from argparse import ArgumentParser
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
from unittest.mock import patch

from patcher import ORIGINAL,RELEASE,angle_product,build
from patcher.year_hot_index import construct,END
from verification import year_hot_index as index
from verification.root_flow import require
from . import year_hot as base,year_hot_select as selected


ROLES = ("O","M","R","F","X")
LENGTHS = (0,1,4,8,21,47,60,107,108,114,126,214)
ORIGINAL_SETUP = base.fault_setup
ORIGINAL_KEYS = selected.expected_keys
DRIVER = Path(__file__).resolve().with_suffix(".cpp")


def source():
    old = base.SOURCE.read_text()
    def sizes(values):
        return "static constexpr U sizes[]={"+",".join(map(str,values))+"};"
    require(old.count(sizes(selected.PRIOR))==1 and old.count("int main(")==1,"wrong parent driver")
    old = old.replace(sizes(selected.PRIOR),sizes(selected.LENGTHS))
    old = old.replace("static void trial(bool timed)","[[maybe_unused]] static void trial(bool timed)")
    old = old.replace("int main(",DRIVER.read_text()+"\nint main(")
    old = old.replace("    trial(timed);\n    vessel_trial(timed);","    vessel_trial(timed);\n    index_trial(timed);")
    return old.replace("    const bool timed=argc",
                       '    if (argc==2 && !std::strcmp(argv[1],"index")) return index_faults();\n'
                       '    const bool timed=argc')


def setup(name,address):
    result = ORIGINAL_SETUP(name,address)
    if name=="ship_a":
        result += [".global year_index_bad","year_index_bad:","mov rdx,rdi",
                   "lea rax,[rsp-16]","mov [rip+expected_rsp],rax",
                   "mov rsi,0x6110000",f"mov rdi,{base.native.END-0xa6c:#x}"]
        result += [f"mov {r},{i}" for i,r in enumerate(base.REGISTERS,11)
                   if r not in ("rdx","rdi","rsi")]
        result.append("jmp ship")
    return result


def keys():
    return {key for key in ORIGINAL_KEYS() if key.startswith("ship/")}|{
            f"index/0/{n}/{mode}" for n in LENGTHS for mode in range(5)}


def outputs(path):
    raw = subprocess.check_output([path],timeout=60)
    rows = set()
    for line in raw.decode().splitlines():
        family,scale,n,mode,count,total,elapsed = line.split()
        item = "/".join((family,scale,n,mode))
        require(item not in rows and int(count)==32 and int(total)>=0 and int(elapsed)==0,
                "invalid index results",item)
        rows.add(item)
    require(rows==keys(),"missing ship group")
    return raw


def fault_check(path):
    packet = subprocess.check_output([path,"index"],timeout=60)
    require(len(packet)==131072*base.native.RECORD.size,"signal count")
    for i,r in enumerate(base.native.RECORD.iter_unpack(packet)):
        key = i if i<65536 else ((i<<16)&index.MASK)|((i*29+17)&65535)
        inputs,answer = index.model(key)
        require(r[:7]==(answer,inputs["rbx"],inputs["rcx"],key|0xa5a5abcd00000000,
                        0x6110000,base.native.END-0xa6c,inputs["rbp"]) and
                r[7:16]==(0,19,20,0,22,23,24,25,END) and r[20:]==(base.native.END,2),
                "wrong row, fault or context",i)
    return packet


def make(folder):
    root = Path("../build/static-recompile/candidates").resolve()
    stock = Path("../../bootstrap/stellaris").resolve()
    m,v9 = root/"v28m/stellaris",root/"v9/stellaris"
    raw,master = stock.read_bytes(),m.read_bytes()
    folder.mkdir(mode=0o700,parents=True)
    roles = {"O":(stock,ORIGINAL),"M":(m,angle_product.PRODUCT),"R":(v9,RELEASE)}
    for kind in ROLES[3:]:
        out = folder/kind
        image = construct(master,out,kind)
        proof = index.verify(raw,master,image,kind)
        roles[kind] = out/"stellaris",proof["candidate"]
        with (out/"year_hot_index.json").open("x") as file:
            print(json.dumps(proof,sort_keys=True,indent=1),file=file)
        print(kind,proof["candidate"],proof["ships"],flush=True)
        del image
    del raw,master
    program = folder/"year_hot_index.cpp"
    program.write_text(source())
    target = folder/"native"
    with patch.object(base,"SOURCE",program),patch.object(base,"fault_setup",setup),\
            patch.object(base,"outputs",outputs):
        records = base.validate(target,roles)
    reference = None
    faults = {}
    for k in roles:
        content = fault_check(target/k/"parent")
        if reference is None:
            reference = content
        require(content==reference,"different post-index signal",k)
        faults[k] = dict(program=records[k]["program"],count=131072,sha256=build.digest(content))
    with (target/"year_hot_index_signals.json").open("x") as file:
        print(json.dumps(faults,sort_keys=True,indent=1),file=file)
    print("matched post-index signals",faults["O"]["count"],flush=True)


def measure(folder,cpu):
    out = folder/"year_hot_index_times.json"
    require(not out.exists(),"old measurement")
    receipts = json.loads((folder/"year_hot_index_signals.json").read_bytes())
    roles = json.loads((folder/"year_hot_native.json").read_bytes())
    require(all(receipts[k]["sha256"]==receipts["O"]["sha256"] and
                receipts[k]["program"]==roles[k]["program"] for k in ROLES),"wrong programs")
    with ExitStack() as stack:
        stack.enter_context(patch.object(selected,"ROLES",ROLES))
        stack.enter_context(patch.object(selected,"outputs",outputs))
        stack.enter_context(patch.object(selected,"expected_keys",keys))
        selected.measure(folder,cpu)
    (folder/"year_hot_select_times.json").rename(out)


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stage",choices=("cohort","time"))
    cli.add_argument("folder",type=Path)
    cli.add_argument("--cpu",type=int,default=31)
    args = cli.parse_args()
    if args.stage=="cohort":
        make(args.folder.resolve())
    else:
        measure(args.folder.resolve(),args.cpu)
