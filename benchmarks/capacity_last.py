"""Compare the isolated 0x179 entry through the amount and clamp on the same tasks."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from statistics import median
from struct import pack
import subprocess
from unittest import TestCase
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
from patcher import RELEASE, build
from verification import capacity_last_audit as audit
from verification.root_flow import require
from . import capacity_order as prior


cap = audit.cap
PLAN = Path(__file__).with_name("capacity-last-plan.zh-CN.md")
RESULT = PLAN.with_name("capacity-last.json")
SOURCE = Path(__file__).with_suffix(".cpp")
DEFAULT = prior.DEFAULT.with_name("capacity-last")
KEYS = ("O","R","T16",*audit.trial.KEYS)
ORDERS = tuple(o for i in range(5) for r in (KEYS[i:]+KEYS[:i],) for o in (r,r[::-1]))*2
TASKS = ([(0,n,d) for k,n,d in prior.TASKS if k=="last"]+
         [(mode,n,1) for n in (1,4,337) for mode in range(1,6)])


def hashes():
    items = (Path(__file__),SOURCE,PLAN,audit.CERT,Path(prior.__file__),prior.RESULT)
    return {str(p.relative_to(audit.prior.ROOT)):build.digest(p.read_bytes()) for p in items}


def build_fragment(folder,page,parts,extra,dry):
    # Return after the original EDX clear. The original amount loads see
    # the owner slot at RSP+0xb8 and the fixed-address flag table.
    asm = [".globl query_last","query_last:","push rbx","mov rbx,rdi","sub rsp,192",
           "mov [rsp+184],rdi",f"jmp {audit.trial.START:#x}"]
    segment = bytearray(page)
    pos = audit.trial.STOP-cap.ORIGIN
    end = bytes.fromhex("4881c4c0000000 5b c3")
    segment[pos:pos+len(end)] = end
    where = audit.DEFS&-4096
    definitions = (where,bytes(audit.DEFS-where)+pack("<Q",0x6110000))
    cpp = ("#define DRY\n" if dry else "")+SOURCE.read_text()
    return audit.prior.native.link(folder,bytes(segment),parts,asm,cpp,table=True,extra=[definitions,*extra])


def observe(path,identity,*,dry):
    require(build.digest(path.read_bytes())==identity,"different program")
    output = subprocess.check_output([path.resolve()],cwd=path.parent,timeout=30)
    answers,times = [],[]
    for task,(mode,n,d,count,total,ns) in zip(TASKS,prior.RECORD.iter_unpack(output),strict=True):
        require(task==(mode,n,d) and count==(131072 if n<=33 else 65536 if n<=108 else 32768)
                and (ns==1 if dry else ns>1),"unexpected task")
        answers.append([count,total])
        times.append(ns)
    return answers,times


def validate(data):
    cert = json.loads(audit.CERT.read_bytes())
    old = json.loads(prior.RESULT.read_bytes())
    reference = [answer for (k,n,d),answer in zip(old["tasks"],old["answers"],strict=True) if k=="last"]
    for mode,n,_ in TASKS[len(reference):]:
        count = 32768 if n==337 else 131072
        value = (0,0,100000,100000,100000,-1)[mode]
        reference.append([count,(count*value)&audit.MASK])
    require(data["sources"]==hashes() and cert["sources"]==audit.sources() and data["cpu"]==31
            and data["release"]==RELEASE and data["tasks"]==[list(t) for t in TASKS]
            and data["answers"]==reference and len(reference)==124,"different tasks")
    for k in ("O","R"):
        require(data["pieces"][k]==old["pieces"][k],"different reference")
    require(data["pieces"]["T16"]==json.loads(audit.parent.CERT.read_bytes())["pieces"],"T16 code")
    for k in audit.trial.KEYS:
        item = cert["variants"][k]
        require(data["pieces"][k]==item["pieces"] and item["clamp"]["clamp"]["status"]=="unsat"
                and item["controls"]["answers"]==[0,100000],"unproved code")
    for mode in ("dry","trial"):
        rows = data[mode]
        require(tuple(rows)==KEYS and len({r["program"] for r in rows.values()})==5 and
                len({(r["runner"],r["constants"]) for r in rows.values()})==1,"different runner")
    return data["answers"]


def prepare(folder):
    folder.mkdir(mode=0o700)
    raw,release = audit.prior.ORIGINAL.read_bytes(),(prior.ordered_scan.PRIVATE/"v9/stellaris").read_bytes()
    require(build.digest(raw)==cap.ORIGINAL and build.digest(release)==RELEASE,"wrong reference")
    elf = ELFFile(BytesIO(release))
    extra = [(s["sh_addr"],s.data()) for name in (".text.sre",".text.aya")
             if (s:=elf.get_section_by_name(name))]
    data = dict(sources=hashes(),release=RELEASE,cpu=31,tasks=[list(t) for t in TASKS],
                pieces={},dry={},trial={})
    for k in KEYS:
        target = folder/k
        target.mkdir()
        if k in audit.trial.KEYS:
            page,parts = audit.trial.fragment(raw,k),audit.pieces(target)
        elif k=="T16":
            page,parts = audit.parent.variant.fragment(raw)[0],cap.assemble(target,16)
        else:
            page,parts = cap.page(release if k=="R" else raw,{}),{}
        data["pieces"][k] = audit.prior.identity(page,parts)
        for mode in ("dry","trial"):
            path = build_fragment(target/mode,page,parts,extra if k=="R" else (),mode=="dry")
            item = data[mode][k] = prior.inspect(path)
            if mode=="dry":
                rows,_ = observe(path,item["program"],dry=True)
                require(data.setdefault("answers",rows)==rows,"different amount")
    validate(data)
    (folder/"inputs.json").write_text(json.dumps(data,indent=1)+"\n")
    return data


def parameters():
    return patch.multiple(prior,KEYS=KEYS,ORDERS=ORDERS,TASKS=TASKS,validate=validate,observe=observe)


def report(data):
    with parameters():
        stats = prior.results(data)
    for key in KEYS[1:]:
        series = {t:v[key] for t,v in stats.items()}
        hot = [series[0,n,0] for n in prior.HOT]
        warnings = {t:round(r["median_pct"],3) for t,r in series.items() if r["slow"]>=19}
        clear = sum(r["direction"]=="faster" for r in hot)
        print(key,"hot",clear,round(median(r["median_pct"] for r in hot),3),
              "337",[round(series[0,337,d]["median_pct"],3) for d in range(4)],
              "miss 0,1,2,4,7,31",[round(series[0,n,0]["median_pct"],3) for n in (0,1,2,4,7,31)],
              "warnings",len(warnings),"eligible",clear==len(hot) and not warnings)
        if key in audit.trial.KEYS:
            print(warnings)


class Last(TestCase):
    def test_clamp(self):
        data = json.loads(audit.CERT.read_bytes())
        self.assertEqual(data["sources"],audit.sources())
        for key,entry in data["variants"].items():
            self.assertEqual(entry["controls"]["query"]["clamp"]["status"],"sat")
            self.assertEqual(entry["clamp"]["clamp"]["status"],"unsat")
            self.assertEqual(entry["visits"]["0"],[0,0])
            self.assertEqual(entry["visits"]["3"],[3,0])
            self.assertEqual(entry["visits"]["4"][1],int(key=="P16"))
            self.assertEqual(entry["cases"]["amount"],132)

    def test_results(self):
        data = json.loads(RESULT.read_bytes())
        with parameters():
            self.assertEqual(len(prior.results(data)),124)
            data["runs"].pop()
            with self.assertRaises(ValueError):
                prior.results(data)


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("--folder",type=Path,default=DEFAULT)
    cli.add_argument("--results",type=Path,default=RESULT)
    args = cli.parse_args()
    if args.action=="prepare":
        args.folder.mkdir(mode=0o700)
        require(prepare(args.folder/"1")==prepare(args.folder/"2"),"different preparations")
        print(build.digest((args.folder/"1/inputs.json").read_bytes()))
    elif args.action=="time":
        with parameters():
            prior.measure(args.folder)
    else:
        report(json.loads(args.results.read_bytes()))
