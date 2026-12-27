"""Reuse the 124 real-clamp tasks, and time both destinations of the shared DD block."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from statistics import median
from struct import pack
from unittest import TestCase
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
from patcher import RELEASE, build
from verification import capacity_negative as audit
from verification.root_flow import require
from . import capacity_last as old


cap,driver = audit.cap,old.prior
PLAN = Path(__file__).with_name("capacity-negative-plan.zh-CN.md")
RESULT = PLAN.with_name("capacity-negative.json")
SOURCE = Path(__file__).with_suffix(".cpp")
DEFAULT = old.DEFAULT.with_name("capacity-negative")
KEYS = ("O","R","T16","P16","N16")
ORDERS = tuple(o for i in range(5) for r in (KEYS[i:]+KEYS[:i],) for o in (r,r[::-1]))*2
TASKS = old.TASKS+[(m,n,d) for n in (1,4,337) for d in (1,2) if n!=1 or d==1 for m in (6,7,8)]


def hashes():
    items = (Path(__file__),SOURCE,PLAN,audit.CERT,Path(driver.__file__),Path(old.__file__),old.SOURCE,old.RESULT)
    return {str(p.relative_to(audit.last.prior.ROOT)):build.digest(p.read_bytes()) for p in items}


def fixture(folder,page,parts,extra,dry):
    asm = [".globl query_last","query_last:","push rbx","mov rbx,rdi","sub rsp,192",
           "mov [rsp+184],rdi",f"jmp {audit.trial.START:#x}",
           ".globl query_dd","query_dd:","push r15","push r12","sub rsp,192",
           "mov [rsp+184],rdi","mov rcx,rdi",f"jmp {audit.DD_START:#x}"]
    image = bytearray(page)
    def place(pc,payload):
        offset = pc-cap.ORIGIN
        image[offset:offset+len(payload)] = payload
    place(audit.trial.STOP,bytes.fromhex("4881c4c0000000 5b c3"))
    for n,pc in enumerate((audit.DD_ZERO,audit.DD_NONZERO)):
        # R15 must be zero on this clamped negative route. Return the actual edge.
        place(pc,bytes.fromhex("4d85ff 7402 0f0b b8")+pack("<I",n)+bytes.fromhex("4881c4c0000000 415c 415f c3"))
    where = audit.last.DEFS&-4096
    definitions = (where,bytes(audit.last.DEFS-where)+pack("<Q",0x6110000))
    source = SOURCE.read_text().replace('#include "capacity_last.cpp"',old.SOURCE.read_text())
    cpp = ("#define DRY\n" if dry else "")+source
    return audit.last.prior.native.link(folder,bytes(image),parts,asm,cpp,table=True,extra=[definitions,*extra])


def observe(path,identity,*,dry):
    with patch.object(old,"TASKS",TASKS):
        return old.observe(path,identity,dry=dry)


def validate(data):
    cert = json.loads(audit.CERT.read_bytes())
    base = json.loads(old.RESULT.read_bytes())
    require(data["sources"]==hashes() and data["cpu"]==31 and data["release"]==RELEASE
            and data["tasks"]==[list(t) for t in TASKS] and len(data["answers"])==len(TASKS)==139
            and data["answers"][:124]==base["answers"],"unknown amount task")
    for (m,_,_),(count,total) in zip(TASKS[124:],data["answers"][124:],strict=True):
        require(0<total<count if m==8 else total==(m-6)*count,"unknown DD result")
    require(cert["sources"]==audit.sources() and cert["negative"]["negative"]["status"]=="unsat"
            and data["pieces"]["N16"]==cert["pieces"] and
            all(data["pieces"][k]==base["pieces"][k] for k in KEYS[:-1]),"unknown code")
    for mode in ("dry","trial"):
        rows = data[mode]
        require(tuple(rows)==KEYS and len({r["program"] for r in rows.values()})==len(KEYS) and
                len({(r["runner"],r["constants"]) for r in rows.values()})==1,"different runner")
    return data["answers"]


def prepare(folder):
    folder.mkdir(mode=0o700)
    stock = audit.last.prior.ORIGINAL.read_bytes()
    release = (driver.ordered_scan.PRIVATE/"v9/stellaris").read_bytes()
    require(build.digest(release)==RELEASE,"wrong release")
    elf = ELFFile(BytesIO(release))
    extra = [(s["sh_addr"],s.data()) for name in (".text.sre",".text.aya")
             if (s:=elf.get_section_by_name(name))]
    pages = dict(O=cap.page(stock,{}),R=cap.page(release,{}),T16=audit.last.parent.variant.fragment(stock)[0],
                 P16=audit.trial.fragment(stock,"P16"),N16=audit.fragment(stock))
    data = dict(sources=hashes(),release=RELEASE,cpu=31,tasks=[list(t) for t in TASKS],pieces={},dry={},trial={})
    for k,page in pages.items():
        dest = folder/k
        dest.mkdir()
        parts = (audit.last.pieces(dest) if k in ("P16","N16") else
                 cap.assemble(dest,16) if k=="T16" else {})
        data["pieces"][k] = audit.last.prior.identity(page,parts)
        for mode in ("dry","trial"):
            path = fixture(dest/mode,page,parts,extra if k=="R" else (),mode=="dry")
            item = data[mode][k] = driver.inspect(path)
            if mode=="dry":
                answers,_ = observe(path,item["program"],dry=True)
                require(data.setdefault("answers",answers)==answers,"changed results")
    validate(data)
    (folder/"inputs.json").write_text(json.dumps(data,indent=1)+"\n")
    return data


def parameters():
    return patch.multiple(driver,KEYS=KEYS,ORDERS=ORDERS,TASKS=TASKS,validate=validate,observe=observe)


def report(data):
    with parameters():
        rows = driver.results(data)
    for key in KEYS[1:]:
        series = {t:v[key] for t,v in rows.items()}
        hot = [series[0,n,0] for n in driver.HOT]
        warnings = {t:round(r["median_pct"],3) for t,r in series.items() if r["slow"]>=19}
        clear = sum(r["direction"]=="faster" for r in hot)
        print(key,"hot",clear,round(median(r["median_pct"] for r in hot),3),
              "337",[round(series[0,337,d]["median_pct"],3) for d in range(4)],
              "warnings",len(warnings),"DD",sum(t[0]>=6 for t in warnings),
              "eligible",clear==len(hot) and not warnings)
        if key=="N16":
            print(warnings)
    times = {k:[r["times"] for r in data["runs"] if r["key"]==k] for k in ("P16","N16")}
    for i,(mode,n,d) in enumerate(TASKS):
        if mode in (1,2):
            info = driver.resource_signed.compare([r[i] for r in times["N16"]],[r[i] for r in times["P16"]],
                                                 data["answers"][i][0])
            print("N16/P16",mode,n,round(info["median_pct"],3),info["direction"])


class Negative(TestCase):
    def test_paths(self):
        data = json.loads(audit.CERT.read_bytes())
        self.assertEqual(data["sources"],audit.sources())
        self.assertEqual(len(data["same_paths"]),13)
        self.assertGreater(data["dd"]["published_fault"],0)
        self.assertEqual(data["visits"]["337"],[2,1])
        self.assertEqual(sum(data["cases"].values()),1562)

    def test_receipt(self):
        data = json.loads(RESULT.read_bytes())
        with parameters():
            self.assertEqual(len(driver.results(data)),139)
            data["answers"][-1][1]=0
            with self.assertRaisesRegex(ValueError,"DD result"):
                driver.results(data)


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
            driver.measure(args.folder)
    else:
        report(json.loads(args.results.read_bytes()))
