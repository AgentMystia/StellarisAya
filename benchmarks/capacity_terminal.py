"""Paired complete-exit trials after moving short-table exhaustion back in-line."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from statistics import median
from unittest import TestCase
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
from patcher import RELEASE, build
from verification import capacity_terminal_audit as audit
from verification.root_flow import require
from . import capacity_order as prior


PLAN = Path(__file__).with_name("capacity-terminal-plan.zh-CN.md")
RESULT = PLAN.with_name("capacity-terminal.json")
DEFAULT = prior.DEFAULT.with_name("capacity-terminal")
KEYS = ("O","R","C16","T16")
ORDERS = tuple(o for i in range(4) for r in (KEYS[i:]+KEYS[:i],) for o in (r,r[::-1]))*2
cap = audit.cap


def hashes():
    files = (Path(__file__),Path(prior.__file__),prior.SOURCE,prior.RESULT,PLAN,audit.CERT)
    return {str(p.relative_to(audit.prior.ROOT)):build.digest(p.read_bytes()) for p in files}


def code(page):
    # In particular, reach the original CALL or the original skip PC on the
    # DE zero path. Returning immediately after the search hides real work.
    asm,stubs = [],{}
    for name,s in cap.SITES.items():
        entry,owner = audit.base.START[name]
        setup,restore = {
            "dd":(["push r15","push r12"],"415c415f"),
            "de":(["push rbp","push r15","movzx r15d,byte ptr [rdi]"],"415f5d"),
            "last":(["push rbx"],"5b")}[name]
        asm.extend([f".globl query_{name}",f"query_{name}:",*setup])
        if owner!="rdi":
            asm.append(f"mov {owner},rdi")
        asm.append(f"jmp {entry:#x}")
        stubs[s.hit] = bytes.fromhex(("8d4704" if s.cur=="rdi" else "8d4204")+restore+"c3")
        for pc in audit.EXITS[name]:
            stubs[pc] = bytes.fromhex("31c0"+restore+"c3")
    out = bytearray(page)
    for pc,payload in stubs.items():
        i = pc-cap.ORIGIN
        out[i:i+len(payload)] = payload
    return bytes(out),asm


def validate(data):
    cert = json.loads(audit.CERT.read_bytes())
    older = json.loads(prior.RESULT.read_bytes())
    require(data["sources"]==hashes() and cert["sources"]==audit.sources() and data["cpu"]==31 and
            cert["native"]==json.loads(audit.prior.CERT.read_bytes())["native"] and
            data["release"]==RELEASE and data["answers"]==older["answers"] and
            data["tasks"]==older["tasks"]==[list(t) for t in prior.TASKS],"different tasks")
    require(data["pieces"]["T16"]==cert["pieces"] and
            all(data["pieces"][k]==older["pieces"][k] for k in KEYS[:-1]),"changed candidate or reference")
    for mode in ("dry","trial"):
        programs = data[mode]
        require(tuple(programs)==KEYS and len({i["program"] for i in programs.values()})==4 and
                len({(i["runner"],i["constants"]) for i in programs.values()})==1,"runner changed")
    return data["answers"]


def prepare(folder):
    folder.mkdir(mode=0o700)
    raw = audit.prior.ORIGINAL.read_bytes()
    release = (prior.ordered_scan.PRIVATE/"v9/stellaris").read_bytes()
    require(build.digest(release)==RELEASE,"wrong v9")
    elf = ELFFile(BytesIO(release))
    extra = [(s["sh_addr"],s.data()) for name in (".text.sre",".text.aya")
             if (s:=elf.get_section_by_name(name))]
    pages = dict(O=cap.page(raw,{}),R=cap.page(release,{}),C16=cap.page(raw,cap.changes(raw)),
                 T16=audit.variant.fragment(raw)[0])
    data = dict(sources=hashes(),release=RELEASE,cpu=31,tasks=[list(t) for t in prior.TASKS],
                pieces={},dry={},trial={})
    driver = prior.SOURCE.read_text()
    anchor = "auto &c = countries[j];"
    require(driver.count(anchor)==1,"unexpected driver")
    driver = driver.replace(anchor,anchor+" c.pad[0] = std::byte(j&1);")
    for k,page in pages.items():
        target = folder/k
        target.mkdir()
        parts = cap.assemble(target,16) if k in ("C16","T16") else {}
        data["pieces"][k] = audit.prior.identity(page,parts)
        segment,asm = code(page)
        for mode in ("dry","trial"):
            cpp = ("#define DRY\n" if mode=="dry" else "")+driver
            path = audit.prior.native.link(target/mode,segment,parts,asm,cpp,extra=extra if k=="R" else ())
            item = data[mode][k] = prior.inspect(path)
            if mode=="dry":
                answers,_ = prior.observe(path,item["program"],dry=True)
                require(data.setdefault("answers",answers)==answers,"different answers")
    validate(data)
    (folder/"inputs.json").write_text(json.dumps(data,indent=1)+"\n")
    return data


def parameters():
    return patch.multiple(prior,validate=validate,KEYS=KEYS,ORDERS=ORDERS)


def report(data):
    with parameters():
        stats = prior.results(data)
    durations = {k:[r["times"] for r in data["runs"] if r["key"]==k] for k in KEYS}
    for site in cap.SITES:
        for label in KEYS[1:]:
            rows = {(n,d):v[label] for (s,n,d),v in stats.items() if s==site}
            hot = [rows[n,0] for n in prior.HOT]
            warnings = {k:round(r["median_pct"],2) for k,r in rows.items() if r["slow"]>=15}
            clear = sum(r["direction"]=="faster" for r in hot)
            print(site,label,"hot",clear,round(median(r["median_pct"] for r in hot),3),
                  "337",[round(rows[337,d]["median_pct"],3) for d in range(4)],
                  "warnings",len(warnings),"long",sum(n>=32 for n,_ in warnings),
                  "eligible",clear==len(hot) and not warnings)
            if label=="T16":
                print(warnings)
        for other in ("O","C16"):
            diffs = {(n,d):prior.resource_signed.compare([t[i] for t in durations["T16"]],
                     [t[i] for t in durations[other]],data["answers"][i][0])["median_pct"]
                     for i,(s,n,d) in enumerate(prior.TASKS) if site==s and n<32}
            print(site,"T16 vs",other,"miss 0,1,4,7,31",[round(diffs[n,0],3) for n in (0,1,4,7,31)],
                  "all short miss median",round(median(v for (n,d),v in diffs.items() if n and not d),3))


class Terminal(TestCase):
    def test_control_flow(self):
        data = json.loads(audit.CERT.read_bytes())
        self.assertEqual(data["sources"],audit.sources())
        self.assertEqual(data["native"]["count"],5184)
        self.assertEqual(data["wrong"]["flags"]["regs"],["eflags"])
        for name in cap.SITES:
            self.assertTrue(all(t["status"]=="unsat" for t in data["gates"][name].values()))
            self.assertEqual(data["checks"][name]["publish"],30)
            self.assertEqual(data["entries"][name]["1"],0)
            self.assertEqual(data["entries"][name]["337"],1)
        self.assertEqual(data["entries"]["last"]["63"],0)

    def test_results(self):
        data = json.loads(RESULT.read_bytes())
        with parameters():
            self.assertEqual(len(prior.results(data)),327)
            data["runs"][8]["group"] += 1
            with self.assertRaisesRegex(ValueError,"wrong process"):
                prior.results(data)


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("--folder",default=DEFAULT,type=Path)
    cli.add_argument("--results",default=RESULT,type=Path)
    args = cli.parse_args()
    if args.action=="prepare":
        args.folder.mkdir(mode=0o700)
        require(prepare(args.folder/"1")==prepare(args.folder/"2"),"reproduction")
        print(build.digest((args.folder/"1/inputs.json").read_bytes()))
    elif args.action=="time":
        with parameters():
            prior.measure(args.folder)
    else:
        report(json.loads(args.results.read_bytes()))
