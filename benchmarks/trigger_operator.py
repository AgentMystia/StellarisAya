"""Time the complete numeric trigger using two unique same-address bodies."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from struct import Struct
import subprocess
from unittest import TestCase
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
from patcher import build
from verification import trigger_operator as trial
from verification import trigger_operator_audit as audit
from verification.root_flow import require
from . import capacity_order as driver


SOURCE = Path(__file__).with_suffix(".cpp")
PLAN = SOURCE.with_name("trigger-operator-time-plan.zh-CN.md")
RESULT = SOURCE.with_name("trigger-operator.json")
DEFAULT = driver.DEFAULT.with_name("trigger-operator")
TASKS = ("eq","gt","lt","ge","le","ne","minus","970","973","max","valid","high","boundary",
         "boolean","tail","null")
KEYS = ("O","F")
ORDERS = (KEYS,KEYS[::-1])*8
ROW = Struct("<4Q")


def observed():
    cert = json.loads(trial.CERT.read_bytes())
    require(cert["sources"]==audit.sources() and len(cert["annual"])==2,"unverified annual coverage")
    return all(row["high_path"]>0 for row in cert["annual"].values())


def hashes():
    paths = (SOURCE,PLAN,trial.CERT,Path(__file__),Path(driver.__file__),Path(driver.resource_signed.__file__))
    return {str(p.relative_to(trial.ROOT)):build.digest(p.read_bytes()) for p in paths}


def fixture(folder,blob,dry):
    folder.mkdir()
    (folder/"operator").write_bytes(blob)
    (folder/"body.S").write_text('.section .operator,"ax",@progbits\n.globl evaluate\n'
        'evaluate:\n.incbin "operator"\n.section .note.GNU-stack,"",@progbits\n')
    subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-no-pie","-Wl,--build-id=none",
                    f"-Wl,--section-start=.operator={trial.ENTRY:#x}",*(["-DDRY"] if dry else []),
                    SOURCE,"body.S","-o","check"],cwd=folder,check=True)
    path = folder/"check"
    data = path.read_bytes()
    elf = ELFFile(BytesIO(data))
    off, = elf.address_offsets(trial.ENTRY,len(blob))
    section = elf.get_section_by_name(".operator")
    require(section["sh_addr"]==trial.ENTRY and section["sh_flags"]==6 and
            data[off:off+len(blob)]==section.data()==blob,"wrong operand fragment")
    return path,off


def observe(path,identity,*,dry):
    require(build.digest(path.read_bytes())==identity,"program changed")
    out = subprocess.check_output([path.resolve()],cwd=path.parent,timeout=30)
    results,ns = [],[]
    for expected,(k,n,value,t) in zip(range(len(TASKS)),ROW.iter_unpack(out),strict=True):
        require(k==expected and n==524288 and value<=n and (t==1 if dry else t>1),"wrong task")
        results.append([n,value])
        ns.append(t)
    return results,ns


def validate(data):
    cert = json.loads(trial.CERT.read_bytes())
    require(data["sources"]==hashes() and data["cpu"]==31 and data["tasks"]==list(TASKS) and
            len(data["answers"])==16 and cert["sources"]==audit.sources() and
            len(cert["annual"])==2 and all(row["high_path"]>0 for row in cert["annual"].values()),"not observed")
    for tag,body in zip(("before","after"),KEYS,strict=True):
        require(cert["images"]["A"][tag]["fragment"]==cert["images"]["J"][tag]["fragment"]==
                data["pieces"][body],"different source")
    for mode in ("dry","trial"):
        left,right = data[mode].values()
        require(tuple(data[mode])==KEYS and left["program"]!=right["program"] and
                left["runner"]==right["runner"] and left["constants"]==right["constants"],"unmatched code")
    return data["answers"]


def prepare(folder):
    folder.mkdir(mode=0o700)
    raw = trial.A_PATH.read_bytes()
    require(build.digest(raw)==trial.ORIGINAL,"wrong stock")
    inputs = dict(cpu=31,sources=hashes(),tasks=list(TASKS),pieces={},dry={},trial={})
    baseline = {}
    for key,data in zip(KEYS,(raw,trial.edited(raw)),strict=True):
        area = folder/key
        area.mkdir()
        piece = data[trial.ENTRY:trial.END]
        inputs["pieces"][key] = build.digest(piece)
        for mode in ("dry","trial"):
            path,off = fixture(area/mode,piece,mode=="dry")
            record = inputs[mode][key] = driver.inspect(path)
            image = bytearray(path.read_bytes())
            begin = off+trial.START-trial.ENTRY
            image[begin:begin+len(trial.OLD)] = trial.OLD
            require(baseline.setdefault(mode,image)==image,"runner or data changed")
            if mode=="dry":
                rows,_ = observe(path,record["program"],dry=True)
                require(inputs.setdefault("answers",rows)==rows,"result changed")
    validate(inputs)
    (folder/"inputs.json").write_text(json.dumps(inputs,indent=1)+"\n")
    return inputs


def parameters():
    return patch.multiple(driver,TASKS=TASKS,KEYS=KEYS,ORDERS=ORDERS,observe=observe,validate=validate)


def report(data):
    with parameters():
        rows = driver.results(data)
    for task,item in rows.items():
        row = item["F"]
        print(task,round(row["median_pct"],3),row["slow"],row["direction"],
              "ns",round(row["ns"],3),round(row["maximum"],3))
    print("eligible",all(rows[t]["F"]["direction"]=="faster" for t in ("ge","le","ne","high"))
          and not any(row["F"]["slow"]>=15 for row in rows.values()))


class Operator(TestCase):
    def test_table(self):
        if not observed():
            self.assertFalse(RESULT.exists())
            return
        data = json.loads(RESULT.read_bytes())
        with parameters():
            self.assertEqual(len(driver.results(data)),16)
            data["runs"][0]["key"]="F"
            with self.assertRaisesRegex(ValueError,"wrong process"):
                driver.results(data)


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("--folder",type=Path,default=DEFAULT)
    cli.add_argument("--results",type=Path,default=RESULT)
    args = cli.parse_args()
    if not observed():
        print("F 未达到两年高分支样本覆盖条件，未计时。")
        raise SystemExit
    if args.action=="prepare":
        args.folder.mkdir(mode=0o700)
        require(prepare(args.folder/"1")==prepare(args.folder/"2"),"different preparations")
        print(build.digest((args.folder/"1/inputs.json").read_bytes()))
    elif args.action=="time":
        with parameters():
            driver.measure(args.folder)
    else:
        report(json.loads(args.results.read_bytes()))
