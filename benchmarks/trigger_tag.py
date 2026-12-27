"""Independent G trial. The unobserved high code paths remain separate synthetic controls."""
from argparse import ArgumentParser
import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from patcher import build
from verification import trigger_tag as tag, trigger_tag_audit as audit
from verification.root_flow import require
from . import trigger_operator as old


driver,op = old.driver,tag.operator
SOURCE = Path(__file__).with_suffix(".cpp")
RESULT = SOURCE.with_name("trigger-tag.json")
DEFAULT = old.DEFAULT.with_name("trigger-tag")
KEYS = ("O","G")
ORDERS = (KEYS,KEYS[::-1])*8
BOOL = ("boolean","always_true","always_false")
HIGH = ("ge","le","ne","973","max","high")
TASKS = old.TASKS+("always_true","always_false","rare_low","rare_high","half_number","mixed_tail")


def hashes():
    files = (SOURCE,Path(__file__),tag.CERT,tag.PLAN,old.SOURCE,Path(old.__file__),
             Path(driver.__file__),Path(driver.resource_signed.__file__))
    return {str(p.relative_to(op.ROOT)):build.digest(p.read_bytes()) for p in files}


def observe(path,identity,*,dry):
    with patch.object(old,"TASKS",TASKS):
        return old.observe(path,identity,dry=dry)


def validate(data):
    cert = json.loads(tag.CERT.read_bytes())
    require(data["sources"]==hashes() and cert["sources"]==audit.sources() and data["cpu"]==31
            and data["tasks"]==list(TASKS) and len(data["answers"])==22
            and data["answers"][16:18]==[[524288,524288],[524288,0]],"wrong tasks")
    require(all(r["high"]==0 for r in cert["annual"].values()) and
            all(cert["checks"][k]["status"]=="unsat" for k in ("stock","fast","numeric")),
            "wrong coverage or proof")
    for field,code in zip(("before","after"),KEYS,strict=True):
        require(cert["images"]["A"][field]["fragment"]==cert["images"]["J"][field]["fragment"]==
                data["pieces"][code],"different function")
    for mode in ("dry","trial"):
        left,right = data[mode].values()
        require(tuple(data[mode])==KEYS and left["program"]!=right["program"] and
                left["runner"]==right["runner"] and left["constants"]==right["constants"],"different fixture")
    return data["answers"]


def prepare(folder):
    folder.mkdir(mode=0o700)
    raw = op.A_PATH.read_bytes()
    require(build.digest(raw)==op.ORIGINAL,"wrong source")
    data = dict(cpu=31,sources=hashes(),tasks=list(TASKS),pieces={},dry={},trial={})
    saved = {}
    for key,blob in zip(KEYS,(raw,tag.edited(raw)),strict=True):
        dest = folder/key
        dest.mkdir()
        body = blob[op.ENTRY:op.END]
        data["pieces"][key] = build.digest(body)
        for mode in ("dry","trial"):
            with patch.object(old,"SOURCE",SOURCE):
                path,off = old.fixture(dest/mode,body,mode=="dry")
            item = data[mode][key] = driver.inspect(path)
            image = bytearray(path.read_bytes())
            for lo,hi in ((tag.TAG,tag.BOOL),(op.START,op.LOW),(tag.UPPER,op.HIGH_JOIN)):
                image[off+lo-op.ENTRY:off+hi-op.ENTRY] = raw[lo:hi]
            require(saved.setdefault(mode,image)==image,"nonlocal edit")
            if mode=="dry":
                answers,_ = observe(path,item["program"],dry=True)
                require(data.setdefault("answers",answers)==answers,"changed return")
    validate(data)
    (folder/"inputs.json").write_text(json.dumps(data,indent=1)+"\n")
    return data


def parameters():
    return patch.multiple(driver,TASKS=TASKS,KEYS=KEYS,ORDERS=ORDERS,observe=observe,validate=validate)


def report(data):
    with parameters():
        rows = driver.results(data)
    groups = (("boolean",BOOL),("model_high",HIGH),
              ("other",tuple(t for t in TASKS if t not in BOOL+HIGH)))
    for title,group in groups:
        print(title)
        for task in group:
            row = rows[task]["G"]
            print(task,round(row["median_pct"],3),row["slow"],row["direction"],
                  "ns",round(row["ns"],3),round(row["maximum"],3))
    print("eligible",all(rows[t]["G"]["direction"]=="faster" for t in BOOL)
          and not any(row["G"]["slow"]>=15 for row in rows.values()))


class Guard(TestCase):
    def test_evidence(self):
        data = json.loads(tag.CERT.read_bytes())
        self.assertEqual(data["sources"],audit.sources())
        self.assertEqual(data["tags"],dict(normal=256,first_fault=256))
        self.assertEqual(sum(data["parent"].values()),604)
        for row in data["images"].values():
            self.assertEqual(row["before"]["visible"],row["after"]["visible"])
            self.assertEqual(row["after"]["near"],[[hex(tag.TAG+2),hex(tag.UPPER)]])
            self.assertEqual(row["after"]["short"],[[hex(op.BRANCH),hex(op.HIGH_JOIN)]])
        for name in tag.MUTANTS:
            self.assertEqual(data["checks"][name]["status"],"sat")

    def test_trial(self):
        data = json.loads(RESULT.read_bytes())
        with parameters():
            self.assertEqual(len(driver.results(data)),22)
            data["runs"][1]["group"] += 1
            with self.assertRaisesRegex(ValueError,"wrong process"):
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
