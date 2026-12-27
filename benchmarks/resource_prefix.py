"""Minimal rejection trial on the archived 208 same-address resource-parent cases."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
from patcher import build
from verification import resource_prefix as proof
from verification.root_flow import require
from . import resource_gate as baseline,resource_signed as runner


ROOT = Path("../build/aya-equivalence")
DEFAULT = ROOT/"resource-prefix"
RESULT = Path(__file__).with_name("resource-prefix.json")
KEYS = ("O","Q31")
ORDERS = (KEYS,KEYS[::-1])*4


def hashes():
    files = (Path(__file__),proof.CERT,proof.BASE,proof.PLAN,Path(baseline.__file__),
             Path(runner.__file__),runner.ORACLE)
    return {str(f.relative_to(proof.ROOT)):build.digest(f.read_bytes()) for f in files}


def validate(data):
    earlier = runner.oracle()
    cert = json.loads(proof.CERT.read_bytes())
    require(data["sources"]==hashes() and data["cpu"]==31 and data["cases"]==earlier["cases"]
            and data["answers"]==earlier["answers"] and len(data["answers"])==208,"unexpected tasks")
    require(cert["source"]==build.digest(Path(proof.__file__).read_bytes()) and
            cert["plan"]==build.digest(proof.PLAN.read_bytes()) and cert["native"]["count"]==10800 and
            cert["native"]["digest"]==json.loads(proof.BASE.read_bytes())["native"]["original"]["output"]
            and all(t["status"]=="unsat" for t in cert["symbolic"].values()),"unverified guard")
    for mode in ("dry","programs"):
        rows = data[mode]
        require(tuple(rows)==KEYS and rows["O"]["executable"]==earlier[mode]["O"]["executable"] and
                rows["O"]["runner"]==rows["Q31"]["runner"] and
                rows["Q31"]["executable"]!=rows["O"]["executable"],"unmatched programs")
    return data["answers"]


def prepare(folder,index):
    dest = folder/str(index)
    dest.mkdir(mode=0o700)
    old = runner.oracle()
    inputs = dict(sources=hashes(),cpu=31,cases=old["cases"],answers=old["answers"])
    for mode,section in (("dry","dry"),("real","programs")):
        out = dest/mode
        out.mkdir()
        rows = inputs[section] = {}
        for key in KEYS:
            original = "O" if key=="O" else "W16"
            blob = (ROOT/f"res-gate{index}"/mode/original/"parent").read_bytes()
            require(build.digest(blob)==old[section][original]["executable"],"unknown source")
            if key!="O":
                blob = proof.fixture(blob)
            file = out/key
            file.write_bytes(blob)
            file.chmod(0o500)
            elf = ELFFile(BytesIO(blob))
            item = rows[key] = dict(executable=build.digest(blob),
                                    runner=build.digest(elf.get_section_by_name(".runner").data()))
            if mode=="dry":
                actual,_ = baseline.observe(file,item["executable"],dry=True)
                require(actual==inputs["answers"],"wrong outputs or calls",key)
    validate(inputs)
    (dest/"inputs.json").write_text(json.dumps(inputs,indent=1)+"\n")
    return inputs


def results(data):
    answers = validate(data)
    series = {k:[] for k in KEYS}
    for row,(i,k) in zip(data["runs"],((i,k) for i,p in enumerate(ORDERS) for k in p),strict=True):
        require(row["group"]==i and row["key"]==k and len(row["times"])==208 and
                all(type(n)is int and n>1 for n in row["times"]),"wrong process")
        series[k].append(row["times"])
    return {name:runner.compare([v[i] for v in series["Q31"]],[v[i] for v in series["O"]],answers[i][0])
            for i,name in enumerate(data["cases"])}


def report(data):
    rows = results(data)
    warnings = [k for k,v in rows.items() if v["slow"]>=7]
    print("warnings",len(warnings),"clear slow",sum(v["direction"]=="slower" for v in rows.values()))
    for k,v in rows.items():
        if int(k.split("/")[-1]) in (0,1,4,15,16,30,31,32,33,*baseline.HOT):
            print(k,round(v["median_pct"],3),v["slow"],v["direction"])
    print("continue",not warnings and all(rows[f"resource/miss/{n}"]["direction"]=="faster" for n in baseline.HOT))


class Prefix(TestCase):
    def test_observed(self):
        data = json.loads(proof.CERT.read_bytes())
        for n in baseline.HOT:
            self.assertEqual(data["visits"][f"{n}/-1"],[31,1])
            self.assertEqual(data["visits"][f"{n}/0"],[1,0])
            self.assertEqual(data["visits"][f"{n}/30"],[31,0])
    def test_processes(self):
        data = json.loads(RESULT.read_bytes())
        self.assertEqual(len(results(data)),208)
        data["runs"][1]["group"]+=1
        with self.assertRaisesRegex(ValueError,"wrong process"):
            results(data)


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("--folder",type=Path,default=DEFAULT)
    cli.add_argument("--results",type=Path,default=RESULT)
    args = cli.parse_args()
    if args.action=="prepare":
        args.folder.mkdir(mode=0o700)
        require(prepare(args.folder,1)==prepare(args.folder,2),"different preparations")
        print(build.digest((args.folder/"1/inputs.json").read_bytes()))
    elif args.action=="time":
        with patch.multiple(runner,KEYS=KEYS,ORDERS=ORDERS,validate=validate,summary=results):
            runner.measure(args.folder/"1",args.folder/"2")
    else:
        report(json.loads(args.results.read_bytes()))
