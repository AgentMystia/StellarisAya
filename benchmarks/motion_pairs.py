"""Native checks for two different observed angles, including small integer roots."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
from struct import pack, iter_unpack
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from patcher import ORIGINAL, RELEASE, motion_local
from verification import motion_review as review, piecewise_native
from verification.root_flow import require
from . import motion_parent as native, trig_fourth_native as stage, motion_local as timer
from .trig_fourth_bench import CPU, TARGET


DRIVER = Path(__file__).with_suffix(".cpp")
PAIRS = (("bypass","small"), ("two","nine"), ("below_seed","below_seed"),
         ("first_seed","next_seed"), ("narrow","wide"), ("maximum","last_plus_one"),
         ("wrap","limits"))
CASES = (("A",5),("D",0),("BC",1))
NAMES = [site+"_"+a+"_"+b for site,_ in CASES for a,b in PAIRS]


def setup(raw):
    require(native.sha(raw)==ORIGINAL, "stock source")
    templates = review.motion_parent.legacy(raw,6,9281)
    engine = review.Reader(raw)
    stimuli = []
    expected = bytearray()
    for site,i in CASES:
        item = templates[i]
        for a,b in PAIRS:
            for name in (a,b):
                pair = review.ANGLES[name]*len(site)
                result = engine.run(item,pair)[0]
                require("".join(s for s in engine.path if s.isupper())==site, "wrong path")
                stimuli.append((item | {"output":result["output"]},pair))
                expected.extend(stage.reader.OUTPUT.pack(*stage.reader.output_words(result["output"])))
    return stage.stimulus(stimuli),bytes(expected)


def programs(work, paths):
    require('"' not in str(stage.ASM) and "\n" not in str(stage.ASM), "assembly path")
    receipts = {}
    with patch.object(native, "NATIVE", DRIVER), patch.object(
            native,"checked_call",return_value=[f'.include "{stage.ASM}"']):
        for name,path in paths.items():
            extra = piecewise_native.extra(path.read_bytes(),"v9",{}) if name=="V" else {}
            record = native.compile_fixture(work/name,path,extra)
            record["staged"] = stage.provider(work/name/"motion")
            receipts[name] = record
    require(len({p["runner_sha256"] for p in receipts.values()})==1 and receipts["A"]==receipts["B"],
            "different harness")
    return receipts


def process(program, payload, expected, i, measure):
    data = pack("<3Q",i,len(NAMES),TARGET//2)+payload
    result = subprocess.run([program,"measure" if measure else "verify"],input=data,
                            stdout=subprocess.PIPE,check=True).stdout
    if not measure:
        require(result.startswith(expected), "reference mismatch")
        result = result[len(expected):]
    times = {}
    for turn,(g,n,ns) in enumerate(iter_unpack("<3Q",result)):
        pos = ((i//2)*3+(len(NAMES)-1-turn if i%2 else turn))%len(NAMES)
        require(g==pos and g not in times and n==(TARGET if measure else 2) and
                bool(ns)==measure, "work order")
        times[g] = ns
    require(len(times)==len(NAMES), "missing group")
    return {name:times[g] for g,name in enumerate(NAMES)}


def summarize(record):
    require(record["calls"]==TARGET and record["cpu"]==CPU and
            {k:r["image_sha256"] for k,r in record["fixtures"].items()}==
            dict(A=ORIGINAL,B=ORIGINAL,V=RELEASE,C=motion_local.PRODUCT), "wrong identities")
    samples = []
    for batch in record["ns"]:
        row = []
        for k,times in batch:
            require(set(times)==set(NAMES) and all(type(n) is int and n>0 for n in times.values()),
                    "bad group")
            row.append((k,{name:n/TARGET for name,n in times.items()}))
        samples.append(row)
    return timer.summarize(samples)


def run(paths):
    require({k:native.sha_file(p) for k,p in paths.items()}==
            dict(A=ORIGINAL,B=ORIGINAL,V=RELEASE,C=motion_local.PRODUCT), "unexpected images")
    payload,expected = setup(paths["A"].read_bytes())
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        fixtures = programs(folder,paths)
        trials = {k:folder/k/"motion-pairs" for k in paths}
        for prog in trials.values():
            for i in range(len(timer.ORDER)):
                process(prog,payload,expected,i,False)
        os.sched_setaffinity(0,{CPU})
        require(os.sched_getaffinity(0)=={CPU}, "affinity")
        ns = [[[k,process(trials[k],payload,expected,i,True)] for k in order]
              for i,order in enumerate(timer.ORDER)]
    result = dict(fixtures=fixtures, cpu=CPU, calls=TARGET, ns=ns, inputs=native.sha(payload),
                  outputs=native.sha(expected), driver=native.sha_file(DRIVER), asm=native.sha_file(stage.ASM))
    result["groups"] = summarize(result)
    return result


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    for arg in ("stock","product","v9"):
        cli.add_argument(arg,type=Path)
    args = cli.parse_args()
    print(json.dumps(run(dict(A=args.stock,B=args.stock,V=args.v9,C=args.product)),sort_keys=True,indent=1))
