"""Rebuild v21b, validate every edit set and write deterministic offline receipts."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from patcher import ORIGINAL, V20, V21B, build, refined
from . import (dispatch_refinement, length_refinement, mutation_refinement,
               refined_layout, scan_refinement)
from .root_flow import require

PARTS = ("layout","searches","mutation","names","dispatch","unwind")
COUNT, SEED = 8192, 462202612


def report_bytes(record):
    return (json.dumps(record,indent=1,sort_keys=True)+"\n").encode("utf-8")


def inventory(reports):
    require(set(reports)==set(PARTS),"incomplete report set")
    layout = reports["layout"]
    scans = reports["searches"]
    mutation = reports["mutation"]
    names = reports["names"]
    ui = reports["dispatch"]
    require(all((r["original"], r["candidate"]) == (ORIGINAL,V21B) for r in (scans,mutation,ui)),
            "image identity")
    require([r["sha256"] for r in names["postcall"]]==[ORIGINAL,V21B], "lookup images")
    check_sets = {"searches":set(scans["arbitrary_cursor"]), "roots":set(refined.GROUPS["roots"]),
                  "release":{"release_hint"}, "dispatch":set(ui["active"]),"names":{"rarity"}}
    known = set(refined.selection(refined.GROUPS)[0])
    require(sum(map(len,check_sets.values()))==len(known)==42 and
            set.union(*check_sets.values())==known and check_sets["searches"]==set(build.PRECISE_SCANS),
            "missing, duplicated or unknown obligation")
    require(set(layout["frames"])==known-{"rarity"} and layout["extra_frames"]==41,
            "missing frame")
    require(set(scans["mutations"])==check_sets["searches"] and
            ui["structure"]["visibility"]=="exact", "missing path")
    for site, row in scans["sites"].items():
        require(row["lanes"] in (4,8) and row["arbitrary_cursor"] and
                row["body"]==layout["frames"][site]["start"],"scan frame",site)
    require(names["requested"]==COUNT and names["seed"]==SEED, "name matrix")
    require(reports["unwind"]["image"]==V21B, "different unwind image")
    return dict(edits=len(known), proved_groups={k:sorted(v) for k,v in check_sets.items()},
                frames=layout["extra_frames"], frame_instructions=layout["instructions"],
                scalar_mutants=sum(len(v) for v in scans["mutations"].values()),
                scalar_obligations=scans["unsat"], name_trials=names["differential"],
                publication_cases=names["publications"]["cases"],
                release=mutation["release"]["differential"],
                dispatch_mutants=len(ui["rejected_static_and_dynamic"]))


def run(stock):
    if not __debug__:
        raise RuntimeError("verification requires assertions")
    raw = stock.read_bytes()
    require(sha256(raw).hexdigest()==ORIGINAL, "unrecognized 4.6.2 input")
    with tempfile.TemporaryDirectory(prefix="aya-v21-") as temp:
        path = Path(temp)
        prior, current = path/"v20", path/"v21b"
        prior.mkdir()
        current.mkdir()
        build.make(prior,raw,v11="v20")
        previous = (prior/"stellaris").read_bytes()
        require(sha256(previous).hexdigest()==V20, "wrong historical control")
        refined.make(current,raw)
        output=current/"stellaris"
        candidate=output.read_bytes()
        require(sha256(candidate).hexdigest()==V21B, "wrong v21b build")
        manifest=json.loads((current/"manifest.json").read_bytes())
        reports={"layout":refined_layout.verify(raw,candidate,manifest)}
        native=Path(__file__).with_name("native_frames.py")
        result=subprocess.run([sys.executable,"-I","-B",native,stock,output],
                              check=True,capture_output=True,text=True)
        print(result.stdout,end="",flush=True)
        reports["unwind"]=dict(image=V21B, output=result.stdout.splitlines())
        reports["searches"]=scan_refinement.verify(raw,candidate,require_arbitrary=True)
        reports["mutation"]=mutation_refinement.verify(raw,candidate)
        reports["names"]=length_refinement.verify(raw,candidate,previous,count=COUNT,seed=SEED)
        reports["dispatch"]=dispatch_refinement.verify(raw,candidate)
        return reports


def write(reports,target):
    coverage=inventory(reports)
    files={f"v21b-{k}.json":report_bytes(v) for k,v in reports.items()}
    receipt=dict(build=27144646, original=ORIGINAL, candidate=V21B, prior=V20,
                 evidence={name:sha256(raw).hexdigest() for name,raw in files.items()},
                 coverage=coverage, scope="Offline linked image checks under the stated function contracts. "
                 "DLC, timed and live process checks use separate evidence.")
    target.mkdir(parents=True,exist_ok=False)
    for name,payload in files.items():
        (target/name).write_bytes(payload)
    (target/"proof-receipt-v21b.json").write_bytes(report_bytes(receipt))
    return receipt


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("out",type=Path)
    args=cli.parse_args()
    print(json.dumps(write(run(args.original.resolve(strict=True)),args.out),indent=1,sort_keys=True))
