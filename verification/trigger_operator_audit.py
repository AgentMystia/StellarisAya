"""Check the three-byte fold on the complete original and v29cb inputs."""
from argparse import ArgumentParser
import json
from pathlib import Path

from . import trigger_operator as trial, trigger_operator_cases as cases
from .root_flow import require


def sources():
    files = (Path(__file__),Path(trial.__file__),Path(cases.__file__),trial.PLAN,trial.HISTORY)
    return {str(p.relative_to(trial.ROOT)):trial.build.digest(p.read_bytes()) for p in files}


def audit(original,j):
    raw = original.read_bytes()
    require(trial.build.digest(raw)==trial.ORIGINAL,"not 27144646")
    report = dict(sources=sources(),algebra=trial.algebra(raw),mutants=cases.mutants(raw),images={})
    machines = []
    for key,data,identity in (("A",raw,trial.ORIGINAL),("J",j.read_bytes(),trial.J.identity)):
        require(trial.build.digest(data)==identity and data[trial.ENTRY:trial.END]==raw[trial.ENTRY:trial.END],
                "unexpected source",key)
        other = trial.edited(data)
        changes = [hex(pc) for pc in range(trial.START,trial.LOW) if data[pc]!=other[pc]]
        require(len(changes)==3 and data[:trial.START]==other[:trial.START] and data[trial.LOW:]==other[trial.LOW:],
                "wrong change set")
        before,after = trial.inspect(data,False),trial.inspect(other,True)
        require(before["frame"]==after["frame"] and before["visible"]==after["visible"],"visible change",key)
        machines.extend((cases.Query(data),cases.Query(other)))
        report["images"][key] = dict(before=before,after=after,changes=changes)
    report["execution"] = cases.compare(machines)
    report["annual"] = trial.annual()
    return report


if __name__=="__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--original",type=Path,default=trial.A_PATH)
    cli.add_argument("--candidate",type=Path,default=trial.J_PATH)
    args = cli.parse_args()
    print(json.dumps(audit(args.original,args.candidate),indent=1))
