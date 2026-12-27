"""Rebuild, prove, and compare same-PC first-touch and visible exits."""
from argparse import ArgumentParser
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from . import capacity_order as cap, capacity_order_cases as cases
from . import capacity_order_paths as proof, capacity_order_native as native
from .root_flow import require


ROOT = Path(__file__).resolve().parents[1]
CERT = ROOT/"evidence/capacity-order.json"
ORIGINAL = Path("../../bootstrap/stellaris")


def sources():
    items = [Path(m.__file__) for m in (cap, cases, proof, native, native.refs)]
    items += [Path(__file__), cap.SOURCE, native.refs.SOURCE]
    return {str(p.relative_to(ROOT)):cap.build.digest(p.read_bytes()) for p in items}


def identity(page, parts):
    return dict(page=cap.build.digest(page),helpers={k:cap.build.digest(v) for k,v in parts.items()})


def audit(raw):
    edits = cap.changes(raw)
    page = cap.page(raw,edits)
    original = cap.page(raw,{})
    result = dict(original=cap.ORIGINAL,sources=sources(),bridges=proof.bridges(raw,page,edits),
                  clamp=proof.clamp(raw,page),variants={})
    with TemporaryDirectory() as tmp:
        work = Path(tmp).resolve()
        reference = native.sample(work/"stock",original,{})
        result["native"] = dict(count=len(reference)//native.refs.RECORD.size,output=cap.build.digest(reference))
        for width in cap.WIDTHS:
            pieces = []
            for i in (1,2):
                dest = work/f"w{width}_{i}"
                dest.mkdir()
                parts = cap.assemble(dest,width)
                pieces.append(parts)
                trial = native.sample(dest/"signals",page,parts)
                require(reference==trial,"different OS state",width)
            require(pieces[0]==pieces[1],"irreproducible assembly",width)
            sym = {k:proof.prove(page,parts[k],s,width) for k,s in cap.SITES.items()}
            checks = cases.cases(raw,page,parts)
            wrong = cases.negatives(raw,page,parts,width)
            result["variants"][f"C{width}"] = dict(
                pieces=identity(page,parts),bytes={k:len(v) for k,v in parts.items()},
                symbolic=sym,checks=checks,mutants=wrong,signals=cap.build.digest(trial))
    return result


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path,nargs="?",default=ORIGINAL)
    print(json.dumps(audit(cli.parse_args().original.read_bytes()),indent=1))
