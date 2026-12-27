"""Low-byte scans using the same workload and controls as the prefix trial."""
from argparse import ArgumentParser
import json
from pathlib import Path
from unittest.mock import patch

from patcher import ORIGINAL,RELEASE,angle_product,build
from patcher.year_hot_low import construct
from verification.root_flow import require
from verification.year_hot_low import check
from . import year_hot as base,year_hot_prefix as prior


ROLES = ("O","M","R","D8","D2")


def cohort(folder):
    stock = Path("../../bootstrap/stellaris").resolve()
    versions = Path("../build/static-recompile/candidates").resolve()
    path,v9 = (versions/v/"stellaris" for v in ("v28m","v9"))
    raw,m = stock.read_bytes(),path.read_bytes()
    require(build.digest(raw)==ORIGINAL and build.digest(m)==angle_product.PRODUCT and
            build.digest(v9.read_bytes())==RELEASE,"wrong original or prior products")
    folder.mkdir(mode=0o700,parents=True)
    variants = {"O":(stock,ORIGINAL),"M":(path,angle_product.PRODUCT),"R":(v9,RELEASE)}
    for kind in ROLES[3:]:
        here = folder/kind
        trial = construct(raw,m,here,kind)
        evidence = check(raw,m,trial,kind)
        with (here/"year_hot_low.json").open("x") as file:
            print(json.dumps(evidence,sort_keys=True,indent=1),file=file)
        variants[kind] = here/"stellaris",evidence["candidate"]
        print(kind,evidence["candidate"],evidence["ships"],evidence["merge"],flush=True)
        del trial
    del raw,m
    result = base.validate(folder/"native",variants)
    old = json.loads(Path("benchmarks/year-hot.json").read_bytes())
    require(all(result[k]==old["roles"][k] for k in ROLES[:3]),"changed controls")


def measure(folder,cpu):
    output = folder/"year_hot_low_times.json"
    require(not output.exists(),"previous timing receipt")
    with patch.object(prior,"ROLES",ROLES):
        prior.measure(folder,cpu)
    (folder/"year_hot_prefix_times.json").rename(output)


if __name__=="__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("stage",choices=("cohort","time"))
    parser.add_argument("folder",type=Path)
    parser.add_argument("--cpu",type=int,default=31)
    args = parser.parse_args()
    if args.stage=="cohort":
        cohort(args.folder.resolve())
    else:
        measure(args.folder.resolve(),args.cpu)
