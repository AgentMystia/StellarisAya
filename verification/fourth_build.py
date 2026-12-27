"""Check one of the two compact D implementations after a clean independent rebuild."""
from argparse import ArgumentParser
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from patcher import ORIGINAL,V25RA,build,fourth_root as first,fourth_cost as second
from patcher import page_roots as compact,packed_roots as original
from . import (fourth_paths,fourth_cost_paths,fourth_cases,fourth_counts,fourth_layout,
               fourth_native,frame_interpretation,metadata_reads,page_roots,
               mutation_refinement_roots as recurrence,band_math)
from .root_flow import require


CONFIGS={m.PLAN.version:m for m in (first,second)}


def source_image(raw,folder,config):
    bridge,manifest=config.build_from_stock(raw,folder/"parent")
    require(manifest["size"]==config.PLAN.width and manifest["sha256"]==config.EXPECTED,"parent")
    product=folder/"compact"
    image=compact.write(raw,bridge,product,config.PLAN)
    path=product/"stellaris"
    require(path.read_bytes()==image and build.digest(image)==config.PRODUCT,"changed image")
    return bridge,image,path


def audit(source,folder,version):
    raw=source.read_bytes()
    require(__debug__ and build.digest(raw)==ORIGINAL,"source identity")
    folder.mkdir(mode=0o700)
    config=CONFIGS[version]
    with TemporaryDirectory(dir=folder) as temp:
        tmp=Path(temp).resolve()
        ra_parent,_=original.signed_all.build_from_stock(raw,tmp/"ra")
        ra=compact.encode(raw,ra_parent,original.RA)
        require(build.digest(ra)==V25RA,"reference Ra")
        bridge,image,path=source_image(raw,folder,config)
        reference=image if config==first else first.compact(raw,tmp/"first")
        require(build.digest(reference)==first.PRODUCT,"fourth-site reference")
        structure=fourth_layout.check(raw,ra,image,bridge,config)
        print("layout",config.PRODUCT,flush=True)
        result=dict(stock=ORIGINAL,version=version,product=config.PRODUCT,parent=config.EXPECTED,
                    recovery=structure,interval=band_math.certificate(),induction=recurrence.induction(),
                    arithmetic=fourth_paths.prove(raw,reference),negative=fourth_cases.damage(raw,reference))
        if config==first:
            result["diagnostics"]=fourth_cases.run(raw,image)
        else:
            result["changed"]=fourth_cost_paths.proof(raw,image,reference)
            result["costs"]=fourth_counts.trace(raw,image)
        print("paths",flush=True)
        result["controls"]=page_roots.controls(raw,image,bridge,config.PLAN)
        result["metadata"]=metadata_reads.audit(image)
        result["native"]=page_roots.native(tmp/"frames",image,structure["index"])
        result["reader"]=frame_interpretation.check(source,path,identity=config.PRODUCT,width=config.PLAN.width)
        print("frames",flush=True)
        result["faults"]=fourth_native.exceptions(tmp/"signals",source,path,config=config)
        result["exhaustive"]=fourth_native.verify(tmp,source,path,config=config)
        require(source.read_bytes()==raw and path.read_bytes()==image,"files changed during checks")
        payload=(json.dumps(result,sort_keys=True,indent=1)+"\n").encode()
        with (folder/"proof.json").open("xb") as f:
            f.write(payload)
        return result,build.digest(payload)


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("stock",type=Path)
    p.add_argument("folder",type=Path)
    p.add_argument("version",choices=CONFIGS)
    args=p.parse_args()
    report,receipt=audit(args.stock.resolve(strict=True),args.folder.resolve(),args.version)
    print(report["product"],receipt,flush=True)
