"""Verify the compact variant without relying on a previously generated receipt."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from patcher import ORIGINAL,V26B as PRODUCT,band_roots as parent,build,composed,page_roots as page,signed_all
from . import (band_controls,band_layout,band_math,band_native,band_paths,band_roots,
               bridge_roots,frame_interpretation,inplace_closure,metadata_reads,
               packed_roots,page_roots,signed_all as ra,split_roots)
from .root_flow import require


def placement():
    return page.Placement("v26b",parent.EXPECTED,band_layout.WIDTH,PRODUCT)


def verify(raw,image,bridge,baseline):
    plan=placement()
    require(build.digest(image)==plan.product,"different compact identity")
    layout=page_roots.image_layout(raw,image,bridge,plan)
    frames=page_roots.frames(raw,image,plan)
    old=band_roots.verify(raw,baseline,bridge)
    # Reconstruct the extension layout using the actual preceding body.
    # Only the Ra C frame length changed, the original gates did not move.
    source=dict(roots={k:{key:v for key,v in row.items() if key not in ("band","outside")}
                       for k,row in old["roots"].items()},size=band_layout.PREVIOUS)
    source["roots"]["root_c"]["size"]=411
    roots,edges=band_layout.projection(baseline,image,source)
    require(roots==old["roots"] and edges==old["edges"]["edges"],"different direct paths")
    proofs={site:band_paths.prove(baseline,image,site,info) for site,info in roots.items()}
    checks=band_controls.check(baseline,image,roots)
    require(proofs==old["paths"] and checks==old["controls"],"changed arithmetic paths")
    sites=composed.sites("v24e")
    incoming=ra.Profile.incoming(image,{},other=inplace_closure.guarded(sites))
    require(incoming==old["edges"]["incoming"],"different entries")
    affected=sites|{"tail":("tail",build.RX_END,build.CODE+plan.width,0,0)}
    data=inplace_closure.data_references(image,affected)
    values=band_roots.boundaries()|split_roots.samples()|set(range(32))
    vectors,_=split_roots.compare(raw,image,roots,sorted(values),arithmetic=band_roots.Arithmetic,guarded=True)
    arithmetic=band_math.certificate()
    require(arithmetic==old["arithmetic"],"different math certificate")
    inherited=packed_roots.kernel(raw,image,bridge_roots.kernel(raw,bridge))
    return dict(build=27144646,original=ORIGINAL,candidate=PRODUCT,version=plan.version,
                parent=plan.parent,layout=layout,index=frames,roots=roots,paths=proofs,edges=edges,
                incoming=incoming,references=data,metadata=metadata_reads.audit(image),
                vectors=vectors,arithmetic=arithmetic,kernel=inherited,mutations=checks,
                controls=page_roots.controls(raw,image,bridge,plan))


def checked_build(source,folder):
    source=source.resolve(strict=True)
    raw=source.read_bytes()
    plan=placement()
    with TemporaryDirectory() as tmp:
        work=Path(tmp).resolve()
        baseline,_=signed_all.build_from_stock(raw,work/"ra")
        bridge,manifest=parent.build_from_stock(raw,work/"parent")
        require(manifest["size"]==plan.width and manifest["sha256"]==plan.parent,"parent receipt")
        image=page.write(raw,bridge,folder,plan)
        product=(folder/"stellaris").resolve(strict=True)
        report=verify(raw,image,bridge,baseline)
        require(product.read_bytes()==image,"different files")
        report["native"]=page_roots.native(work/"frames",image,report["index"])
        report.update(band_roots.exceptions(work,source,product,report["roots"],PRODUCT))
        report["reader"]=frame_interpretation.check(source,product,identity=PRODUCT,width=plan.width)
        report["exhaustive"]=band_native.verify(work,source,product,identity=PRODUCT,width=plan.width)
        require(product.read_bytes()==image and source.read_bytes()==raw,"changed final product")
        data=band_roots.receipt(report)
        with (folder/"proof.json").open("xb") as f:
            f.write(data)
        return report,data


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("output",type=Path)
    args=cli.parse_args()
    report,proof=checked_build(args.original,args.output)
    print(report["candidate"],report["native"],build.digest(proof))
