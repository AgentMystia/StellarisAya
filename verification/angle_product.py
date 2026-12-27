"""Certify the actual combined image and bind its two native fixtures to the full-call data."""
from argparse import ArgumentParser
from io import BytesIO
from pathlib import Path
import json
from tempfile import TemporaryDirectory
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from benchmarks import (motion_parent as motion,trig_wave as wave,trig_wave_check as checked,
                        trig_proof as proof,trig_compatibility as code,trig_fourth2 as parent,
                        trig_fourth_native as native,trig_fourth2_trace as states)
from patcher import (ORIGINAL,angle_product as m,build,composed,fourth_cost as second,
                     fourth_root as first)
from . import (inplace_closure as cfg,fourth_layout,fourth_cost_paths,fourth_paths,
               page_roots,frame_interpretation,metadata_reads,serial_vectors)
from .root_flow import START,END,require


EVIDENCE=Path(__file__).resolve().parents[1]/"evidence"


def canonical(value):
    return json.loads(json.dumps(value))


def validate_change(d2,image):
    """Also check candidate interval and exterior without trusting its precomputed digest."""
    lo,hi=m.START,m.STOP
    require(len(d2)==len(image) and d2[:lo]==image[:lo] and d2[hi:]==image[hi:],"outside Wave")
    require(build.digest(d2[lo:hi])==m.ORIGIN,"source interval")
    require(build.digest(image[lo:hi])==m.WAVE,"candidate interval")


def alterations(d2,image):
    validate_change(d2,image)
    failures={}
    for pc in (m.START-1,m.START,m.STOP-1,m.STOP,build.CODE,build.CODE+second.PLAN.width-1):
        bad=image[:pc]+bytes([image[pc]^1])+image[pc+1:]
        try:
            validate_change(d2,bad)
        except ValueError as err:
            reason=err.args[0]
            require(reason==("candidate interval" if m.START<=pc<m.STOP else "outside Wave"),
                    "unexpected negative check")
            failures[hex(pc)]=reason
        else:
            raise ValueError("unobserved change",hex(pc))
    return failures


def bind(tmp,path,prior,raw):
    """Extract from the product, with no overlays in either compiler invocation."""
    areas=native.additions("R")|{parent.d.HELPER:states.STOP-parent.d.HELPER}
    regular=motion.compile_fixture(tmp/"regular",path,areas)
    with patch.object(motion,"NATIVE",native.DRIVER),patch.object(
            motion,"checked_call",return_value=[f'.include "{native.ASM}"']):
        observed=motion.compile_fixture(tmp/"observed",path,areas)
    require(regular["spans"]==observed["spans"],"changed extraction")
    for name,record in (("ordinary",regular),("observed",observed)):
        proof_row=prior["programs"]["W"] if name=="ordinary" else prior["native"]["programs"]["W"]
        require(record["image_sha256"]==m.PRODUCT and record["binary_sha256"]==proof_row["program"] and
                record["runner_sha256"]==proof_row["runner"],"changed combined program",name)
    pair=native.provider(tmp/"observed/motion")
    require(pair==prior["native"]["programs"]["W"]["staged"],"different input provider")
    cases,_=parent.d.ordinary(raw)
    corpus=motion.corpus(cases,1)
    response=motion.run_one(tmp/"regular/motion",corpus)
    require(all(r["ns"]==0 and r["calls"]==len(cases[k]) for k,r in response.items()),"ordinary outputs")
    previous=json.loads(parent.d.PROOF.read_bytes())
    require(motion.sha(corpus.payload)==previous["payload"] and motion.sha(corpus.outputs)==previous["outputs"],
            "different complete inputs")
    return dict(regular=regular,observed=observed,provider=pair,counts={k:len(v) for k,v in cases.items()},
                payload=motion.sha(corpus.payload),outputs=motion.sha(corpus.outputs))


def instructions(tmp,raw,d2,image,prior):
    block=image[m.START:m.STOP]
    original=json.loads(checked.PROOF.read_bytes())
    symbolic=proof.symbolic(block)
    arithmetic=proof.arithmetic()
    require(proof.BLOCK==m.WAVE==prior["wave"]==original["block"] and
            canonical(arithmetic)==original["arithmetic"] and canonical(symbolic)==original["symbolic"],
            "arithmetic certificate")
    require(canonical(proof.projection(d2,block))==prior["projection"],"D2 caller projection")
    before,after=d2[wave.ENTRY:wave.END],image[wave.ENTRY:wave.END]
    require(raw[wave.ENTRY:wave.END]==before and build.digest(before)==original["paired"]["stock"] and
            build.digest(after)==original["paired"]["trial"],"different helper")
    elf=ELFFile(BytesIO(image))
    require(motion.offset(elf,wave.ENTRY,wave.END,5)==wave.ENTRY,"mapping")
    spans=cfg.guarded(composed.sites("v24e"))
    protect=[(a,b) for _,a,b,*_ in spans.values()]+[(START,END),(build.RX_END,build.LIMIT)]
    graph=code.overlay(after,protect)
    callers=code.callers(image,elf)
    frame=code.unwind_checks(tmp/"angles",elf,image)
    require(callers==prior["callers"] and frame==prior["unwind"],"caller or stack")
    guarded={"whole_prefix":("wave",wave.ENTRY,m.STOP,0,0)}
    direct=serial_vectors.incoming(image,{},other=guarded)
    references=cfg.data_references(image,guarded)
    edges=cfg.frames(image,dict(wave=("wave",m.START,m.STOP,0,0)))
    live={hex(at):proof.dead_values(image,at) for at in (wave.SECOND,wave.FOURTH,wave.EXIT)}
    require(direct==prior["projection"]["direct"] and live==prior["projection"]["live"]
            and references["actual_rip_operands"]==0,"unexpected active code reference or join")
    return dict(symbolic=symbolic,arithmetic=arithmetic,callers=callers,overlay=graph,unwind=frame,
                edges=edges,references=references,direct=direct,live=live,helper=build.digest(after))


def audit(stock,folder):
    raw=stock.read_bytes()
    require(__debug__ and build.digest(raw)==ORIGINAL,"wrong original")
    folder.mkdir(mode=0o700)
    files=[EVIDENCE/"proof-v25ra.json",EVIDENCE/"proof-v27dc.json",EVIDENCE/"fourth-controls.json",
           checked.PROOF,parent.d.PROOF,parent.PROOF]
    receipts={f.name:motion.sha_file(f) for f in files}
    earlier,report,controls,_,_,prior=[json.loads(f.read_bytes()) for f in files]
    require(report["product"]==second.PRODUCT==prior["images"]["v27dc"] and
            prior["previous"]==receipts[parent.d.PROOF.name] and
            report["recovery"]["prior"]==receipts["proof-v25ra.json"],"wrong prior products")
    with TemporaryDirectory(dir=folder) as temp:
        tmp=Path(temp)
        d2=second.compact(raw,tmp/"reference")
        image=m.write(raw,d2,folder/"product")
        product=folder/"product/stellaris"
        negatives=alterations(d2,image)
        print("combination",build.digest(image),flush=True)
        inputs=bind(tmp,product,prior,raw)
        print("fixtures",inputs["regular"]["binary_sha256"],flush=True)
        angle=instructions(tmp,raw,d2,image,prior)
        print("arithmetic and callers",flush=True)
        small=first.compact(raw,tmp/"first")
        paths=fourth_cost_paths.proof(raw,image,small)
        require(canonical(paths)==report["changed"] and paths["queries"]==controls["baseline"]
                and canonical(fourth_paths.prove(raw,small))==report["arithmetic"],"fourth site")
        other=fourth_layout.incoming(image,second,earlier["paths"]["roots"])
        require(canonical(other)==report["recovery"]["edges"],"new root edge")
        structure=page_roots.frames(raw,image,second.PLAN)
        require(canonical(structure)==report["recovery"]["index"],"frame directory")
        meta=metadata_reads.audit(image)
        require(meta["overlaps"]==0,"metadata reference")
        print("entries and metadata",flush=True)
        frames=page_roots.native(tmp/"roots",image,structure)
        reader=frame_interpretation.check(stock,product,identity=m.PRODUCT,width=second.PLAN.width)
        require(frames==report["native"] and reader==report["reader"]|dict(product=m.PRODUCT),
                "frame verification")
        require(stock.read_bytes()==raw and product.read_bytes()==image and
                all(receipts[f.name]==motion.sha_file(f) for f in files),"changed file")
        result=dict(version=m.VERSION,product=m.PRODUCT,stock=ORIGINAL,parent=second.PRODUCT,
                    manifest=json.loads((folder/"product/manifest.json").read_bytes()),
                    evidence=receipts,negative=negatives,fixture=inputs,angle=angle,roots=other,
                    frames=frames,reader=reader,metadata=meta)
        payload=(json.dumps(result,sort_keys=True,indent=1)+"\n").encode()
        with (folder/"proof.json").open("xb") as out:
            out.write(payload)
        return build.digest(payload)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stock",type=Path)
    cli.add_argument("folder",type=Path)
    args=cli.parse_args()
    print(audit(args.stock.resolve(strict=True),args.folder.resolve()))
