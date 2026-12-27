"""Rebuild Ra, then check the linked 34-bit special case independently."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

import unicorn as uc

from benchmarks import compact_roots as bench,piecewise_roots as old_cases
from patcher import ORIGINAL,band_roots as candidate,build,signed_all
from . import (band_controls,band_layout,band_math as m,band_native,band_paths,
               blocks,bridge_layout,mutation_refinement_roots as original,piecewise_native,
               root_dispatch_cb,signed_all as ra,split_roots)
from .root_flow import LOOPS,require


class Arithmetic:
    @staticmethod
    def divisions(site,n):
        return (0,0) if m.LO<=n<m.HI else ra.Arithmetic.divisions(site,n)

    @staticmethod
    def instructions(site,n):
        count=ra.Arithmetic.instructions(site,n)
        if m.LO<=n<m.HI:
            return count+19-9*sum(ra.Arithmetic.divisions(site,n))
        return count+5*int(n>>32==2)


def boundaries():
    values={n+i for n in (m.BASE,m.LO,m.HI,3*m.WORD) for i in range(-64,65)}
    # At most four output changes per bin. Retain adjacent values even
    # if the ideal-root and tangent thresholds differ by a single input.
    for t,a,b in m.bins():
        sq=t*t
        for v in (a,b,sq-t,sq-1,sq,sq+t):
            values.update((v-1,v,v+1))
    return values


def diagnostics(raw,baseline,image,details,values):
    """Independent cost accounting at every bin and every register boundary."""
    report={}
    for name,(reg,*_) in LOOPS.items():
        trial=split_roots.Probe(image,name,details[name])
        reference=original.Run(baseline,name)
        ordinary=original.Run(raw,name)
        visits=[]
        base=[]
        trial.vm.hook_add(uc.UC_HOOK_CODE,lambda vm,pc,size,data:visits.append(pc-blocks.B))
        reference.vm.hook_add(uc.UC_HOOK_CODE,lambda vm,pc,size,data:base.append(pc-blocks.B))
        rng=Random(27144646)
        aggregate=Counter()
        changes=Counter()
        for n in sorted(values):
            visits.clear()
            base.clear()
            state=blocks.registers(rng)|{reg:n}
            state["eflags"]|=rng.getrandbits(16)&(original.STATUS|0x400)
            got=trial.run(state)
            require(got==reference.run(state)==ordinary.run(state),"terminal difference",name,n)
            band=m.selected(n)
            other=n>>32==2 and not band
            count=sum(ra.Arithmetic.divisions(name,n))
            row=details[name]
            require((row["band"] in visits)==(n>>32==2) and (row["outside"] in visits)==other,
                    "wrong branch",name,n)
            require(sum(trial.counts.values())+trial.iterations==(0 if band else count),
                    "counted division",name,n)
            require(len(visits)==Arithmetic.instructions(name,n) and
                    len(base)==ra.Arithmetic.instructions(name,n),"cost expression",name,n,
                    len(visits),len(base),Arithmetic.instructions(name,n))
            if band:
                require((got["rsi"],got["rax"],got["rdx"])==m.result(n),"formula",n)
                require(not any(pc==row["cached"] for pc in visits),"unexpected DIV")
            if n>>32!=2:
                require(visits==base,"unrelated address trace")
            aggregate["direct" if band else "fallback" if other else "unchanged"]+=1
            changes[str(len(visits)-len(base))]+=1
        report[name]=dict(cases=len(values),routes=dict(aggregate),instruction_deltas=dict(changes))
    return report


def verify(raw,baseline,image):
    require(__debug__ and build.digest(raw)==ORIGINAL and build.digest(baseline)==signed_all.EXPECTED
            and build.digest(image)==candidate.EXPECTED,"input identity")
    # Recompute the whole prior proof. Its instruction paths remain valid
    # apart from the three newly classified branches checked below.
    inherited=ra.verify(raw,baseline,full=True)
    layout,edges=band_layout.check(raw,baseline,image,inherited["layout"])
    roots=layout["roots"]
    arithmetic=m.certificate()
    paths={name:band_paths.prove(baseline,image,name,row) for name,row in roots.items()}
    checks=band_controls.check(baseline,image,roots)
    norm,history=bench.history(raw)
    require(history==inherited["history"],"different reference inputs")
    cases=old_cases.datasets(norm)
    probes=split_roots.samples()|root_dispatch_cb.EXTRAS|set(range(32))
    probes.update(n for seq,_ in cases.values() for n in seq)
    tested,counts=split_roots.compare(raw,image,roots,sorted(probes),arithmetic=Arithmetic,guarded=True)
    extra=diagnostics(raw,baseline,image,roots,boundaries())
    return dict(original=ORIGINAL,candidate=candidate.EXPECTED,parent=signed_all.EXPECTED,
                roots=roots,shape={k:v for k,v in layout.items() if k!="roots"},
                inherited={k:inherited[k] for k in ("proof","registers","signed","retry") if k in inherited},
                arithmetic=arithmetic,paths=paths,edges=edges,controls=checks,inputs=tested,
                boundaries=extra,cases=bench.table(cases,counts)[1],
                traces=split_roots.trace(raw,image,arithmetic=Arithmetic))


def exceptions(work,stock,product,roots,identity):
    contexts=piecewise_native.contexts(work,dict(stock=stock,band=product),dict(band=roots))
    target=work/"cuts"
    target.mkdir()
    forced=ra.native_cuts(target,dict(stock=stock,retry=product),roots,identity=identity)
    return dict(faults=contexts,forced_native=forced)


def check_directory(source,folder):
    source=source.resolve(strict=True)
    path=(folder/"stellaris").resolve(strict=True)
    raw=source.read_bytes()
    image=path.read_bytes()
    with TemporaryDirectory() as tmp:
        work=Path(tmp).resolve()
        baseline,_=signed_all.build_from_stock(raw,work/"ra")
        report=verify(raw,baseline,image)
        roots=report["roots"]
        layout=report["shape"]|dict(roots=roots)
        report["frames"]=bridge_layout.native_frames(work/"frames",raw,image,layout)
        report.update(exceptions(work,source,path,roots,candidate.EXPECTED))
        report["exhaustive"]=band_native.verify(work,source,path)
        require(path.read_bytes()==image and source.read_bytes()==raw,"changed product")
    return report


def receipt(report):
    return (json.dumps(report,sort_keys=True,indent=1)+"\n").encode()


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("folder",type=Path)
    opts=cli.parse_args()
    result=check_directory(opts.original,opts.folder)
    data=receipt(result)
    with (opts.folder/"proof.json").open("xb") as file:
        file.write(data)
    print(result["candidate"],result["exhaustive"]["calls"],build.digest(data))
