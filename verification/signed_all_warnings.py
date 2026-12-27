"""Compare executed addresses, instruction bytes and final states of weak-warning inputs."""
from argparse import ArgumentParser
from pathlib import Path
from random import Random
import unicorn as uc

from benchmarks import signed_all as bench
from . import blocks, mutation_refinement_roots as roots
from .root_flow import LOOPS,require


def check(folder):
    images={key:path.read_bytes() for key,path in bench.width_sources(folder).items()}
    require({k:bench.bench.digest(x) for k,x in images.items()}==bench.WIDTH_IMAGES,"input images")
    groups=bench.trial.datasets(bench.bench.history(images["stock"])[0])
    cases=("root_c/fixed_0","root_b/fixed_7","root_b/small_mixed","root_a/gate32",
           "root_b/sum33","root_b/threshold","root_b/norm","root_b/long")
    for key in cases:
        site,name=key.split("/")
        labels=list(images) if key=="root_c/fixed_0" else ["rd","ra"]
        traces={}
        for label in labels:
            data=images[label]
            guest=roots.Run(data,site)
            visits=[]
            def record(vm,pc,size,_):
                address=pc-blocks.B
                visits.append((address,data[address:address+size]))
            guest.vm.hook_add(uc.UC_HOOK_CODE,record)
            for n in sorted(set(groups[name][0])):
                visits.clear()
                state=blocks.registers(Random(1234+n)) | {LOOPS[site][0]:n}
                result=guest.run(state)
                observation=list(visits),result
                require(traces.setdefault(n,observation)==observation,"executed change",key,n,label)
        print(key,len(traces),labels,"identical")
        if key=="root_c/fixed_0":
            print([hex(pc) for pc,_ in traces[0][0]])


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    check(cli.parse_args().folder.resolve())
