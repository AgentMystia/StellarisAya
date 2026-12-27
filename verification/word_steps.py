"""Lockstep of two full-word updates under instruction-address scheduling."""
import json
from tempfile import TemporaryDirectory
from pathlib import Path

from patcher import ORIGINAL, inplace
from . import register_machine as machine, register_paths, word_update as old
from .root_flow import require


def streams(image):
    code=machine.code_at(image,(old.START,old.END))
    return {pc:i.size for pc,i in code.items()}


def same_steps(raw,image):
    reference=streams(raw)
    require(reference==streams(image),"changed instruction boundaries")
    first=old.LOOP+8
    body=range(first,first+11)
    require(raw[:first]==image[:first] and raw[body.stop:]==image[body.stop:],"changed outside steps")
    return dict(parent=len(reference),loop=[hex(p) for p in reference if old.LOOP<=p<old.NEXT])


def states(raw,image,label):
    """Keep individual PCs even when the retired arithmetic differs."""
    result=same_steps(raw,image)
    old.shape(raw,image,label)
    docs=[machine.code_at(v,(old.LOOP+2,old.NEXT)) for v in (raw,image)]
    pc=old.LOOP+2
    initial=machine.State.entry()
    expected=initial.copy()
    records=[]
    with machine.Arena() as a:
        states=[initial.copy(),initial.copy()]
        for j in range(5):
            left,right=(code[pc] for code in docs)
            for state,op in zip(states,(left,right),strict=True):
                state.execute(a,op)
            pc+=left.size
            stock,trial=states
            # All registers must agree except these temporary writes. At
            # the next IMUL even EAX agrees for all possible input states.
            expected=stock.copy()
            ignored=((),("rax",),("rax","rbx"),("rax",),())[j]
            for reg in ignored:
                expected.gpr[reg]=trial.gpr[reg]
            expected.flags={}
            # This intermediate SHR result never feeds a divide or a
            # branch. Its flags, including the unspecified bits, are dead.
            expected.shift=None
            name=f"after_{j+1}"
            a.check(name,machine.inv(trial.equals(expected)))
            if ignored:
                # Show why a debugger reading even the dead temporaries
                # is a stronger observation than seeing the two PCs.
                mismatch=machine.disjunction(*(f"(distinct {stock.gpr[k]} {trial.gpr[k]})"
                                               for k in ignored))
                a.check(name+"_temporaries",mismatch,"sat")
            if j==3 and label=="T":
                expected.flags=stock.flags
                require(set(expected.flags)=={"cf","of","sf","zf","pf"},"defined OR bits")
                a.check(name+"_flags",machine.inv(trial.equals(expected)))
            records.append(dict(pc=hex(pc),ignored=ignored))
        result.update(steps=records,checks=a.answers)
    result["exit"]=register_paths.update(image)
    return result


def experiment(raw,folder):
    folder.mkdir(mode=0o700,parents=True)
    variants={}
    images={}
    proofs={}
    for k in "ORNT":
        with TemporaryDirectory() as tmp:
            blocks=old.assemble(Path(tmp),k)
            data,_=inplace.replace(raw,blocks)
        if k=="O":
            require(data==raw and old.digest(data)==ORIGINAL,"original state update")
        if k in old.STEPS:
            proofs[k]=states(raw,data,k)
            proofs[k]["mutants"]=old.negative(raw,data)
        variants[k]=old.shape(raw,data,k)|dict(image=old.digest(data),
                      parent=old.digest(data[old.START:old.END]),iteration=old.iteration(data,k))
        images[k]=data
        (folder/(k+".parent")).write_bytes(data[old.START:old.END])
    try:
        same_steps(raw,images["R"])
    except ValueError as exc:
        require(exc.args[0]=="changed instruction boundaries","different negative",exc)
    else:
        raise ValueError("missed shorter path")
    report=dict(variants=variants,steps=proofs,proof=old.proof(),parent=old.compare(images),
                closure=old.closure(raw),negative="R changes boundaries")
    (folder/"proof.json").write_text(json.dumps(report,indent=1,sort_keys=True)+"\n")
    return report
