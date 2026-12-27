"""Check Q's direct terminal state, including every register and CMP flag."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from math import isqrt
from pathlib import Path
from random import Random
from struct import pack
from tempfile import TemporaryDirectory

import unicorn as uc

from benchmarks import compact_roots as bench, piecewise_roots as trial
from patcher import ORIGINAL, build, composed, quadratic_roots as candidate, root_dispatch_cb as baseline
from . import blocks, bridge_layout as layout, bridge_roots as bridge, fixed_predicates as smt
from . import guarded_roots as prior, inplace_closure, mutation_refinement_roots as roots
from . import root_dispatch as both, root_dispatch_cb as parent, split_paths, split_roots as shared
from .root_flow import LOOPS, require, take


class Profile(parent.Profile):
    @staticmethod
    def specification(site):
        spec = parent.Profile.specification(site)
        result = {}
        for key,ops in spec.items():
            if key=="other":
                require(ops[4]=="cmp esi, 0x5a82799a","upper compare")
                ops[4]="cmp eax, 0x5a827992"
            if key=="narrow":
                require(ops[4:6]==["add rax, rsi","mov rdx, rax"],"terminal join")
                result[key],result["terminal"]=ops[:5],ops[5:]
                continue
            if key=="exact":
                ops = ["lea esi, [rdx - 0x60]","imul esi, edx","mov eax, 0x344","sub eax, esi",
                       "lea esi, [rax - 0x24]","shr esi, 9","shr eax, 8","jmp @terminal"]
            result[key] = ops
        return result


def identity():
    """n=r²+k. Prove the two floor inequalities after cancelling r²."""
    solver = smt.Solver()
    out = {}
    try:
        for label,t,predicate in (("below",0,"(< k r)"),("middle",1,"(and (>= k r) (< k (* 2 r)))"),
                                   ("last",2,"(= k (* 2 r))"),("one too far",0,"(= k r)")):
            # q=r+t and s=2r+t. The inequalities for q and s are independent.
            query=f"""
              (reset)(set-logic QF_LIA)
              (declare-const r Int)(declare-const k Int)
              (assert (and (>= r 1) (>= k 0) (<= k (* 2 r)) {predicate}))
              (assert (not (and (<= (* {t} r) k) (< k (* {t+1} r))
                  (<= (+ (* {4*t} r) {t*t}) (* 4 (+ k 1)))
                  (< (* 4 (+ k 1)) (+ (* {4*(t+1)} r) {(t+1)**2}))
                  (= (div (+ (* 2 r) {t}) 2) (+ r {t//2})))))
              (check-sat)""".encode()
            value=solver.run(solver.ctx,query).decode().strip()
            require(value==("sat" if label=="one too far" else "unsat"),"terminal identity",label,value)
            out[label]=dict(query=sha256(query).hexdigest(),status=value)
    finally:
        solver.close()
    return out


class Arithmetic:
    @staticmethod
    def divisions(site,n):
        return (0,0) if 8<=n<32 else parent.Arithmetic.divisions(site,n)

    @staticmethod
    def instructions(site,n):
        return parent.Arithmetic.instructions(site,n)-3*int(8<=n<32)

    @staticmethod
    def proof():
        values,root_bounds,sum_bounds = {},[],[]
        for n in range(8,32):
            r,s = isqrt(n),isqrt(4*(n+1))
            p = n*(96-n)
            root_bounds.append(r*512-p)
            sum_bounds.append(s*256-p)
            require(0<p<1<<12 and (836-(n*(n-96) % (1<<32)))%(1<<32)==836+p,"IMUL wrap",n)
            require((p+800)>>9==r and (p+836)>>8==s and (r,s,s>>1)==roots.terminal(n),"terminal",n)
            require(r==2+sum(n>=t for t in (9,16,25)) and
                    s==6+sum(n>=t for t in (12,15,20,24,30)),"independent thresholds")
            values[str(n)] = [p,r,s,s>>1]
        bands = [[max(offsets),min(offsets)+d-1] for offsets,d in ((root_bounds,512),(sum_bounds,256))]
        require(bands==[[785,831],[836,840]],"constant intervals")
        return dict(parent=parent.Arithmetic.proof(),identity=identity(),coefficients=bands,table=values)


def direct(raw,parent_image,image,details):
    """Execute n=8..31 through the actual dispatch and merged terminal block."""
    result = {}
    for site,(reg,*_) in LOOPS.items():
        row = details[site]
        p = row["positions"]
        old = roots.Run(raw,site)
        previous = roots.Run(parent_image,site)
        new = shared.Probe(image,site,row)
        before,after = [],[]
        previous.vm.hook_add(uc.UC_HOOK_CODE,lambda vm,pc,size,_: before.append(pc-blocks.B))
        new.vm.hook_add(uc.UC_HOOK_CODE,lambda vm,pc,size,_: after.append(pc-blocks.B))
        records = {}
        for n in range(8,32):
            for mask in (0,roots.STATUS|0x400):
                state=blocks.registers(Random(bench.SEED+n)) | {reg:n}
                state["eflags"] |= mask
                before.clear()
                after.clear()
                result_old = old.run(state)
                require(previous.run(state)==new.run(state)==result_old,"terminal or flags",site,n)
                require(not new.iterations and not any(new.counts.values()) and
                        not old.faults and not previous.faults and not new.faults,"fault or division")
                require(len(before)==len(after)+3 and len(after)==Arithmetic.instructions(site,n)
                        and p["exact"] in after and p["terminal"] in after,"wrong path",site,n)
                r,s,z = roots.terminal(n)
                require((result_old["rsi"],result_old["rax"],result_old["rdx"])==(r,s,z),
                        "independent result")
                value = [r,s,z,result_old["eflags"]&roots.STATUS]
                require(records.setdefault(str(n),value)==value,"input flag dependence")
        result[site]=dict(states=records,flags_per_input=2,instructions=len(after))
    return result


def boundaries(image,details):
    """A wrong tangent can converge to the right result. Check the actual first choice."""
    results={}
    for site,(reg,entry,*_) in LOOPS.items():
        row=details[site]
        pos=row["positions"]
        high=pos["other"]
        at=take(layout.DIS,image,high,"cmp esi, 2",f"je {pos['tangent']:#x}",
                "cmp esi, 8",f"jb {pos['linear']:#x}")
        linear=take(layout.DIS,image,at,"cmp eax, 0x5a827992",f"jae {pos['cap']:#x}")
        inputs = (0x20000000,0x5a827999,0x5a82799a,0x5a82799b,0x7fffffff)
        for h in inputs:
            vm=shared.Probe(image,site,row).vm
            vm.ctl_set_exits([blocks.B+linear,blocks.B+pos["cap"]])
            vm.reg_write(blocks.REG[reg],h<<32)
            vm.emu_start(blocks.B+entry,0,count=64)
            require(vm.reg_read(blocks.REG["rax"])==h-8 and vm.reg_read(blocks.REG["rsi"])==h and
                    vm.reg_read(blocks.REG["rip"])==blocks.B+(linear if h<0x5a82799a else pos["cap"]),
                    "shifted compare",h)
        vm=shared.Probe(image,site,row).vm
        vm.mem_write(blocks.B+at+1,(0x5a82799a).to_bytes(4,"little"))
        vm.ctl_set_exits([blocks.B+linear,blocks.B+pos["cap"]])
        vm.reg_write(blocks.REG[reg],0x5a82799a<<32)
        vm.emu_start(blocks.B+entry,0,count=64)
        require(vm.reg_read(blocks.REG["rip"])==blocks.B+linear,"old threshold not rejected")
        results[site]=dict(high_words=list(inputs),wrong=hex(linear),correct=hex(pos["cap"]))
    return results


def signed_projection(parent_image,image,details):
    """Only displacements cross the moved final 30-byte signed continuation."""
    records = {}
    for site,(_,entry,_,wide,_,end) in LOOPS.items():
        row = details[site]
        stop = candidate.SITES[site][2]
        new = row["positions"]["cold"]
        old = new-5
        size = row["start"]+row["size"]-new
        require(size==30,"signed continuation width")
        inline = bytearray(parent_image[entry:stop])
        branch, = (i for i in layout.DIS.disasm(bytes(inline),entry) if i.mnemonic=="jle")
        require(branch.size==6 and branch.op_str==hex(old),"previous cold entry")
        offset = branch.address+2-entry
        inline[offset:offset+4] = pack("<i",new-branch.address-6)
        require(image[entry:stop]==inline,"other inline change",site)
        cold = bytearray(parent_image[old:old+size])
        jumps = []
        for op in layout.DIS.disasm(bytes(cold),old):
            if op.mnemonic in ("jge","jmp"):
                target = end if op.mnemonic=="jge" else wide
                require(op.op_str==hex(target) and op.imm_size==4,"old signed rejoin")
                index = op.address+op.imm_offset-old
                cold[index:index+4] = pack("<i",target-op.address-op.size-5)
                jumps.append(hex(target))
        require(image[new:new+size]==cold and jumps==[hex(end),hex(wide)],"signed rejoin",site)
        records[site]=dict(guard=hex(entry),first_divide=hex(wide+5),shifted=hex(new),
                           previous=hex(old),size=size,rejoins=jumps)
    return records


def verify(raw,image,*,full=False):
    require(build.digest(image)==candidate.EXPECTED,"Q digest")
    shape = layout.shape(raw,bridge.linear_image(raw),image,profile=Profile,full=full)
    details=shape["roots"]
    require([details[k]["size"] for k in LOOPS]==[305,320,320] and shape["size"]==960,"Q placement")
    with TemporaryDirectory() as tmp:
        parent_image,_ = baseline.build_from_stock(raw,Path(tmp)/"jcb")
    require(build.digest(parent_image)==baseline.EXPECTED,"Jcb digest")
    values=shared.samples() | parent.EXTRAS | set(range(32))
    if full:
        norm,history = bench.history(raw)
        rows=trial.datasets(norm)
        values.update(n for seq,_ in rows.values() for n in seq)
    vectors,counts=shared.compare(raw,image,details,sorted(values),arithmetic=Arithmetic,guarded=True)
    result=dict(original=ORIGINAL,parent=baseline.EXPECTED,candidate=candidate.EXPECTED,
                layout=shape,dispatch=both.observe(image,details,changed=("root_c",)),
                entry=parent.observe(raw,image,details,arithmetic=Arithmetic),
                mutations=parent.controls(image,details),boundaries=boundaries(image,details),
                projected=signed_projection(parent_image,image,details),
                direct=direct(raw,parent_image,image,details),proof=Arithmetic.proof(),
                registers=split_paths.verify(raw,image,details,guarded=True,
                                             full_inputs=parent.WHOLE,exact_small=True),
                vectors=vectors,signed=prior.check_signed(raw,image,details,profile=Profile),
                controls=prior.controls(raw,image,details,profile=Profile),
                traces=shared.trace(raw,image,arithmetic=Arithmetic))
    if full:
        sites=composed.sites("v24e")|{"tail":("tail",build.RX_END,build.CODE+shape["size"],0,0)}
        result.update(kernel=bridge.kernel(raw,image),references=inplace_closure.data_references(image,sites),
                      history=history,cases=bench.table(rows,counts)[1])
    return result


def checked_build(source,folder):
    return both.checked_build(source,folder,assembler=candidate,verifier=verify)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("folder",type=Path)
    cli.add_argument("--replay",action="store_true")
    args=cli.parse_args()
    root=args.folder.resolve()
    if args.replay:
        result=both.check_directory(args.original,root,verifier=verify)
        report=(root/"proof.json").read_bytes()
        require(json.loads(report)==json.loads(json.dumps(result)),"different report")
    else:
        result,report=checked_build(args.original,root)
    print("Q",result["candidate"],build.digest(report))
