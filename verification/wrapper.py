"""Compare the trigger wrapper at every original call, read and unwind boundary."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from random import Random
import tempfile

from capstone import CS_GRP_CALL
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, inplace, unwind
from . import dispatch_refinement as callbacks, trigger_entry, trigger_flow, serial_vectors, fixed_predicates
from .blocks import B, REG, q
from .root_flow import take, require

ENTRY,EXIT=0x1248f30,0x1248ff3
PUSH=("wrapper",0x1248f37,0x1248f4d,0x1248f4d,0x1248f4d)
TAIL=("wrapper",0x1248fa6,0x1248faa,0x1248fc1,0x1248fb1)
SITES={"wrapper_exit":TAIL}
ORDER="OJPB"
DIS=callbacks.dis


def build(raw,key):
    require(key in tuple(ORDER) and sha256(raw).hexdigest()==ORIGINAL,"wrong wrapper input")
    if key=="O":
        return raw
    flags=[]
    table={}
    if key in ("P","B"):
        flags.append("-DFOLD_PUSH")
        table["wrapper_push"]=PUSH
    if key in ("J","B"):
        flags.append("-DSHORT_TAIL")
        table.update(SITES)
    with tempfile.TemporaryDirectory() as tmp:
        edits=inplace.compile_blocks(Path(tmp),["wrapper"],flags=flags,
                                      definitions={"wrapper":("wrapper.S",table)})
    return inplace.replace(raw,edits)[0]


def decode(im,key):
    take(DIS,im,ENTRY,"push r15","push r14","push r12","push rbx")
    if key in ("P","B"):
        code=("push 0","lea rax, [rip + 0x42d2380]","mov r14, rsi","mov rbx, rdi","nop dword ptr [rax]")
    else:
        code=("push rax","mov r14, rsi","mov rbx, rdi","mov qword ptr [rsp], 0","lea rax, [rip + 0x42d2373]")
    require(take(DIS,im,PUSH[1],*code)==PUSH[2],"different entry")
    take(DIS,im,PUSH[2],"cmp byte ptr [rax], 0","je 0x1248f7f")
    require(take(DIS,im,0x1248fa1,"mov ebx, eax","test r15, r15")==TAIL[1],"flag source")
    branches=("je 0x1248fc1","jmp 0x1248fb1") if key in ("J","B") else ("jne 0x1248fb1","jmp 0x1248fc1")
    require(take(DIS,im,TAIL[1],*branches)==TAIL[2],"branch mapping")
    take(DIS,im,TAIL[3],"mov eax, ebx","add rsp, 8","pop rbx","pop r12","pop r14","pop r15","ret")
    take(DIS,im,TAIL[4],"mov rdi, r15","call 0x349ea80","mov rdi, r15","call 0x800400")
    elf=ELFFile(BytesIO(im))
    base,info=unwind._info(elf)
    fde=info._parse_entry_at(dict(unwind.index(elf))[ENTRY]-base)
    require(fde["initial_location"]+fde["address_range"]==EXIT,"wrapper FDE bounds")
    body=list(DIS.disasm(im[ENTRY:EXIT],ENTRY))
    require(body[-1].address+body[-1].size==EXIT,"incomplete wrapper")
    calls=[(hex(i.address),i.op_str,trigger_flow.landing(im,fde,i.address+i.size-1))
           for i in body if i.group(CS_GRP_CALL)]
    require(unwind._state(fde,PUSH[1])[0]==40,"push stack")
    require(all(unwind._state(fde,i.address)[0]==48 for i in body
                if PUSH[1]<i.address<=0x1248fc3),"recovery range")
    return calls


def shape(raw,im,key,*,combined=False):
    require(sha256(raw).hexdigest()==ORIGINAL and key in tuple(ORDER),"unexpected input")
    a,b=(ENTRY,EXIT) if combined else (0,len(raw))
    allowed=bytearray(raw[a:b])
    if key in ("P","B"):
        allowed[PUSH[1]-a:PUSH[2]-a]=im[PUSH[1]:PUSH[2]]
    if key in ("J","B"):
        allowed[TAIL[1]-a:TAIL[2]-a]=im[TAIL[1]:TAIL[2]]
    require(im[a:b]==allowed and (combined or len(im)==b),"additional wrapper edit")
    calls=decode(raw,"O")
    require(calls==decode(im,key),"different native CALL or cleanup")
    protected=dict(wrapper_push=PUSH,wrapper_exit=("wrapper",0x1248fa3,*TAIL[2:]))
    inputs=serial_vectors.incoming(im,{},other=protected)
    return dict(sha256=sha256(im).hexdigest(),calls=calls,entries=inputs)


def lemma():
    """The flag Z can be arbitrary, including a direct entry at the branch."""
    source = f"""
    (reset) (set-logic QF_BV)
    (declare-const z Bool)
    (declare-const rax (_ BitVec 64))
    (define-fun done () (_ BitVec 64) (_ bv{TAIL[3]} 64))
    (define-fun cleanup () (_ BitVec 64) (_ bv{TAIL[4]} 64))
    (define-fun original () (_ BitVec 64) (ite (not z) cleanup done))
    (define-fun shortened () (_ BitVec 64) (ite z done cleanup))
    """
    claims={
        "same_destination":"(distinct original shortened)",
        "direct_done":"(and z (distinct shortened done))",
        "negative_swap_only":"(distinct original (ite (not z) done cleanup))",
        "negative_skip_zero_extend":"(and z (distinct rax ((_ zero_extend 32) ((_ extract 31 0) rax))))",
        "negative_second_jump":"(distinct done cleanup)",
    }
    solver=fixed_predicates.Solver()
    values={}
    try:
        for key, predicate in claims.items():
            script=source+f"(assert {predicate})(check-sat)"
            answer=solver.run(solver.ctx,script.encode()).decode().strip()
            require(answer==("sat" if key.startswith("negative_") else "unsat"),key)
            values[key]=answer
    finally:
        solver.close()
    return values


def negative(candidate, *, base=0):
    """Keep a counterexample for each byte, including a wrong common rejoin."""
    changes={}
    for pc in range(TAIL[1],TAIL[2]):
        damaged=bytearray(candidate[ENTRY-base:EXIT-base])
        damaged[pc-ENTRY]^=1
        body=[(i.mnemonic,i.op_str) for i in DIS.disasm(damaged[TAIL[1]-ENTRY:TAIL[2]-ENTRY],TAIL[1])]
        require(body!=[("je","0x1248fc1"),("jmp","0x1248fb1")],"ignored jump edit")
        changes[hex(pc)]=body
    return changes


def methods(raw):
    result={}
    for table in (callbacks.BOOL,callbacks.MATCH,callbacks.DISJUNCTION):
        for offset in (0x10,0x20,0x78,0xc0):
            result[table+offset]=trigger_entry.pointer(raw,table+offset)
        require(result[table+0x10]==ENTRY and result[table+0xc0]==0x1249a50,"unexpected validator")
        take(DIS,raw,result[table+0x78],"xor eax, eax","ret")
    return result


def state(vm):
    return {name:vm.uc.reg_read(r) for name,r in REG.items()}


def tail_states(engines):
    """Start at the native return word with arbitrary live registers."""
    from unicorn import UC_HOOK_CODE
    cases=0
    rng=Random(27144646)
    for machine in engines.values():
        for pc in (TAIL[3],TAIL[4]):
            machine.uc.hook_add(UC_HOOK_CODE,lambda vm,*_:vm.emu_stop(),begin=B+pc,end=B+pc)
    for owner in (0,1,2,0xffffffff,1<<32,1<<63,(1<<64)-1):
        for _ in range(64):
            s={k:rng.getrandbits(64) for k in REG if k!="rip"}
            s.update(r15=owner,eflags=0x202)
            observed=[]
            for runner in engines.values():
                runner.pending=None
                for name,word in s.items():
                    runner.uc.reg_write(REG[name],word)
                runner.uc.emu_start(B+0x1248fa1,0,count=8)
                observed.append(state(runner))
            expected=B+(TAIL[4] if owner else TAIL[3])
            require(all(row==observed[0] and row["rip"]==expected for row in observed)
                    and observed[0]["rbx"]==s["rax"]&0xffffffff and observed[0]["rax"]==s["rax"],
                    "wrong evaluation continuation")
            cases+=1
    return cases


def compare(raw,images):
    slots=methods(raw)
    machines={k:callbacks.Trace(data,slots,{}) for k,data in images.items()}
    totals=dict(cases=0,normal=0,profile=0,fault=0,publications=0)
    changed={k:0 for k in images}
    def case(entry,change,profile,room=0x3f08):
        ref=writes=None
        for label,vm in machines.items():
            response=vm.run(*entry,change=change,profile=profile,room=room)
            values=(response,vm.points,vm.effects,vm.reads,vm.residue,state(vm))
            if label=="O":
                ref,writes=values,vm.writes
                totals["cases"]+=1
                totals["publications"]+=int(change is not None)
                totals[{"return":"normal","profile":"profile"}.get(response[0],"fault")]+=1
            else:
                require(values==ref,"different callback state",label,change,room,
                        [j for j in range(len(ref)) if ref[j]!=values[j]])
                changed[label]+=int(writes!=vm.writes)
                if label=="J":
                    require(writes==vm.writes,"tail changed stack writes")
    for site in ("validate","and_child","or_head","or_next"):
        for value in (0,1,2,127,128,255):
            inputs=callbacks.trigger(site,value)
            case(inputs,None,0)
            case(inputs,None,1)
            case(inputs,(callbacks.CHILD,callbacks.CHILD,q(B+callbacks.MATCH)),0)
            case(inputs,(B+callbacks.PROFILE,B+callbacks.PROFILE,b"\1"),0)
            case(inputs,(B+callbacks.PROFILE,B+callbacks.PROFILE,b"\0"),1)
    for room in range(8,384,8):
        case(callbacks.trigger("validate"),None,0,room)
    return dict(**totals,stack_store_trace_changes=changed,postcall=tail_states(machines))


def verify(raw,images,*,combined=False):
    require(images.get("O")==raw and next(iter(images))=="O","require original first")
    records={k:shape(raw,im,k,combined=combined) for k,im in images.items()}
    counts=compare(raw,images)
    return dict(images=records,differential=counts)


if __name__=="__main__":
    import argparse,json
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("stock",type=Path)
    src=cli.parse_args().stock.read_bytes()
    print(json.dumps(verify(src,{k:build(src,k) for k in ORDER}),sort_keys=True,indent=1))
