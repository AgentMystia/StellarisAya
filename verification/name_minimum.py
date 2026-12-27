"""Check a one-byte selection change in the 27144646 name parent.

Only register instructions differ. Bcmp and the rest of the caller are
opaque common steps. Ordinary resumption must restore the saved registers
and flags, including when it resumes inside the checked three instructions.
"""
from argparse import ArgumentParser
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import subprocess
from tempfile import TemporaryDirectory
from io import BytesIO

from capstone.x86_const import X86_OP_REG
from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL,angle_product,build
from . import blocks, inplace_closure, length_refinement as length, serial_vectors
from .blocks import B,END,HEAP,REG,SP,q
from .register_machine import Arena, FLAGS, GPRS, State, code_at, conjunction, inv, word
from .root_flow import require,take


COPY,SUB,SLOT,AFTER=0x1076209,0x107620c,length.SLOT,length.AFTER
POS=SLOT+2
SITES={"minimum":("name",COPY,AFTER,0,0)}
LOOP=0x1076200
FIRST=0x10761cd
MASK=(1<<64)-1


def trial(raw):
    require(raw[SLOT:AFTER].hex()=="480f47d5","unexpected source")
    return raw[:POS]+b"\x43"+raw[POS+1:]


class Choice(State):
    def execute(self,arena,op):
        if op.mnemonic in ("mov","sub"):
            return super().execute(arena,op)
        cf,zf=self.flags["cf"],self.flags["zf"]
        pred={"cmova":conjunction(inv(cf),inv(zf)),"cmovae":inv(cf),"cmovb":cf}
        require(op.mnemonic in pred and len(op.operands)==2 and not any(op.prefix) and
                all(a.type==X86_OP_REG and a.size==8 for a in op.operands),"register choice")
        dst,src=(op.reg_name(a.reg) for a in op.operands)
        self.put(arena,dst,f"(ite {pred[op.mnemonic]} {self.reg(src)} {self.reg(dst)})")


def stages(arena,image,start=COPY):
    code=code_at(image,(start,AFTER))
    state=Choice({r:r for r in GPRS},{f:f for f in FLAGS})
    for pc,op in code.items():
        require(not any(op.prefix) and all(x.type==X86_OP_REG and x.size==8 for x in op.operands),
                "not a pure register calculation",hex(pc))
        state.execute(arena,op)
        require(state.flags.keys()==set(FLAGS),"unknown flag")
        yield pc+op.size,state.copy()


def logic(raw,changed):
    length.original_loop(raw)
    require(take(length.DIS,changed,COPY,"mov r15, rdx","sub r15, rbp",
                 "cmovae rdx, rbp")==AFTER,"changed minimum")
    with Arena() as arena:
        stock=dict(stages(arena,raw))
        new=dict(stages(arena,changed))
        require(tuple(stock)==tuple(new)==(SUB,SLOT,AFTER),"instruction sizes")
        for pc in stock:
            arena.check("same_"+hex(pc),inv(new[pc].equals(stock[pc])))
        expected="(ite (bvult rdx rbp) rdx rbp)"
        for label,frame in (("stock",stock[AFTER]),("trial",new[AFTER])):
            arena.check(label+"_minimum",f"(distinct {frame.gpr['rdx']} {expected})")
            arena.check(label+"_delta",f"(distinct {frame.gpr['r15']} (bvsub rdx rbp))")
        # Witnesses pin the *selected length*, excluding incidental differences
        # such as the changed R15 of the missing-copy control.
        def witness(label,other,condition,start=COPY):
            old=dict(stages(arena,raw,start))[AFTER]
            bad=dict(stages(arena,other,start))[AFTER]
            arena.check(label,conjunction(condition,f"(distinct {old.reg('rdx')} {bad.reg('rdx')})"),"sat")
        small=f"(and (= rdx {word(1)}) (= rbp {word(2)}))"
        witness("no_copy",changed,conjunction(small,f"(= r15 {word(2)})"),SUB)
        witness("wrong_condition",changed[:POS]+b"\x42"+changed[POS+1:],small)
        wrong=changed[:POS+1]+b"\xd1"+changed[AFTER:]
        witness("wrong_source",wrong,f"(and (= rdx {word(2)}) (= rbp {word(2)}) (= rcx {word(1)}))")
        witness("resume_with_other_flags",changed,conjunction(small,"zf","(not cf)"),SLOT)
        return arena.answers


def guards(image):
    report=inplace_closure.frames(image,SITES)
    report["incoming"]=serial_vectors.incoming(image,{},other=SITES)
    report["data"]=inplace_closure.data_references(image,SITES)
    return report


def bypass(raw):
    require(take(length.DIS,raw,FIRST,"jmp 0x1076200")==FIRST+2,"first direct edge")
    control=raw[:FIRST+1]+bytes([SLOT-FIRST-2])+raw[FIRST+2:]
    try:
        inplace_closure.frames(control,SITES)
    except ValueError as exc:
        require(exc.args==("guard bypass",hex(FIRST)),"unexpected negative",exc.args)
        return list(exc.args)
    raise ValueError("missed direct entry")


def execute(vm,pc,stop,regs):
    vm.ctl_set_exits([B+stop])
    for k,v in regs.items():
        vm.reg_write(REG[k],v)
    vm.emu_start(B+pc,0,count=8)
    require(vm.reg_read(REG["rip"])==B+stop,"wrong continuation")
    return {k:vm.reg_read(r) for k,r in REG.items()}


def boundaries(raw,changed):
    machines=[blocks.Guest(image).uc for image in (raw,changed)]
    rng=Random(27144646)
    values=sorted({0,1,2,3,25,27,32,33,MASK}|
                  {(1<<n)+delta for n in (7,8,31,32,63) for delta in (-1,0,1)})
    total=0
    for a,b in product(values,repeat=2):
        regs=blocks.registers(rng)
        regs.update(rdx=a,rbp=b,eflags=0x202|(rng.getrandbits(12)&0x8d5))
        for pc,end in ((COPY,SUB),(SUB,SLOT),(SLOT,AFTER)):
            x,y=(execute(vm,pc,end,regs) for vm in machines)
            require(x==y,"instruction boundary",hex(pc),a,b)
            regs=x
        require(regs["rdx"]==min(a,b) and regs["r15"]==(a-b)&MASK,"arithmetic")
        total+=1
    regs.update(rdx=1,rbp=2,eflags=0x242)
    require([execute(vm,SLOT,AFTER,regs)["rdx"] for vm in machines]==[1,2],"bad restore control")
    return dict(inputs=total,boundaries=3*total,bad_restore=[1,2])


def publication(raw,changed):
    guests=[length.Publication(image) for image in (raw,changed)]
    n=calls=0
    for name,initial,final,disabled,member in product(
            (b"",b"fo",b"foo",b"FOO",b"foobar"),range(2),range(2),range(3),range(2)):
        x,y=(g.run_case(name,initial=initial,final=final,disabled=disabled,member=member) for g in guests)
        require(x==y and x["events"][0]=="publish","events, call lengths or stack",n)
        n+=1
        calls+=len(x["bcmp"])
    return dict(cases=n,calls=calls)


def faults(raw,changed):
    """Observe local loads up to the existing bcmp instruction, without a stub."""
    guests=[blocks.Guest(image) for image in (raw,changed)]
    rng=Random(27144646)
    results={}
    for name,pc,offset in (("slot",LOOP,0),("length",LOOP+5,40),
                           ("row_key",0x1076218,32),("query_key",0x107621c,96)):
        count=0
        for n,a,b in product(range(8),(1,2,3,MASK),(1,2,3,MASK)):
            # End n readable bytes at END, except for the row key whose
            # following length field must remain readable at the leading edge.
            bad=END-n
            row=HEAP+0x800
            if name=="row_key":
                bad=HEAP-8+n
                row=bad-offset
            if name=="length":
                row=bad-offset
            regs=blocks.registers(rng)
            regs.update(r13=bad if name=="slot" else HEAP+0x100,r12=0,rbp=b,
                        rsp=bad-offset if name=="query_key" else SP)
            def run(vm):
                vm.mem_write(HEAP+0x100,q(row))
                if name!="length":
                    vm.mem_write(row+40,q(a))
                for k,v in regs.items():
                    vm.reg_write(REG[k],v)
                observed=[]
                def on_error(_,kind,addr,size,value,data):
                    observed.append((kind,addr,size))
                    return False
                handle=vm.hook_add(uc.UC_HOOK_MEM_READ_UNMAPPED,on_error)
                vm.ctl_set_exits([B+0x1076221])
                try:
                    vm.emu_start(B+LOOP,0,count=12)
                except uc.UcError as e:
                    require(e.errno==uc.UC_ERR_READ_UNMAPPED and vm.reg_read(REG["rip"])==B+pc
                            and observed,"load failure",name,n,hex(vm.reg_read(REG["rip"])-B))
                    return observed,[vm.reg_read(r) for r in REG.values()]
                finally:
                    vm.hook_del(handle)
                raise ValueError("missing failure",name,n)
            l,r=(run(g.uc) for g in guests)
            require(l==r,"different fault",name,n)
            count+=1
        results[name]=count
    return results


def prefixes(raw,changed,folder):
    source=Path(__file__).with_suffix(".cpp")
    lines=[".intel_syntax noprefix",".text"]
    parts={}
    for label,data in (("orig",raw),("test",changed)):
        for i,end in enumerate((SUB,SLOT,AFTER),1):
            name=label+str(i)
            parts[name]=data[COPY:end]
            (folder/name).write_bytes(parts[name])
            lines.extend([f".global {name}",name+":","push r15","push rbp","mov rbp,rsi",
                          "push rcx","popfq",f"{name}_code:",f'.incbin "{name}"',"pushfq",
                          "pop rax","mov [rdi],rdx","mov [rdi+8],rbp","mov [rdi+16],r15",
                          "mov [rdi+24],rax","pop rbp","pop r15","ret"])
    lines.append('.section .note.GNU-stack,"",@progbits')
    (folder/"check.S").write_text("\n".join(lines)+"\n")
    subprocess.run(["gcc","-c","check.S","-o","check.o"],cwd=folder,check=True)
    subprocess.run(["g++","-O2","-Wall","-Wextra","-Werror","-std=c++20","-Wl,--build-id=none",
                    source,"check.o","-o","run"],cwd=folder,check=True)
    binary=(folder/"run").read_bytes()
    elf=ELFFile(BytesIO(binary))
    for name,sequence in parts.items():
        sym,=elf.get_section_by_name(".symtab").get_symbol_by_name(name+"_code")
        p,=elf.address_offsets(sym["st_value"],len(sequence))
        require(binary[p:p+len(sequence)]==sequence,"wrong linked prefix")
    count,steps=map(int,subprocess.check_output(["./run"],cwd=folder).split())
    require(count==9*65536*2 and steps==3*count,"native prefix coverage")
    return dict(source=build.digest(source.read_bytes()),runner=build.digest(binary),inputs=count,steps=steps)


def verify(raw,m):
    require(__debug__ and build.digest(raw)==ORIGINAL and build.digest(m)==angle_product.PRODUCT,
            "unexpected source")
    require(raw[length.START:length.END_PC]==m[length.START:length.END_PC],"different parent")
    changed=trial(raw)
    proofs=logic(raw,changed)
    with TemporaryDirectory() as folder:
        native=prefixes(raw,changed,Path(folder))
    targets={}
    for label,src in (("original",raw),("v28m",m)):
        target=changed if label=="original" else trial(m)
        require(src[:POS]==target[:POS] and src[POS+1:]==target[POS+1:] and
                len(target)==len(src),"not the planned byte")
        targets[label]=dict(source=build.digest(src),input=guards(src),output=guards(target))
    return dict(images=targets,parent=sha256(raw[length.START:length.END_PC]).hexdigest(),
                queries=proofs,bypass=bypass(raw),steps=boundaries(raw,changed),native=native,
                publications=publication(raw,changed),failed=faults(raw,changed),
                lookups=blocks.test_names([blocks.Guest(x) for x in (raw,changed)],2048,27144646))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stock",type=Path)
    cli.add_argument("v28m",type=Path)
    cli.add_argument("out",type=Path)
    args=cli.parse_args()
    result=verify(args.stock.read_bytes(),args.v28m.read_bytes())
    with args.out.open("x") as file:
        print(json.dumps(result,indent=1,sort_keys=True),file=file)
    print(result["steps"],result["publications"],result["failed"],result["lookups"])
