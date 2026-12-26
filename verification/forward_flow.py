"""Solve normal call/return effects for register residues reaching other calls.

An entry fact pairs an actual target with incoming register parts. Collect
the union of possible leftover parts at RET. Every increase wakes the
callers that used this fact, including recursion. Stack bytes and saved
registers remain local to the caller. Unknown dispatches are obligations.
"""
from collections import Counter, defaultdict, deque
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import CS_GRP_RET,CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

if __package__:
    from . import return_flow as f
    from . import call_equivalence as ce, dispatch_values, ui_tail
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import return_flow as f
    import call_equivalence as ce, dispatch_values, ui_tail

p = f.p
# System V PLT contracts. Check each relocation at its own
# stub. Preserve residual bits outside a known return width.
IMPORT = {
    "memmove":(3,"rax"), "memset":(3,"rax"), "memcpy":(3,"rax"),
    "strlen":(1,"rax"), "bcmp":(3,"eax"), "memcmp":(3,"eax"),
    "_Znwm":(1,"rax"), "_Znam":(1,"rax"), "_ZdlPv":(1,None), "_ZdaPv":(1,None),
    "__cxa_guard_acquire":(1,"eax"), "__cxa_guard_release":(1,None),
    "_ZSt25__throw_bad_function_callv":(0,"exit"),
    "_ZSt20__throw_length_errorPKc":(1,"exit"), "_ZSt19__throw_logic_errorPKc":(1,"exit"),
    "_Unwind_Resume":(1,"exit"), "__cxa_throw":(3,"exit"),
    "_ZSt20__throw_system_errori":(1,"exit"),
    "pthread_mutex_lock":(1,"eax"), "pthread_mutex_unlock":(1,"eax"),
    "strcmp":(2,"eax"), "_ZnwmRKSt9nothrow_t":(2,"rax"),
    "_ZNSt6chrono3_V212steady_clock3nowEv":(0,"rax"), "gettimeofday":(2,"eax"),
    "__cxa_atexit":(3,"eax"), "vsnprintf":(4,"eax"),
    "_ZNSt8ios_baseC2Ev":(1,None), "tolower":(1,"eax"),
    "_ZNSt9basic_iosIcSt11char_traitsIcEE4initEPSt15basic_streambufIcS1_E":(2,None),
    "_ZNSt6localeC1Ev":(1,None),
    "_ZNSo5writeEPKcl":(3,"rax"),
    "_ZNKSt5ctypeIcE13_M_widen_initEv":(1,None),
    "_ZSt16__ostream_insertIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_PKS3_l":(3,"rax"),
    "_ZNSo3putEc":(2,"rax"), "_ZSt16__throw_bad_castv":(0,"exit"),
    "_ZNSo5flushEv":(1,"rax"), "_ZSt17__throw_bad_allocv":(0,"exit"),
    "_ZNSt9basic_iosIcSt11char_traitsIcEE5clearESt12_Ios_Iostate":(2,None),
    "sprintf":(6,"eax"),  # variadic, check AL and vector inputs as well
}
ARG_NAMES = ("rdi","rsi","rdx","rcx","r8","r9")
MORE_SLOTS = f.SLOTS|{0x158C11A,0x1340877,0x1C91317}
VALIDATE,BODY = 0x1248F8B,0x1248F9E
PRESERVE = frozenset(p.expand("r10 rcx"))


def relocations(elf):
    dyn = elf.get_section_by_name(".dynsym")
    return {a:dyn.get_symbol(k>>32).name for sec in (".rela.plt",".rela.dyn")
            for a,k,b in struct.iter_unpack("<QQq",elf.get_section_by_name(sec).data())
            if k&0xffffffff in (6,7) and not b}


def private(v):
    return {x for x in v if x in p.SAVED or isinstance(x,tuple)}


def temporary(data):
    # On the non-null path, the temporary starts at RBP-0x20-size.
    # Its checked layout requires the rounded allocation to be positive
    # and valid, and callees to access only their own arguments. The
    # original eight-byte padding [RBP-0x20,RBP-0x18) remains above it.
    end = f.take(f.dis,data,0x34D3FF0,"push rbp","mov rbp, rsp","push r15","push r14",
        "push rbx","push rax","mov r14, rdi","test rsi, rsi","je 0x34d405f",
        "mov r15, rsi","mov rdi, rsi","call 0x34d42a0","lea esi, [rax + 1]",
        "add eax, eax","add eax, 2","lea eax, [rax + rax*2]","movsxd rcx, eax",
        "lea rax, [rcx + 0xf]","and rax, 0xfffffffffffffff0","mov rbx, rsp",
        "sub rbx, rax","mov rsp, rbx","mov rdi, r15","mov rdx, rbx","xor r8d, r8d",
        "call 0x348cfe0","test al, al","je 0x34d406d","mov r15, qword ptr [r14 + 8]",
        "mov rdi, rbx","call 0x8016f0","mov rdi, r14","xor esi, esi","mov rdx, r15",
        "mov rcx, rbx","mov r8, rax","call 0x976850","jmp 0x34d406d",
        "mov qword ptr [r14 + 8], 0","mov rax, qword ptr [r14]","mov byte ptr [rax], 0",
        "lea rsp, [rbp - 0x18]","pop rbx","pop r14","pop r15","pop rbp","ret")
    f.require(end==0x34D4078,"dynamic stack epilogue")


def transfer(i,v,stores):
    if i.address in (0x34D4029,0x34D406D):
        # Both continuations discard the alignment word before any
        # further use of the original stack pointer.
        v = v-{("rsp",b) for b in range(8)}
    if i.mnemonic=="pop" and i.op_str in ("rcx","rax"):
        # An alignment push can later become the return register or an
        # argument to a tail call. Retain every still-live byte.
        slots = {x for x in v if isinstance(x,tuple) and x[0]=="rsp"}
        f.require(all(0<=b<8 for base,b in slots),"stack slot outside pop")
        copied = {i.op_str+"."+str(f.LANES[b]) for _,b in slots}
        return (v-slots-p.units(i.op_str))|copied
    return f.stack_step(i,v,stores,MORE_SLOTS)


class Summaries:
    def __init__(self,decode,symbols,tables,typed=()):
        self.decode,self.symbols,self.tables = decode,symbols,tables
        self.typed = set(typed)
        self.bound = set()
        self.inputs = set()
        self.outputs = defaultdict(set)
        self.readers,self.deps = defaultdict(set),defaultdict(set)
        self.work = deque()
        self.obligations = defaultdict(set)
        self.opaque,self.imports,self.spills = set(),{},set()
        self.calls,self.rets,self.positions = set(),set(),set()
        self.stack_calls = set()
        self.at_stop = defaultdict(set)

    def schedule(self,key):
        if key not in self.inputs:
            self.inputs.add(key)
            self.work.append(key)

    def link(self,parent,key):
        self.schedule(key)
        self.readers[key].add(parent)
        self.deps[parent].add(key)
        return self.outputs[key]

    def stub(self,i):
        if i.mnemonic!="jmp":
            return None
        op = i.operands[0]
        if (op.type!=X86_OP_MEM or op.mem.base!=X86_REG_RIP or op.mem.index
                or op.mem.segment or op.size!=8):
            return None
        return self.symbols.get(i.address+i.size+i.disp)

    def external(self,key,i,sym,v):
        self.imports[i.address] = sym
        if sym not in IMPORT:
            self.obligations[key].add((i.address,"signature"))
            return set()
        count,result = IMPORT[sym]
        args = p.expand(" ".join(ARG_NAMES[:count]))
        if sym=="sprintf":
            args |= f.AL|p.expand(p.VECTORS)
        if v&args:
            self.obligations[key].add((i.address,"argument"))
        if result=="exit":
            return set()
        return v-(p.units(result) if result else set())

    def run(self,key):
        start,dirty = key
        pending,seen = [(start,set(dirty))],{}
        out = set()
        while pending:
            pc,v = pending.pop()
            if v<=seen.get(pc,set()):
                continue
            v = seen[pc] = v|seen.get(pc,set())
            self.positions.add(pc)
            i = self.decode(pc)
            name = self.stub(i)
            if name:
                out |= self.external(key,i,name,v)&p.VOLATILE
                continue
            try:
                after = transfer(i,v,self.spills)
            except ValueError:
                self.obligations[key].add((pc,"input"))
                self.at_stop[pc] |= v
                continue
            if i.group(CS_GRP_RET):
                if private(after):
                    self.obligations[key].add((pc,"unrestored"))
                self.rets.add(pc)
                out |= after&p.VOLATILE
                continue
            if i.mnemonic=="call":
                self.calls.add(pc)
                arg = i.operands[0]
                if arg.type==X86_OP_IMM and arg.imm<0x803000:
                    sym = self.stub(self.decode(arg.imm))
                    if IMPORT.get(sym,(0,None))[1]=="exit":
                        self.external(key,self.decode(arg.imm),sym,v)
                        continue
                if any(isinstance(x,tuple) for x in v):
                    self.stack_calls.add(pc)
                after = private(after)
                regs = frozenset(v&p.VOLATILE)
                if regs:
                    if arg.type==X86_OP_IMM:
                        after |= self.link(key,(arg.imm,regs))
                    elif pc in self.typed:
                        # For both primary tables the leaf does not read
                        # or write RCX. Keep the residue through the return.
                        f.require(regs<=p.units("rcx") and key[0]==pc-16,"unexpected typed entry")
                        self.bound.add(key)
                        after |= regs
                    else:
                        self.obligations[key].add((pc,"dispatch"))
                        self.at_stop[pc] |= regs
                        self.opaque.add(pc)
                        if pc==VALIDATE:
                            # The unfiltered targets remain open. For a
                            # listed zero-mask class the native validator
                            # succeeds without touching RCX or R10.
                            f.require(regs<=PRESERVE,"other residual at validator")
                            after |= regs
            if i.group(CS_GRP_JUMP) and i.operands[0].type!=X86_OP_IMM:
                if pc not in self.tables:
                    self.obligations[key].add((pc,"tail"))
                    self.at_stop[pc] |= v&p.VOLATILE
                    self.opaque.add(pc)
                else:
                    pending.extend((x,after) for x in self.tables[pc])
            else:
                pending.extend((x,after) for x in f.edges(i))
        if out-self.outputs[key]:
            self.outputs[key].update(out)
            self.work.extend(sorted(self.readers[key],key=lambda k:(k[0],sorted(k[1]))))

    def solve(self,target,v):
        key = target,frozenset(v)
        self.schedule(key)
        while self.work:
            self.run(self.work.popleft())
        return self.outputs[key]

    def pending(self,key):
        todo,seen = [key],set()
        result = set()
        while todo:
            node = todo.pop()
            if node not in seen:
                seen.add(node)
                result |= self.obligations[node]
                todo.extend(self.deps[node])
        return result


class Expanded(f.Analysis):
    def __init__(self,data,typed):
        super().__init__(data)
        temporary(data)
        if __package__:
            from . import return_jumps
        else:
            import return_jumps
        self.tables = return_jumps.targets(data)
        # This binding is valid only on the typed map-icon route. Do not
        # expose it to unrelated entries in nested callee summaries.
        ui_tail.analyze(data)
        self.button = return_jumps.TAIL
        self.button_residue = set()
        self.typed = typed
        self.solver = Summaries(self.decode,relocations(self.elf),self.tables,
                                [int(x,16) for x in typed["dispatch"]])
        self.crossed = defaultdict(set)
        self.boundary = defaultdict(set)
        self.used = set()
        self.original = set()

    def incoming(self):
        # Reconstruct the previous open set from the same machine code.
        # Only the index and instruction decoder are shared between runs.
        super().incoming()
        base = f.Analysis(self.data)
        base.parents,base.decode,base.frame = self.parents,self.decode,self.frame
        old = p.analyze(self.data,p.patch.SITES)["potentially_unspecified_at_return"]
        base.propagate((self.frame(int(k,16)),set(v)) for k,v in old.items())
        self.original = {int(pc,16) for row in base.arguments()["open"].values() for pc in row}
        f.require(len(self.original)==123,"unexpected earlier obligations")

    def transition(self,i,v):
        if i.address==self.button:
            f.require(v<=f.RAX-f.AL,"additional input to button tail")
            self.button_residue.update(v)
        return transfer(i,v,self.stores)

    def jump(self,pc):
        if pc==self.button:
            return (ui_tail.HIDE,)
        if pc in self.tables:
            self.used.add(pc)
            return self.tables[pc]
        return ()

    def call(self,i,v,after):
        pc = i.address
        self.calls[pc] |= v
        arg = i.operands[0]
        carried = private(after)
        regs = frozenset(after&p.VOLATILE)
        if arg.type==X86_OP_IMM:
            if arg.imm in p.NORETURN:
                self.exits.add(pc)
            if regs:
                self.crossed[pc].add((arg.imm,regs))
                carried |= self.solver.solve(arg.imm,regs)
                if arg.imm==f.PASS and regs&f.RAX:
                    self.identity.add(pc)
        elif regs:
            self.boundary[pc].add((pc,"indirect"))
        return carried

    def arguments(self):
        return {}

    def detail(self):
        # A call can be reached more than once with distinct sets of
        # live inputs. Discharge it only if every analysis succeeded.
        states = {}
        for pc in self.crossed.keys()|self.boundary.keys():
            why = set(self.boundary.get(pc,()))
            returns = set()
            for key in self.crossed.get(pc,()):
                why |= self.solver.pending(key)
                returns |= self.solver.outputs[key]
            states[pc] = ("open" if why else "carried" if returns else "killed",why,returns)
        return states

    def evidence(self):
        report = self.result()
        del report["prefixes"]
        s = self.solver
        states = self.detail()
        actual = {at for at,keys in self.crossed.items() if keys&s.bound}
        wanted = {int(x,16) for x,(target,reg) in self.typed["transfers"].items()
                  if int(target,16)+16 in s.typed and reg=="rsi"}
        f.require(actual==wanted and len(actual)==4 and not any(s.readers[k] for k in s.bound),
                  "unverified path to a typed receiver")
        f.require(self.original<=states.keys(),"lost a previous obligation")
        f.require(self.used==set(self.tables),"missing table continuation")
        f.require(self.button_residue==p.units("eax")-f.AL and ui_tail.HIDE in self.reached and
                  0x270F493 in self.reached,"missing typed button path")
        f.require(not report["extra"],"additional branch into entry")
        unresolved = defaultdict(list)
        for pc,(state,why,_) in sorted(states.items()):
            for at,reason in why:
                unresolved[at,reason].append(hex(pc))
        opened = []
        for (pc,reason),roots in sorted(unresolved.items()):
            i = self.decode(pc)
            v = self.calls[pc]&p.VOLATILE if reason=="indirect" else s.at_stop[pc]
            opened.append(dict(pc=hex(pc),op=i.mnemonic+" "+i.op_str,reason=reason,
                               parts=sorted(map(str,v)),sources=roots))
        summary = dict(inputs=len(s.inputs),positions=len(s.positions),calls=len(s.calls),
                       stack_calls=len(s.stack_calls),spills=len(s.spills),returns=len(s.rets),
                       import_names=sorted(set(s.imports.values())))
        old = {tag:sorted(hex(pc) for pc in self.original if states[pc][0]==tag)
               for tag in ("killed","carried","open")}
        report.update(previous=old,summary=summary,expanded_switches=sorted(map(hex,self.used)),
                      button=dict(tail=hex(self.button),target=hex(ui_tail.HIDE),
                                  propagated=sorted(self.button_residue),overwrite="0x270f493"),
                      typed_calls=sorted(map(hex,actual)),
                      counts=dict(Counter(state for state,_,_ in states.values())),
                      unresolved=opened)
        return report

    def certificate(self):
        cert = super().certificate()
        s = self.solver
        def name(key):
            return (key[0],sorted(key[1]))
        cert.update(summaries=sorted((name(key),sorted(s.outputs[key]),
                    sorted(name(k) for k in s.deps[key]),sorted(s.obligations[key])) for key in s.inputs),
                    requested=sorted((at,sorted(name(k) for k in calls)) for at,calls in self.crossed.items()),
                    nested=sorted(s.positions),pending_stack=sorted(s.stack_calls),
                    slots=sorted(s.spills),dispatch=sorted(self.tables.items()),
                    imports=sorted(s.imports.items()))
        return cert


def validation(stock,product):
    """Bind the bypass and the stock path before joining their live sets."""
    abi = ce.verify(stock,product)
    f.require((abi["tables"],abi["bodies"])==(122,85),"unexpected method census")
    # ce.native_paths binds the exact mask-getter call, scope check and
    # success epilogue. Check the preserved units on that path explicitly.
    for image in (stock,product):
        for start,end in ((ce.VALIDATOR,0x1249A81),(0x1249B8D,0x1249B9C),
                          (ce.SCOPE,0x1038EE8),(0x1038EFA,0x1038EFE),
                          (0x1248F88,BODY)):
            last = start
            for i in f.dis.disasm(image[start:end],start):
                read,write = p.access(i)
                f.require(not (read|write)&PRESERVE,"hidden validator operand",hex(i.address))
                last = i.address+i.size
            f.require(last==end,"incomplete validator slice",hex(start),hex(last))
    target = f.code_at(product,0x1248F82).operands[0].imm
    f.require(target==0x5910D20,"wrong validation redirect")
    path = list(f.dis.disasm(product[target:0x5910D6A],target))
    f.require(path[-1].mnemonic=="jmp" and path[-1].op_str=="0x1248f9b","fast edge")
    for i in path:
        read,write = p.access(i)
        f.require(not (read|write)&p.units("r10"),"R10 observed by bypass")
    return [i.address for i in path]


def verify(stock,product):
    path = validation(stock,product)
    typed = dispatch_values.verify(stock,product)
    def run(data):
        a = Expanded(data,typed)
        try:
            return a.evidence(),a.certificate()
        finally:
            a.decode.cache_clear()
            a.frame.cache_clear()
            a.parents.clear()
    report,proof = run(stock)
    other,comparison = run(product)
    before,after = set(proof["nested"]),set(comparison["nested"])
    f.require(before-after=={0x1248F85} and after-before==set(path),
              "unexpected instruction difference",sorted(before-after),sorted(after-before))
    # Contract only the verified redirect. Check all remaining addresses,
    # output facts, dependencies and unresolved boundaries exactly.
    proof["nested"] = comparison["nested"] = sorted(before&after)
    report["summary"]["positions"] = other["summary"]["positions"] = dict(stock=len(before),v9=len(after))
    f.require(report==other,"different propagation",sorted(k for k in report if report[k]!=other[k]))
    f.require(proof==comparison,"different derived facts",sorted(k for k in proof if proof[k]!=comparison[k]))
    digest = hashlib.sha256(json.dumps(proof,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    return dict(images=[hashlib.sha256(x).hexdigest() for x in (stock,product)],facts_sha256=digest,
        **report,validator=dict(selected=122,bodies=85,stock_only=["0x1248f85"],
                                v9_only=list(map(hex,path)),native_preserves=["r10","rcx"],
                                unresolved_body=hex(BODY)),
        scope="Ordinary ABI returns and direct callers. The button tail assumes the checked "
        "stable widget family, arrays and lookup paths. Four typed calls require the proven "
        "lookup paths and stable primary registry objects. Private unaliased spills excluded "
        "from outgoing arguments, valid distinct temporary storage, stable mappings and specified "
        "imports. Dynamic callees and tails are open at the recorded sites. A carried result is "
        "propagated to its continuation, not certified dead. Synchronous unwind is separate.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])),indent=2))
