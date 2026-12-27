"""Small offline refutation loop for a *changed* country scan, with A as the oracle.

Only a bounded, decoded integer loop and local read-only test data are mapped.
No candidate ELF is invoked. Passing cannot authorize a build or reuse a proof.
"""
from argparse import ArgumentParser
from dataclasses import dataclass
from itertools import zip_longest
import json
from pathlib import Path
from struct import pack
from time import perf_counter_ns

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_REG, CS_OP_MEM
import unicorn as uc
from unicorn import x86_const as X

from patcher import ORIGINAL
from .change_scope import require, sha, impact
from .stock_closure import PRODUCT

SCAN, HEAD, MISS, HIT = 0x2d7f2e0, 0x2d7f2f0, 0x2d7f301, 0x2d7f307
TAIL, END = 0x2d7f313, 0x2d7f320
EXTRA, LIMIT = 0x3829c00, 0x3829d81
DATA, DESC = 0x6111000, 0x6135000
HALT = {MISS, HIT}
GPRS = "rax rbx rcx rdx rdi rsi rsp rbp r8 r9 r10 r11 r12 r13 r14 r15 rip eflags".split()
REGS = {k:getattr(X, "UC_X86_REG_"+k.upper()) for k in GPRS}
LABELS = ("mov", "cmp", "test", "inc", "add", "sub", "xor", "lea", "nop", "dec", "and", "or")
JUMPS = ("je", "jne", "jle", "jl", "jg", "jge", "jb", "ja", "jae", "jbe", "jmp", "js", "jns")
NAMES = {k for names in ("rax eax ax al", "rcx ecx cx cl", "rdx edx dx dl", "rbx ebx bx bl")
         for k in names.split()}
KEY = 0x9867
BLANK = KEY^5
PLAN = Path(__file__).resolve().parents[1]/"benchmarks/country-regression-plan.zh-CN.md"


def regions(identity):
    require(identity in (ORIGINAL, PRODUCT), "unregistered base")
    parts = dict(flag_loop=(SCAN,MISS), flag_tail=(TAIL,END))
    if identity == PRODUCT:
        parts["flag_helper"] = EXTRA,LIMIT
    return parts


def decode(data, spans):
    """Follow both outcomes and reject gaps, external edges, stores and overlapping instructions."""
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    pending = [SCAN]
    seen = {}
    covered = set()
    while pending:
        pc = pending.pop()
        if pc in HALT or pc in seen:
            continue
        op = next(md.disasm(data[pc:pc+15], pc, count=1), None)
        require(op and any(a <= pc < pc+op.size <= b for a,b in spans.values()), f"outside scope {pc:#x}")
        cells = set(range(pc, pc+op.size))
        require(not cells.intersection(covered), "overlapping instruction")
        target = op.mnemonic
        require(target in LABELS+JUMPS and all(x in (0,0x66) for x in op.prefix),
                "unsupported operation "+target)
        for i,arg in enumerate(op.operands):
            if arg.type == CS_OP_REG:
                require(op.reg_name(arg.reg) in NAMES, "unexpected register")
            elif arg.type == CS_OP_MEM:
                require(target in ("cmp", "nop", "lea") or (target=="mov" and i==1),
                        "unregistered memory operation")
                require(not arg.mem.segment and all(not q or op.reg_name(q) in NAMES for q in
                        (arg.mem.base,arg.mem.index)), "unregistered address")
            else:
                require(arg.type == CS_OP_IMM, "unregistered operand")
        if target in JUMPS:
            require(len(op.operands)==1 and op.operands[0].type == CS_OP_IMM, "indirect transfer")
            pending.append(op.operands[0].imm)
        if target != "jmp":
            pending.append(pc+op.size)
        covered.update(cells)
        seen[pc] = op.size
    return seen


@dataclass(frozen=True)
class Case:
    label: str
    count: int
    data: tuple
    offset: int = 0
    key: int = KEY
    event: str = ""
    expected: int | None = None


def synthetic():
    def make(tag, n, *, hit=(), off=0, event="", readable=None):
        size = (n if n < 1 << 31 else 0) if readable is None else readable
        values = tuple(KEY if k in hit else BLANK for k in range(size))
        return Case(tag,n,values,off,KEY,event)
    yield make("borrow",257,off=4094,readable=1)
    yield make("revoked",128,event="revoke")
    yield make("tail",128,off=4079,event="revoke")
    yield make("empty",0)
    yield make("negative",0xffffffff)
    yield make("first",9,hit=(0,3))
    yield make("later",337,hit=(256,260),off=4093)
    yield make("publish",337,off=3680,event="publish")
    yield make("clear",337,off=3680,hit=(1,129),event="clear")
    yield make("maximum",0x7fffffff,readable=2,off=4092)
    for n in (1,2,7,8,9,16,127,128,129,255,256,257,258,337):
        yield make(f"miss-{n}",n)
        yield make(f"last-{n}",n,off=4095,hit=(n-1,))
        if n>1:
            yield make(f"guard-{n}",n,off=4094,readable=1)


class Guest:
    def __init__(self, data, spans):
        decoded = decode(data, spans)
        self.size = len(decoded)
        self.vm = u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        u.ctl_exits_enabled(True)
        u.ctl_set_exits(list(HALT))
        for page in {lo & -4096 for lo,hi in spans.values()}:
            u.mem_map(page,4096,uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        for lo,hi in spans.values():
            u.mem_write(lo,bytes(data[lo:hi]))
        u.mem_map(DESC,4096,uc.UC_PROT_READ)
        u.mem_map(DATA,34*4096,uc.UC_PROT_READ)
        u.hook_add(uc.UC_HOOK_MEM_READ, self.read)
        u.hook_add(uc.UC_HOOK_MEM_INVALID, self.error)
        u.hook_add(uc.UC_HOOK_CODE, self.publish, begin=HEAD+4,end=HEAD+4)
        self.initial = u.context_save()

    def read(self, u, action, addr, size, value, _):
        self.reads.append((addr,size))

    def error(self, u, action, addr, size, value, _):
        self.failure = (action,addr,size)
        return False

    def publish(self, u, pc, size, _):
        if not self.current.event or self.published:
            return
        require(self.reads == [(DESC+28,4), (DESC+16,8), (self.base,2)] and
                not u.reg_read(REGS["eflags"]) & 64, "external input at the wrong decision")
        if self.current.event == "revoke":
            u.mem_protect(DATA,4096,uc.UC_PROT_NONE)
        else:
            new = KEY if self.current.event == "publish" else BLANK
            u.mem_write(self.base+2,pack("<H",new))
        self.published = True

    def run(self, case):
        u = self.vm
        u.context_restore(self.initial)
        self.reads = []
        self.failure = None
        self.current = case
        self.published = False
        self.base = base = DATA+case.offset
        u.mem_protect(DATA,34*4096,uc.UC_PROT_READ)
        u.mem_write(DESC+16,pack("<QII",base,len(case.data),case.count))
        if case.data:
            u.mem_write(base,pack(f"<{len(case.data)}H",*case.data))
        if len(case.data) < case.count < 2**31:
            require((base+2*len(case.data))%4096 == 0, "unrepresentable guard page")
            u.mem_protect(base+2*len(case.data),4096,uc.UC_PROT_NONE)
        for i, label in enumerate(GPRS[:-2]):
            u.reg_write(REGS[label], 0x888800000008888+i)
        u.reg_write(REGS["rax"], DESC)
        u.reg_write(REGS["rbx"], 0x89100000 | case.key)
        u.reg_write(REGS["eflags"],0x2d7)
        try:
            u.emu_start(SCAN,0,count=100+32*(1+len(case.data)))
        except uc.UcError as ex:
            require(ex.errno == uc.UC_ERR_READ_PROT and self.failure is not None, "unexpected error")
        state = tuple(u.reg_read(r) for r in REGS.values())
        require(self.failure or state[-2] in HALT, "unknown exit or work budget exceeded")
        require(self.published == bool(case.event), "missed external input")
        return tuple(self.reads), self.failure, state


def check_stock(case, obs):
    reads, error, regs = obs
    count = case.count if case.count < 2**31 else 0
    base = DATA+case.offset
    expected = [(DESC+28,4)]
    if count:
        expected.append((DESC+16,8))
    words = list(case.data)
    if case.event == "publish":
        words[1] = KEY
    if case.event == "clear":
        words[1] = BLANK
    index = words.index(case.key) if case.key in words else -1
    inaccessible = 1 if case.event == "revoke" else len(words)
    if index >= inaccessible:
        index = -1
    if case.expected is not None:
        require(case.expected == index, "different recorded match")
    for i in range(index+1 if index >= 0 else inaccessible):
        addr = base+2*i
        expected.append((addr,2))
        if addr%4096 == 4095:
            # The emulator reports both aligned halves in addition to this word.
            expected.extend([(addr-1,2),(addr+1,2)])
    if count > inaccessible and index == -1:
        item = base+2*inaccessible
        require(error == (uc.UC_MEM_READ_PROT,item,2) and regs[-2] == HEAD and
                regs[0] == inaccessible and regs[2:4] == (count,base), "different stock fault")
        if len(reads) == len(expected)+1:
            expected.append((item,2))
    else:
        require(error is None and regs[-2] == (MISS if index < 0 else HIT)
                and regs[0] == max(0,index), "stock does not match specification")
    require(tuple(expected) == reads, f"stock read order {case.label}")


def difference(ref, actual):
    reads, fail, state = ref
    new_reads, new_fail, new_state = actual
    diff = next((i for i, (a,b) in enumerate(zip_longest(reads,new_reads)) if a != b),None)
    fields = [name for name,x,y in zip(GPRS,state,new_state,strict=True) if x != y]
    if diff is None and fail == new_fail and not fields:
        return None
    # Only the field names for non-synthetic cases. Never return the observed private keys.
    return dict(first_access=diff, failed=[bool(fail),bool(new_fail)], error_change=fail!=new_fail,
                pc=[hex(state[-2]),hex(new_state[-2])], fields=fields)


def oracle(stock, cases):
    require(sha(stock)==ORIGINAL, "unknown original")
    guest = Guest(stock,regions(ORIGINAL))
    result = []
    for item in cases:
        expected = guest.run(item)
        check_stock(item,expected)
        result.append((item,expected))
    return result


def evaluate(parent, current, references):
    parent_sha = sha(parent)
    spans = regions(parent_sha)
    changes = impact(parent,current,spans)
    require(not changes["unknown_or_layout"], "changes outside the authorized test slice")
    g = Guest(current,spans)
    rejected = {}
    coverage = {"stable":0, "revoked":0}
    for item,expected in references:
        group = "revoked" if item.event == "revoke" else "stable"
        if group in rejected:
            continue
        coverage[group] += 1
        try:
            delta = difference(expected,g.run(item))
        except ValueError as ex:
            delta = dict(incomplete=str(ex))
        if delta:
            rejected[group] = dict(case=item.label, **delta)
    return dict(base=parent_sha, candidate=sha(current), changed=changes["bytes"],
                instructions=g.size, evaluated=coverage, counterexamples=rejected)


def select(label, rows):
    """Keep the first two literal hits and misses plus longest and first crossing in order."""
    from . import observed_calls as live
    options = []
    keep = {}
    for i, row in enumerate(rows):
        if live.exclusion(row) or not row["literal"] or row["vtable"] != live.flag.VTABLE:
            continue
        item = live.flag.question(row)
        options.append((i,item))
        tag = "miss" if item.index < 0 else "hit"
        if tag not in keep:
            keep[tag] = i
        else:
            keep.setdefault(tag+"2", i)
        if item.offset+item.reads*2 > 4096:
            keep.setdefault("cross",i)
    if options:
        keep["longest"] = max(options,key=lambda x:len(x[1].words))[0]
    sample = [Case(f"{label}/{i}",q.count,q.words,q.offset,q.key,expected=q.index)
              for i,q in options if i in keep.values()]
    return sample, dict(total=len(rows),eligible=len(options),kept=len(sample),indices=keep)


def captures(folder):
    from . import observed_calls as live
    from .cloud_history import load
    evidence = load("cloud-calls")
    pairs = load("cloud-v29cb")["pairs"]
    require(evidence["total"] == live.check(evidence, pairs), "incomplete observation report")
    history = {}
    cases = []
    for label,record in evidence["runs"].items():
        if record["image"] != ORIGINAL:
            continue
        require(label.startswith("offline-stock.") and Path(label).name==label,"unexpected source")
        data = (folder/label/"calls.jsonl").read_bytes()
        require(sha(data)==record["source"], "different raw sample")
        windows = live.partition(data,record["date"])
        for start,stop,kind,cap in live.windows(record["date"]):
            if kind == "flag":
                key = f"{label}/{start}"
                subset, history[key] = select(key,windows[start])
                cases.extend(subset)
    require(len(history)==6 and cases, "missing independent original inputs")
    return cases,history


def exercise(stock, product, refs):
    require(sha(stock)==ORIGINAL and sha(product)==PRODUCT,"control images")
    controls = {
        "borrow": (product, MISS-2, "77"),
        "hit": (stock, HEAD+4, "75"),
        "empty": (stock, SCAN+5, "7c"),
        "extra_read": (stock, HEAD-3, "8b0a90"),
        "other_encoding": (stock, HEAD+10, "483bc8"),
    }
    checks = {}
    for kind,(parent, at, text) in controls.items():
        trial = bytearray(parent)
        trial[at:at+len(text)//2] = bytes.fromhex(text)
        result = evaluate(parent,trial,refs)
        rejected = result["counterexamples"]
        if kind=="other_encoding":
            require(not rejected, "equivalent encoding rejected")
        else:
            require("stable" in rejected and rejected["stable"]["case"] ==
                    ("empty" if kind=="empty" else "borrow"), "missed negative control")
        checks[kind] = result
    trial = bytearray(product)
    for name,(a,b) in regions(PRODUCT).items():
        if name != "flag_helper":
            trial[a:b] = stock[a:b]
    checks["original_scan"] = evaluate(product,trial,refs)
    require(not checks["original_scan"]["counterexamples"], "original scan rejected")
    # The GPR/flag discrepancy must also be the one found by the native boundary fixture.
    checks["product"] = evaluate(product,product,refs)
    reject = checks["product"]["counterexamples"]
    witness = json.loads((PLAN.parents[1]/"evidence/page-lifetime.json").read_bytes())["first"]["block"]
    require(set(reject)=={"revoked"} and reject["revoked"]["case"]=="revoked" and
            reject["revoked"]["pc"]==witness["fields"]["rip"] and
            set(reject["revoked"]["fields"])==set(witness["fields"]), "missed product boundary")
    return checks


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("stock",type=Path)
    parser.add_argument("parent",type=Path,help="stock or v29cb")
    parser.add_argument("candidate",type=Path,nargs="*")
    parser.add_argument("--exercise",action="store_true",help="use v29cb as parent and check the recorded controls")
    parser.add_argument("--runs",type=Path,help="also use the ordered original windows in this private runs directory")
    args = parser.parse_args()
    start = perf_counter_ns()
    stock = args.stock.read_bytes()
    parent = stock if args.stock == args.parent else args.parent.read_bytes()
    items, history = captures(args.runs) if args.runs else ([],{})
    refs = oracle(stock,[*synthetic(),*items])
    prepared = perf_counter_ns()
    trials = []
    controls = exercise(stock,parent,refs) if args.exercise else None
    if args.candidate or not args.exercise:
        for path in args.candidate or [args.parent]:
            current = parent if path == args.parent else path.read_bytes()
            trials.append(evaluate(parent,current,refs))
    finish = perf_counter_ns()
    print(json.dumps(dict(original=ORIGINAL, base=sha(parent), cases=len(refs), real=len(items),
                          windows=history, verdict="local counterexamples only", trials=trials,
                          controls=controls, timings_ns=dict(setup=prepared-start,run=finish-prepared)),
                     sort_keys=True,indent=1))
    return 2 if any(row["counterexamples"] for row in trials) else 0


if __name__ == "__main__":
    raise SystemExit(main())
