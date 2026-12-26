"""Test whether a fixed comparison can distinguish two overlapping flag words.

Each obligation permits arbitrary equal surrounding bytes and assumes the
same register threshold. SAT is an operand-level witness only. For a live
opaque continuation require all six arithmetic flags to agree.
"""
from collections import Counter
import ctypes as ct
import hashlib
import json
from pathlib import Path
import sys

from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

if __package__:
    from . import fixed_access as fa
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import fixed_access as fa

fc, require = fa.fc, fa.require
MASKS = {
    "any": "(= (bvand delta #xffffffffdffffefb) zero)",
    "marked": "(and mark (= (bvand delta #xfffffffffffffefb) zero))",
    "clear": "(and mark (= (bvand delta #xfffffffffffffffb) zero) (bvugt (bvand ((_ extract 7 0) x) #xfb) #x02))",
    "script": "(and mark (= (bvand delta #xfffffffffffffeff) zero))",
}
COMMON = """
(declare-const x (_ BitVec 64))
(declare-const y (_ BitVec 64))
(declare-const k (_ BitVec 64))
(define-fun zero () (_ BitVec 64) #x0000000000000000)
(define-fun delta () (_ BitVec 64) (bvxor x y))
(define-fun mark () Bool (and (= ((_ extract 29 29) x) #b1) (= ((_ extract 29 29) y) #b1)))
(define-fun low () (_ BitVec 4) (bvand ((_ extract 3 0) x) #x3))
"""


class Solver:
    def __init__(self):
        self.lib = ct.CDLL("libz3.so.4")
        def bind(name, result, *args):
            f = getattr(self.lib, "Z3_"+name)
            f.restype, f.argtypes = result, args
            return f
        ptr = ct.c_void_p
        cfg = bind("mk_config", ptr)()
        self.ctx = bind("mk_context", ptr, ptr)(cfg)
        bind("del_config", None, ptr)(cfg)
        self.run = bind("eval_smtlib2_string", ct.c_char_p, ptr, ct.c_char_p)
        self.release = bind("del_context", None, ptr)

    def close(self):
        self.release(self.ctx)

    def result(self, expr):
        script = "(reset) (set-logic QF_BV) "+COMMON+"(assert "+expr+") (check-sat)"
        value = self.run(self.ctx, script.encode()).decode().strip()
        require(value in ("sat", "unsat"), "unexpected SMT response", value)
        return value


def extract(var, width, off=0):
    return f"((_ extract {off+width-1} {off}) {var})"


def cmp_flags(a, b, width):
    diff = f"(bvsub {a} {b})"
    def sign(v):
        return f"(= {extract(v, 1, width-1)} #b1)"
    sf = sign(diff)
    of = f"(and (distinct {sign(a)} {sign(b)}) (distinct {sign(a)} {sf}))"
    zf = f"(= {a} {b})"
    cf = f"(bvult {a} {b})"
    af = f"(bvult {extract(a, 4)} {extract(b, 4)})"
    bits = " ".join(f"(= {extract(diff, 1, j)} #b1)" for j in range(8))
    pf = f"(not (xor {bits}))"
    return dict(sf=sf, of=of, zf=zf, cf=cf, af=af, pf=pf)


def decision(op, a, b, flags):
    lt = f"(distinct {flags['sf']} {flags['of']})"
    eq = flags["zf"]
    formulas = {"jl":lt, "jle":f"(or {lt} {eq})", "jg":f"(not (or {lt} {eq}))",
                "jge":f"(not {lt})", "cmovge":f"(not {lt})", "je":eq, "jne":f"(not {eq})"}
    direct = {"jl":"bvslt", "jle":"bvsle", "jg":"bvsgt", "jge":"bvsge",
              "cmovge":"bvsge", "je":"=", "jne":"distinct"}
    return formulas[op], f"({direct[op]} {a} {b})"


def obligations(solver, width, offset, memory_first, constant, op):
    require((width, offset) in ((8, 0), (8, 16), (32, 0), (64, 0)), "unaligned reading")
    rhs = extract("k", width) if constant is None else f"(_ bv{constant} {width})"
    def state(name):
        a, b = extract(name, width, offset), rhs
        if not memory_first:
            a, b = b, a
        flags = cmp_flags(a, b, width)
        taken, direct = decision(op, a, b, flags)
        return flags, taken, direct
    first, left, spec = state("x")
    second, right, _ = state("y")
    require(solver.result(f"(distinct {left} {spec})") == "unsat", "condition encoding")
    changed = f"(distinct {left} {right})"
    residue = "(or "+" ".join(f"(distinct {first[f]} {second[f]})" for f in first)+")"
    out = {}
    for key, guard in MASKS.items():
        branch = solver.result(f"(and {guard} {changed})")
        status = "decision" if branch == "sat" else "equal"
        if branch == "unsat" and solver.result(f"(and {guard} {residue})") == "sat":
            status = "flags"
        out[key] = status
    if width == 64 and constant is None and op == "je":
        aligned = "(and (= ((_ extract 1 0) k) #b00) (distinct low #x0))"
        require(solver.result(f"(and {MASKS['any']} {aligned} {changed})") == "unsat",
                "aligned comparator")
        out["aligned"] = "no equality if k is 4-aligned and the low two bits are nonzero"
    if constant is None and op in ("cmovge", "jge"):
        require(memory_first, "comparison direction")
        x, y = extract("x", width), extract("y", width)
        between = f"""(or (and (bvslt {x} {rhs}) (bvsle {rhs} {y}))
                          (and (bvslt {y} {rhs}) (bvsle {rhs} {x})))"""
        require(solver.result(f"(distinct {between} {changed})") == "unsat", "threshold interval")
        out["interval"] = "signed min(x,y) < k <= max(x,y)"
    # Distinct middle bits exclude both a threshold crossing and a
    # difference in the borrow entering the sign bit. A different sign
    # alone excludes equality but does not establish the latter.
    if constant is None:
        require(width in (32, 64), "threshold width")
        for guard, lo in (("clear", 3), ("script", 9)):
            middle = f"(distinct {extract('x',width-1-lo,lo)} {extract('k',width-1-lo,lo)})"
            excluded = f"(and {MASKS[guard]} {middle})"
            require(solver.result(f"(and {excluded} (distinct x y))") == "sat",
                    "empty threshold range")
            require(solver.result(f"(and {excluded} {changed})") == "unsat",
                    "unexpected threshold change")
            arithmetic = " ".join(f"(distinct {first[f]} {second[f]})" for f in ("of","sf","zf","cf"))
            require(solver.result(f"(and {excluded} (or {arithmetic}))") == "unsat",
                    "sign or carry change")
            tail = solver.result(f"(and {excluded} {residue})")
            require(tail == ("sat" if guard == "clear" else "unsat"), "residual flags")
            out[guard+"_outside"] = "flags" if tail == "sat" else "equal"
            # Any threshold below 2^29 has a different bit 29 from x.
            require(solver.result(f"(and {MASKS[guard]} (bvult {rhs} (_ bv536870912 {width})) "
                                  f"(not {middle}))") == "unsat", "small unsigned threshold")
        sign_only = f"(= (bvxor {extract('x',width)} {rhs}) (_ bv{1 << (width-1)} {width}))"
        require(solver.result(f"(and {MASKS['script']} {sign_only} (not {changed}) {residue})")
                == "sat", "missing sign-only control")
        out["sign_only"] = "same decision can leave different flags"
    return out


def consumers(data, pc):
    i = fc.code_at(data, pc)
    after = pc+i.size
    while True:
        use = fc.code_at(data, after)
        if use.mnemonic not in ("mov", "lea"):
            break
        after += use.size
    op = use.mnemonic
    require(op in ("jg", "jl", "jle", "je", "jne", "cmovge", "jge"), "unexpected flag user")
    edges = [after+use.size]
    if op.startswith("j"):
        require(use.operands[0].type == X86_OP_IMM, "indirect jcc")
        edges.append(use.operands[0].imm)
    live, dead = {}, {}
    for start in edges:
        try:
            dead[hex(start)] = fc.insensitive(data, start, {"flags"})
        except ValueError as e:
            require(e.args[0] == "opaque call", "unclassified flag use", e.args)
            live[hex(start)] = e.args[1]
    return dict(use=hex(after), operation=op, kills=dead, opaque=live)


def verify(stock, product):
    folder = Path(__file__).resolve().parents[1]/("evidence" if __package__ else "results")
    record = json.loads((folder/"fixed-access.json").read_text())
    require([hashlib.sha256(d).hexdigest() for d in (stock, product)] == record["images"],
            "comparison inputs")
    solver = Solver()
    cases, sites = {}, {}
    try:
        for guard in MASKS.values():
            require(solver.result(f"(and {guard} (distinct x y))") == "sat", "vacuous premise")
        for at in record["details"]:
            pc = int(at, 16)
            raw, alt = fc.code_at(stock, pc), fc.code_at(product, pc)
            require(raw.bytes == alt.bytes, "different fixed code", at)
            if raw.mnemonic != "cmp":
                continue
            path = consumers(stock, pc)
            require(path == consumers(product, pc), "different flag paths", at)
            mem, other = raw.operands
            first = mem.type == X86_OP_MEM
            if not first:
                mem, other = other, mem
            require(mem.type == X86_OP_MEM and other.type in (X86_OP_IMM, X86_OP_REG) and
                    fa.possible_bias(mem.mem.disp, mem.size, 8) == [0], "wrong overlap", at)
            const = other.imm if other.type == X86_OP_IMM else None
            key = mem.size*8, (mem.mem.disp%176-168)*8, first, const, path["operation"]
            if key not in cases:
                cases[key] = obligations(solver, *key)
            outcome = cases[key]
            local = {name: ("decision" if outcome[name] == "decision" else
                     "opaque" if path["opaque"] and outcome[name] == "flags" else "same")
                     for name in MASKS}
            for guard in ("clear", "script"):
                key_out = guard+"_outside"
                extra = outcome.get(key_out, outcome[guard])
                require(extra != "decision", "unresolved predicate after threshold restriction")
                local[key_out] = "opaque" if path["opaque"] and extra == "flags" else "same"
            sites[at] = dict(**path, comparison=raw.op_str, differences=outcome, local=local)
    finally:
        solver.close()
    require(len(sites) == 16 and sum(bool(v["opaque"]) for v in sites.values()) == 3,
            "fixed comparison coverage")
    summary = {name:dict(Counter(v["local"][name] for v in sites.values())) for name in (*MASKS, "clear_outside", "script_outside")}
    return dict(images=record["images"], guards=MASKS, definitions=COMMON.strip().splitlines(),
                outside="For register thresholds only, k differs from x in bits lo through W-2 "
                        "inclusive. lo is 3 for clear and 9 for script. W is the operand width.",
                formulas=len(cases), summary=summary,
                sites=sites, scope="Paired normal-flow comparison only. Bases are 8-aligned, "
                "addresses stable and inputs equal outside the declared bits, including the high "
                "32 bits of a qword and any comparator register. A changed decision or live flag "
                "is a local possibility. Alias, data, timing and visible consequences remain open.")


if __name__ == "__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])), indent=2))
