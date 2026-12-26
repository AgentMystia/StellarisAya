"""Finite-width proof obligations for the local search and append algorithms.

These are mathematical models, not a general x86 verifier. blocks.py and
shadow.py check the actual instructions against the original independently.
Uses Debian's existing solver runtime without installing a Python package.
"""

import ctypes as ct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from year_proofs import run

lib = ct.CDLL("libz3.so.4")


def z3(name, result, *args):
    f = getattr(lib, "Z3_" + name)
    f.argtypes = args
    f.restype = result
    return f


ptr = ct.c_void_p
cfg = z3("mk_config", ptr)()
ctx = z3("mk_context", ptr, ptr)(cfg)
z3("del_config", None, ptr)(cfg)
solve = z3("eval_smtlib2_string", ct.c_char_p, ptr, ct.c_char_p)


def check(name, formula, result="unsat", logic="QF_BV"):
    text = f"(reset) (set-logic {logic}) (set-option :timeout 10000) " + formula + " (check-sat)"
    actual = solve(ctx, text.encode()).decode().strip()
    if actual != result:
        raise RuntimeError((name, actual))
    print(name, actual)


def var(n, w):
    return f"(declare-const {n} (_ BitVec {w}))\n"


def bv(i, w):
    return f"(_ bv{i} {w})"


def join(f, terms):
    left, *rest = terms
    for right in rest:
        left = f"({f} {left} {right})"
    return left


def lanes(size, count, broken=False):
    # PCMPEQ produces all ones or all zeros in each lane. POR merges
    # corresponding lane masks. PMOVMSKB then tests the top bit of each byte.
    w = 128 // size
    decl = var("key", size) + "".join(var(f"a{i}", size) for i in range(count))
    matches = [f"(= a{i} key)" for i in range(count)]
    groups = []
    for first in range(0, count, w):
        lanes = [
            f"(ite {m} {bv((1 << size) - 1, size)} {bv(0, size)})"
            for m in matches[first : first + w]
        ]
        groups.append(join("concat", lanes))
    if broken:
        groups.pop()
    packed = join("bvor", groups)
    mask = join("concat", [f"((_ extract {i} {i}) packed)" for i in range(7, 128, 8)])
    return (
        decl
        + f"(define-fun packed () (_ BitVec 128) {packed})(assert (distinct (= {mask} #x0000) (not (or {' '.join(matches)}))))"
    )


for w, k in ((16, 8), (32, 8), (32, 16)):
    check(f"skip iff all {k}x{w} keys differ", lanes(w, k))
    unit = 1 if w == 16 else 4
    block = k * unit
    # n is a positive signed 32-bit element count. off and limit are the
    # original 64-bit offsets. Thus neither the lookahead nor pointer index
    # arithmetic can wrap for a valid array in the calling contract.
    check(
        f"bounded advance {k}x{w}",
        var("n", 32)
        + var("off", 64)
        + f"""
    (define-fun end () (_ BitVec 64) (bvmul ((_ zero_extend 32) n) {bv(unit, 64)}))
    (define-fun next () (_ BitVec 64) (bvadd off {bv(block, 64)}))
    (assert (bvsgt n #x00000000))
    (assert (bvule off end))
    (assert (bvule next end))
    (assert (or (bvule next off) (bvuge (bvsub next (_ bv1 64)) end)
                (bvult (bvadd next {bv(block, 64)}) next)))""",
    )
check("negative control: dropped group", lanes(32, 8, True), "sat")
check(
    "saturated length-difference equals zero iff lengths match",
    var("x", 64)
    + var("y", 64)
    + """
(define-fun d () (_ BitVec 64) (bvsub x y))
(define-fun a () (_ BitVec 64) (ite (bvslt d #xffffffff80000001) #xffffffff80000000 d))
(define-fun b () (_ BitVec 64) (ite (bvsge a #x000000007fffffff) #x000000007fffffff a))
(assert (distinct (= ((_ extract 31 0) b) #x00000000) (= x y)))""",
)
check(
    "word comparison iff eight bytes equal",
    var("a", 64)
    + var("b", 64)
    + "(assert (distinct (= a b) (and "
    + " ".join(
        f"(= ((_ extract {i + 7} {i}) a) ((_ extract {i + 7} {i}) b))" for i in range(0, 64, 8)
    )
    + ")))",
)
check(
    "pointer prefilter has no false negatives",
    var("member", 64)
    + "".join(var(f"p{i}", 64) for i in range(8))
    + "(assert (or "
    + " ".join(f"(= p{i} member)" for i in range(8))
    + "))"
    + "(assert (not (or "
    + " ".join(f"(= ((_ extract 31 0) p{i}) ((_ extract 31 0) member))" for i in range(8))
    + ")))",
)
check(
    "address probe is in range and both successor ranges shrink",
    var("lo", 64)
    + var("hi", 64)
    + var("count", 32)
    + """
      (define-fun end () (_ BitVec 64) ((_ zero_extend 32) count))
      (define-fun mid () (_ BitVec 64) (bvlshr (bvadd lo hi) (_ bv1 64)))
      (define-fun right () (_ BitVec 64) (bvadd mid (_ bv1 64)))
      (assert (and (bvult lo hi) (bvule hi end)))
      (assert (or (bvult mid lo) (bvuge mid hi) (bvugt right hi)
                  (bvuge (bvsub mid lo) (bvsub hi lo))
                  (bvuge (bvsub hi right) (bvsub hi lo))))""",
)
# A successful result requires that the first registry name match is a valid
# object and is in the applied list. In the single-entry case that fixes its
# identity and length, even if other table records have duplicate names.
check(
    "sole applied pointer can only match its own name length",
    var("member", 64)
    + var("first", 64)
    + var("key_len", 64)
    + var("first_len", 64)
    + var("member_len", 64)
    + """
      (declare-const valid Bool)(declare-const registered Bool)
      (assert (=> (= first member) (and registered (= first_len member_len))))
      (assert (and valid (distinct first (_ bv0 64)) (= first member) (= first_len key_len)))
      (assert (or (= member (_ bv0 64)) (not registered) (distinct member_len key_len)))""",
)
check(
    "movhlps and movd extract the signed key at +8",
    var("record", 128)
    + var("prior", 128)
    + """
(define-fun xmm1 () (_ BitVec 128) (concat ((_ extract 127 64) prior) ((_ extract 127 64) record)))
(assert (distinct ((_ sign_extend 32) ((_ extract 31 0) xmm1))
                  ((_ sign_extend 32) ((_ extract 95 64) record))))""",
)
for logwidth in (2, 4):
    check(
        f"non-growing end insertion with stride {1 << logwidth}",
        var("n", 32)
        + var("cap", 32)
        + var("p", 64)
        + f"""
    (assert (and (bvsge n #x00000000) (bvsgt cap n)))
    (define-fun offset () (_ BitVec 64) (bvshl ((_ zero_extend 32) n) {bv(logwidth, 64)}))
    (define-fun orig () (_ BitVec 64) (bvmul ((_ sign_extend 32) n) {bv(1 << logwidth, 64)}))
    (define-fun after () (_ BitVec 32) (bvadd n (_ bv1 32)))
    (assert (or (= n cap) (bvsgt after cap) (bvsle after n)
      (distinct (bvadd p offset) (bvadd p orig))
      (distinct offset (bvsub (bvmul ((_ sign_extend 32) after) {bv(1 << logwidth, 64)}) {bv(1 << logwidth, 64)}))))""",
    )
run(check, var, bv, join)
z3("del_context", None, ptr)(ctx)
