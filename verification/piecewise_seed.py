"""Integer certificates for the three seed choices, independent of their ELFs."""
from math import isqrt

from patcher.piecewise import MODES
from . import fixed_predicates, mutation_refinement_roots as roots
from .root_flow import require


HIGH = 1 << 32
COEFFICIENT = 175921861
SCALE = 1 << 45


def seed(n, mode):
    """Tiny inputs 0 and 1 bypass the seed and all division instructions."""
    require(0 <= n < roots.WORD and mode in MODES, "input or variant")
    if n < 2:
        return n
    if n >= roots.SIGN:
        return n >> 1
    if n < 32:
        return (728+n*(99-n)) >> 9
    if n >> 32 == 2:
        return (n*COEFFICIENT >> 45)+50000
    k = n.bit_length()-1
    if mode == "near":
        c = (k+1)//2
        return ((n >> c)+(1 << c))//2
    if 0 < n >> 32 < 8:
        return (n >> 18)+65536
    h = k//2
    return (n >> (h+2)) | (1 << h)


def line(p):
    """The real upper estimate n*m/d+c, rounded down after addition."""
    require(p >= 2 and not p % 2, "even support")
    return 1, 2*p, p//2


def numerator(f, n):
    m, d, c = f
    return m*n+c*d


def below(first, second, n):
    return numerator(first, n)*second[1] <= numerator(second, n)*first[1]


def ranges(mode):
    """Partition by BSR and split [2^33,2^34) at 3*2^32.

    For r=floor(sqrt(n)), (r-p)^2 >= 0 and n>=r^2 imply
    n/(2p)+p/2 >= r for every positive support p. The rounded-up
    multiplier in the middle band only increases that lower bound.
    Differences of the real estimates are linear on each interval.
    """
    for n in range(2, 32):
        r = isqrt(n)
        p = 1 << ((n.bit_length()-1)//2+1)
        require(seed(n, mode) == r <= min(n//2, n//4+1, (p+n//p)//2),
                "small integer polynomial", n)
        if n < 8:
            divisor, total = (n+4)//4, (3*n+24)//8
            require((divisor, total, total//2) == roots.terminal(n) and total//2 >= divisor,
                    "direct small terminal state", n)
    boundaries = sorted({1 << k for k in range(5, 64)} | {3*HIGH})
    count = 0
    for lo, stop in zip(boundaries, boundaries[1:]):
        hi = stop-1
        k = lo.bit_length()-1
        h = k//2
        require(hi.bit_length() == lo.bit_length() and 0 <= h <= 31, "BSR range")
        old = line(1 << (h+1))
        linear = line(2 if lo < 1 << 18 else 1 << 17)
        if lo == 2*HIGH:
            require(stop == 3*HIGH and COEFFICIENT*hi < roots.SIGN, "multiply range")
            p = 100000
            chosen = COEFFICIENT, SCALE, 50000
        elif mode == "near":
            c = (k+1)//2
            p = 1 << c
            require(c <= 31 and (hi >> c)+p < (1 << 33), "power or 64-bit sum", k)
            chosen = line(p)
        elif 0 < lo >> 32 < 8:
            require(hi < 8*HIGH, "linear band")
            p = 1 << 17
            chosen = line(p)
        else:
            # In the short implementation BTS EDX,EAX sets a previously
            # clear bit. EDX still contains the entire shifted quotient.
            p = 1 << (h+1)
            require(h+2 <= 33 and hi >> (h+2) < (1 << h), "bit-set bound", k)
            chosen = line(p)
        m, d, add = chosen
        require(2*p*m >= d and 2*add >= p and d > 0, "lower bound", k)
        for n in (lo, hi):
            require(seed(n, mode) == numerator(chosen, n)//d < HIGH,
                    "exact machine seed", mode, n)
            require(below(chosen, old, n) and below(chosen, linear, n)
                    and below(chosen, (1, 2, 0), n), "larger initial estimate", mode, n)
        count += 1
    return count


def proof():
    """The native signed fallback is unchanged. Bound every unsigned DIV."""
    solver = fixed_predicates.Solver()
    obligations = {}

    def check(name, model, counterexample, logic="QF_BV", expected="unsat"):
        text = f"(reset)(set-option :timeout 5000)(set-logic {logic}){model}"
        text += f"(assert {counterexample})(check-sat)"
        answer = solver.run(solver.ctx, text.encode()).decode().strip()
        require(answer == expected, name, answer)
        obligations[name] = answer

    try:
        model = """
          (declare-const n (_ BitVec 64))
          (define-fun a () (_ BitVec 32) ((_ extract 31 0) n))
          (define-fun h () (_ BitVec 32) ((_ extract 63 32) n))
          (define-fun tiny () (_ BitVec 32)
            (bvlshr (bvsub (_ bv728 32) (bvmul (bvsub a (_ bv99 32)) a)) (_ bv9 32)))"""
        check("classifier", model, """
          (or (distinct (= h (_ bv0 32)) (bvult n (_ bv4294967296 64)))
              (distinct (bvslt h (_ bv0 32)) (bvslt n (_ bv0 64)))
              (distinct (= h (_ bv2 32))
                (and (bvuge n (_ bv8589934592 64)) (bvult n (_ bv12884901888 64))))
              (distinct (and (distinct h (_ bv0 32)) (bvult h (_ bv8 32)))
                (and (bvuge n (_ bv4294967296 64)) (bvult n (_ bv34359738368 64)))))""")
        check("JL then JAE on one CMP", model, """
          (or (distinct (and (bvslt n (_ bv32 64)) (bvuge n (_ bv32 64)))
                        (bvslt n (_ bv0 64)))
              (distinct (and (bvslt n (_ bv32 64)) (bvult n (_ bv32 64)))
                        (bvult n (_ bv32 64))))""")
        check("full dividend", model, "(distinct (concat h a) n)")
        check("discard high word", model,
              "(and (= h (_ bv2 32)) (distinct ((_ zero_extend 32) a) n))", expected="sat")
        check("tiny arithmetic", model, """
          (and (bvuge n (_ bv2 64)) (bvult n (_ bv32 64))
            (distinct ((_ zero_extend 32) tiny)
              (bvlshr (bvadd (_ bv728 64) (bvmul n (bvsub (_ bv99 64) n))) (_ bv9 64))))""")
        division = """
          (declare-const r Int) (declare-const t Int) (declare-const y Int)
          (declare-const q Int) (declare-const z Int)
          (define-fun n () Int (+ (* r r) t))
          (assert (and (<= 1 r 3037000499) (<= 0 t (* 2 r)) (<= 2 n 9223372036854775807)
                       (<= r y 4294967295) (<= (* y q) n) (< n (* y (+ q 1)))
                       (<= (* 2 z) (+ y q)) (< (+ y q) (* 2 (+ z 1)))))"""
        check("DIV ESI quotient and divisor", division, """
          (or (<= y 0) (< q 0) (> q (+ r 2)) (>= q 4294967296)
              (>= n (* 4294967296 y)))""", "QF_NIA")
        check("sum and next divisor", division, """
          (or (<= (+ y q) 0) (>= (+ y q) 8589934592)
                (< z 1) (>= z 4294967296))""", "QF_NIA")
        check("32-bit sum is insufficient", division, """
          (and (= n 4611686018427387904) (= y r) (>= (+ y q) 4294967296))""",
              "QF_NIA", "sat")
    finally:
        solver.close()
    return dict(intervals={name: ranges(name) for name in MODES}, tiny=30, direct=6, solver=obligations,
                descent=roots.induction(), positive_limit=roots.bounds()["positive_shifted"])
