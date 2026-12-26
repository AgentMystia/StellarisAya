"""Integer model of the ordinary hidden-event weighted-choice transition.

Words and accumulated totals wrap at the declared machine widths. Never
convert to floating point, round a negative division down, or distribute
division over sums of contributions.
"""
from dataclasses import dataclass

SCALE = 100000
MAX = (1<<63)-1
MIN = -(1<<63)
LIMIT = MAX//SCALE
LARGE = 10**10


def signed(value,width):
    half = 1<<(width-1)
    return (value+half)%(2*half)-half


def trunc(n,d):
    if d<=0:
        raise ValueError("nonpositive divisor")
    return n//d if n>=0 else -((-n)//d)


def contribution(weight,divisor):
    """Return pre-scaled quotient, signed low contribution, and dispatch case."""
    if not MIN<=weight<=MAX or not 0<divisor<=MAX//100:
        raise ValueError("out of range")
    if -LIMIT<=weight<=LIMIT:
        value = trunc(weight*SCALE,divisor)
        mode = "direct"
    elif divisor>=LARGE:
        value = trunc(weight,divisor//SCALE)
        mode = "reduced divisor"
    else:
        whole = trunc(weight,SCALE)*SCALE
        first = trunc(whole,divisor)
        remainder = whole-first*divisor
        value = signed(first*SCALE + trunc(remainder*SCALE,divisor)
                       + trunc((weight-whole)*SCALE,divisor),64)
        mode = "split numerator"
    return value,signed(trunc(value,SCALE),32),mode


@dataclass(frozen=True)
class Result:
    total: int
    divisor: int|None
    drawn: bool
    selected: int|None     # None transfers to the independent retry handler
    visits: tuple


def choose(weights,eligible,draw,*,second=None):
    """Transition up to the chosen option or transfer to retry.

    'second' supplies each weight getter's second result when it can change.
    Only visited options are read by the underlying game. The inputs here
    are abstract values at those calls, not permission to call ahead.
    """
    if second is None:
        second = weights
    if not (len(weights)==len(eligible)==len(second)<1<<31 and
            all(MIN<=x<=MAX for seq in (weights,second) for x in seq) and
            all(e in (0,1) for e in eligible) and 0<=draw<1<<31):
        raise ValueError("invalid option input")
    total = signed(sum(w for w,e in zip(weights,eligible) if e),64)
    if total<=0:
        return Result(total,None,False,None,())
    divisor = total//100
    visits = []
    cumulative = 0
    for i,(weight,take) in enumerate(zip(second,eligible)):
        if not take:
            continue
        # A positive total below 100 has already consumed a global draw.
        # Call the first eligible getter once more before selecting it.
        if divisor==0:
            return Result(total,0,True,i,((i,weight,None,None,None,"tiny"),))
        q,part,mode = contribution(weight,divisor)
        cumulative = signed(cumulative+part,32)
        visits.append((i,weight,q,part,cumulative,mode))
        if draw%100<=cumulative:
            return Result(total,divisor,True,i,tuple(visits))
    return Result(total,divisor,True,None,tuple(visits))


def require(condition,*detail):
    if not condition:
        raise ValueError(*detail)


def reciprocals():
    """For nonzero |x|<=2**(w-1), x*m/2**p is less than one unit in the
    numerator away from x/d. For x<0 the strict excess ensures that the
    floor plus one gives the quotient toward zero, even at exact multiples.
    """
    rows = {}
    for name,d,width,p,m in (
            ("word",100,32,37,0x51eb851f),
            ("percent",100,64,70,0xa3d70a3d70a3d70b),
            ("fixed",SCALE,64,78,0x29f16b11c6d1e109),
            ("split",100*SCALE,64,87,0xd6bf94d5e57a42bd)):
        excess = m*d-(1<<p)
        require(0<excess and excess*(1<<(width-1))<1<<p,"bad reciprocal",name)
        # Negative signed 64-bit multipliers have their input added back
        # to the high half before the final arithmetic shift.
        if width==64:
            high = signed(m,64)
            require(high+(1<<64 if name in ("percent","split") else 0)==m,
                    "missing signed correction")
            require((1<<63)*m < 1<<127,"corrected high half")
        else:
            require(m*(1<<31)<1<<63,"word product overflow")
        rows[name] = dict(divisor=d,width=width,power=p,multiplier=hex(m),excess=excess)
    return rows


def bounds():
    if __package__:
        from .fixed_predicates import Solver
    else:
        from fixed_predicates import Solver

    solver = Solver()
    results = {}
    def prove(key,expr,wanted="unsat"):
        script = f"(reset) (set-logic QF_LIA) {constraints} (assert {expr}) (check-sat)"
        answer = solver.run(solver.ctx,script.encode()).decode().strip()
        require(answer==wanted,"proof",key,answer)
        results[key] = answer
    try:
        constraints = f"""
        (declare-const w Int) (declare-const x Int) (declare-const total Int)
        (declare-const n Int) (declare-const i Int)
        (assert (and (<= (- {1<<63}) w) (<= w {MAX}) (<= 1 total) (<= total {MAX})
                     (<= 0 i) (< i n) (<= n 2147483647)))
        (define-fun fits ((z Int)) Bool (and (<= (- {1<<63}) z) (<= z {MAX})))
        (define-fun magnitude ((z Int)) Int (ite (< z 0) (- z) z))
        (define-fun divided ((z Int)) Int
            (ite (< z 0) (- (div (- z) 100000)) (div z 100000)))
        (define-fun small () Bool (<= (magnitude w) {LIMIT}))
        (define-fun d0 () Int (div total 100))
        (define-fun large_d () Bool (>= d0 10000000000))
        (define-fun block () Int (* 100000 (div total 100000)))
        (define-fun q () Int (div block 10000000))
        (define-fun r1 () Int (- total block))
        (define-fun r2 () Int (- block (* q 10000000)))
        (define-fun dd () Int (+ (* q 100000) (div r1 100) (div r2 100)))
        (define-fun d1 () Int (* 100000 (div d0 100000)))
        (define-fun piece () Int (- w (* 100000 (divided w))))
        """
        prove("signed_dispatch",f"(xor small (>= (mod (+ w {0xffffac1d29dc725c}) {1<<64}) "
                                f"{0xffff583a53b8e4b9}))")
        prove("direct_multiply","(xor small (fits (* w 100000)))")
        prove("split_total","(or (distinct dd d0) (< r1 0) (>= r1 100000) "
                            "(< r2 0) (>= r2 10000000) (not (fits block)))")
        prove("divisor_dispatch","(xor large_d (> (div d0 1024) 9765624))")
        prove("tiny","(xor (= d0 0) (< total 100))")
        prove("reduced_positive","(and large_d (or (< d1 10000000000) (> d1 d0) "
                                 "(>= (- d0 d1) 100000)))")
        prove("split_terms","(or (not (fits (- w piece))) (>= (magnitude piece) 100000) "
                            "(not (fits (* piece 100000))) "
                            "(and (not large_d) (< (magnitude x) d0) (not (fits (* x 100000)))))")
        prove("direct_reduction","(and (> d0 0) (not large_d) (<= 0 w) (<= w total) (not small))")
        prove("stable_prefix","(and (> d0 0) (>= total (* 200 (ite large_d d1 d0))))")
        prove("index_advance","(or (> (+ i 1) n) (> (* (+ i 1) 16) 9223372036854775807))")
        prove("logical_high_shift",f"(and (< w 0) (distinct (mod (div (+ {1<<64} w) 16384) "
                                   f"{1<<32}) (mod (div w 16384) {1<<32})))")
        prove("reachable_large",f"(and (= total {MAX}) (= w total) large_d (not small))","sat")
        prove("split_when_cancelling","(and (= total 100) (not small) (fits (- total w)))","sat")
        prove("wrong_threshold",f"(and (= w {LIMIT+1}) (not (fits (* w 100000))))","sat")
    finally:
        solver.close()
    return results
