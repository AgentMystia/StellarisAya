"""One observable memory step of the decoded scalar unroll.

At each cut the environment supplies a fresh common response map indexed
by byte address. The map can change arbitrarily between reads. A result
contains the loaded element and a fault bit. Internal arithmetic and
branches take no environment steps. No wall-clock or scheduler coupling
is inferred from this model.
"""
from .fixed_predicates import Solver


def induction(size, step, lanes=8):
    """Relate a stock element index to the candidate's register and lane."""
    if (size, step) not in {(2, 1), (4, 1), (4, 4)} or lanes not in (4, 8):
        raise ValueError((size, step, lanes))
    bits = 8 * size
    model = f"""
    (reset) (set-logic QF_AUFBV)
    (define-sort U () (_ BitVec 64))
    (define-sort Response () (_ BitVec {bits+1}))
    (declare-const memory (Array U Response))
    (declare-const base U)
    (declare-const n U)
    (declare-const i U)
    (declare-const off U)
    (declare-const lane U)
    (declare-const group Bool)
    (declare-const key (_ BitVec {bits}))
    (define-fun zero () U (_ bv0 64))
    (define-fun one () U (_ bv1 64))
    (define-fun stride () U (_ bv{step} 64))
    (define-fun width () U (_ bv{size} 64))
    (define-fun scale () U (_ bv{size//step} 64))
    (define-fun block () U (_ bv{lanes*step} 64))
    (define-fun end () U (bvmul n stride))
    (define-fun last () U (bvsub end block))
    (assert (and (bvugt n zero) (bvule n (_ bv2147483647 64))))
    (define-fun related ((k U) (p U) (j U) (g Bool)) Bool
        (and (bvult k n)
             (= (bvmul k stride) (bvadd p (bvmul j stride)))
             (ite g (and (bvuge end block) (bvule p last) (bvult j (_ bv{lanes} 64)))
                    (and (= j zero) (bvult (bvsub end p) block)))))
    (define-fun inv () Bool (related i off lane group))
    (define-fun a () U (bvadd base (bvmul i width)))
    (define-fun b () U (bvadd base (bvmul off scale) (bvmul lane width)))
    (define-fun fault ((x U)) Bool (= ((_ extract {bits} {bits}) (select memory x)) #b1))
    (define-fun hit ((x U)) Bool (= ((_ extract {bits-1} 0) (select memory x)) key))
    (define-fun cursor () U (bvadd off (bvmul lane stride)))
    (define-fun limit () U (ite group last end))
    (define-fun restored () U (ite group (bvadd limit block) limit))
    (define-fun next () U (bvadd i one))
    (define-fun inside () Bool (and group (bvult lane (_ bv{lanes-1} 64))))
    (define-fun off2 () U (ite inside off (bvadd off (ite group block stride))))
    (define-fun lane2 () U (ite inside (bvadd lane one) zero))
    (define-fun group2 () Bool (or inside (and group (bvule off2 limit))))
    (define-fun done () Bool (and (not group2) (= off2 restored)))
    """
    # Claims describe the negation of each simulation obligation. A miss
    # can be chosen at every address, so the advance proof is unconditional.
    claims = dict(
        entry="(not (related zero zero zero (bvuge end block)))",
        read="(distinct a b)",
        response="(or (xor (fault a) (fault b)) (xor (hit a) (hit b)))",
        hit_exit="(or (distinct cursor (bvmul i stride)) (distinct restored end))",
        exhaustion="(xor (= next n) done)",
        miss_exit="(and done (or (distinct off2 end) (distinct restored end)))",
        advance="(and (not done) (not (related next off2 lane2 group2)))",
        termination="(bvuge (bvsub n next) (bvsub n i))",
        without_lane="(and group (xor (hit a) (hit (bvadd base (bvmul off scale)))))",
        without_last_block="(and group (not inside) (= off2 last) (distinct next n))",
        without_tail="(and group (not group2) (not done))",
    )
    solver = Solver()
    result = {}
    try:
        for name, claim in claims.items():
            premise = "" if name == "entry" else "(assert inv)"
            script = f"{model} {premise} (assert {claim}) (check-sat)"
            answer = solver.run(solver.ctx, script.encode()).decode().strip()
            expected = "sat" if name.startswith("without_") else "unsat"
            if answer != expected:
                raise AssertionError((size, step, name, answer))
            result[name] = answer
    finally:
        solver.close()
    return result


def verify(loops):
    """Use only shapes and site membership decoded from the linked image."""
    shapes = {}
    for name, loop in loops.items():
        if not loop.simd:
            shape = (loop.size, loop.step) if loop.lanes == 8 else (loop.size, loop.step, loop.lanes)
            shapes.setdefault(shape, []).append(name)
    return {"/".join(map(str, shape)): dict(sites=sorted(names), obligations=induction(*shape))
            for shape, names in sorted(shapes.items())}
