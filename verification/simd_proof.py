"""Bit-vector induction for the three SSE2 loops decoded by search.serial_simd_body.

At a block boundary, i elements have missed. first is the first equal
index in a stable array, or n if there is none. The remaining elements
after first are unconstrained. Scalar fallback uses Loop.scalar verbatim.
"""
from .fixed_predicates import Solver, cmp_flags, extract
from .serial_vectors import bounds

SHAPES = {(2, 1, 2), (4, 1, 4), (4, 4, 1)}


def _u64(n):
    return f"(_ bv{n} 64)"


def _lanes(width, step):
    # MOVD + PSHUFLW (word only) + PSHUFD 0 repeats the low word
    # or dword of the key. PCMPEQ produces signed 0/-1. Both values
    # survive PACKSSDW without saturation, in low-then-high load order.
    bits = 8 * width
    code = [
        f"(declare-const key (_ BitVec {bits}))",
        f"(declare-const data (_ BitVec {8 * bits}))",
        f"(define-fun broadcast () (_ BitVec 128) ((_ repeat {128 // bits}) key))",
    ]
    signs = []
    for j in range(8):
        x = extract("data", bits, bits*j)
        y = extract("broadcast", bits, (bits*j) % 128)
        code += [
            f"(define-fun index{j} () (_ BitVec 64) (bvadd i {_u64(j)}))",
            # Only constrain scalar outcomes up to the first hit.
            f"(assert (=> (and full (bvule index{j} first)) "
            f"              (= (= {x} key) (= index{j} first))))",
            f"(define-fun eq{j} () (_ BitVec {bits}) "
            f"    (ite (= {x} {y}) (bvnot (_ bv0 {bits})) (_ bv0 {bits})))",
        ]
        signs.extend(extract(f"eq{j}", 1, b) for b in (7, 15))
    mask = "(concat " + " ".join(reversed(signs)) + ")"
    # BSF is used only after a nonzero TEST. PMOVMSKB clears bits 16..31.
    bsf = _u64(16)
    for j in reversed(range(16)):
        bsf = f"(ite (= {extract('mask',1,j)} #b1) {_u64(j)} {bsf})"
    delta = "(bvlshr bsf (_ bv1 64))" if step == 1 else "(bvmul bsf (_ bv2 64))"
    code += [
        f"(define-fun mask () (_ BitVec 16) {mask})",
        "(define-fun found () Bool (distinct mask #x0000))",
        f"(define-fun bsf () (_ BitVec 64) {bsf})",
        f"(define-fun matched () (_ BitVec 64) (bvadd off {delta}))",
    ]
    return "\n".join(code)


def _single_pass(width, step, scale):
    """Prove the transition from a missed probe to disjoint blocks.

    A lane represents its observed value, even if a later load of the
    same location would differ. Matching a stock history still requires
    a compatible observation for every lane through the first hit.
    """
    threshold = _u64(9 * step)
    stock = cmp_flags("key", "key", width * 8)
    restored = cmp_flags("matched", "matched", 64)
    later = cmp_flags("reloaded", "key", width * 8)

    def changed(flags):
        return "(or " + " ".join(f"(xor {stock[k]} {flags[k]})" for k in stock) + ")"

    return {
        "probe_threshold": f"""(xor (bvuge end {threshold})
                                     (bvule (bvadd stride block) end))""",
        "probe_progress": f"""(and (bvuge end {threshold}) (bvugt first {_u64(0)})
            (or (bvugt stride (bvmul first stride)) (bvugt stride limit)
                (distinct (bvmul stride {_u64(scale)}) {_u64(width)})))""",
        # Compare offsets. The independent wide_byte lemma proves that
        # adding base to all these bytes preserves order and page number.
        "disjoint_reads": f"""(and full (bvuge i {_u64(1)})
            (let ((start (bvmul off {_u64(scale)}))
                  (stop (bvmul advance {_u64(scale)})))
              (or (bvult start {_u64(width)}) (bvult (bvadd start byte) start)
                  (distinct stop (bvadd start {_u64(8 * width)}))
                  (bvuge (bvadd start byte) stop))))""",
        "equality_flags": f"(and full found {changed(restored)})",
        "without_extra_lane": f"(and (bvuge end block) (bvugt stride limit))",
        "without_captured_equality": f"(and full found {changed(later)})",
    }


def induction(width, step, scale, *, single_pass=False):
    """Prove safety, first hit, progress and exhaustion, then break premises."""
    assert (width, step, scale) in SHAPES
    # The stock predecessor zero-extends a positive signed 32-bit count.
    # Use the actual reduced cursor limit and the inclusive last byte.
    domain = f"""
    (reset) (set-logic QF_BV)
    (declare-const base (_ BitVec 64))
    (declare-const n (_ BitVec 64))
    (declare-const i (_ BitVec 64))
    (declare-const first (_ BitVec 64))
    (declare-const byte (_ BitVec 64))
    (assert (and (bvugt n {_u64(0)}) (bvule n {_u64(2147483647)})
                 (bvult i n) (bvule i first) (bvule first n)
                 (bvult byte {_u64(8*width)})))
    (define-fun stride () (_ BitVec 64) {_u64(step)})
    (define-fun end () (_ BitVec 64) (bvmul n stride))
    (define-fun off () (_ BitVec 64) (bvmul i stride))
    (define-fun block () (_ BitVec 64) {_u64(8*step)})
    (define-fun limit () (_ BitVec 64) (bvsub end block))
    (define-fun full () Bool (and (bvuge end block) (bvule off limit)))
    (define-fun next () (_ BitVec 64) (bvadd i {_u64(8)}))
    (define-fun advance () (_ BitVec 64) (bvadd off block))
    (define-fun length () (_ BitVec 64) (bvmul n {_u64(width)}))
    (define-fun last () (_ BitVec 64)
       (bvsub (bvadd base (bvmul end {_u64(scale)})) {_u64(1)}))
    (assert (bvuge last base))
    (define-fun page ((p (_ BitVec 64))) (_ BitVec 52) ((_ extract 63 12) p))
    (define-fun same () Bool (= (bvand (bvxor last base) #xfffffffffffff000) {_u64(0)}))
    (define-fun addr () (_ BitVec 64)
        (bvadd base (bvmul off {_u64(scale)}) byte))
    """
    # Address and cursor lemmas are independent of the data comparison.
    address = {
        "page_test": f"""(xor same (bvule (bvadd (bvand base {_u64(4095)}) length) {_u64(4096)}))""",
        "wide_byte": """(and same full (or (bvult addr base) (bvugt addr last)
                          (distinct (page addr) (page base))))""",
        "without_page_test": f"""(and full (= i {_u64(0)}) (bvugt first {_u64(0)})
                        (= (page base) (page (bvadd base {_u64(width-1)})))
                        (distinct (page addr) (page base)))""",
    }
    scan = {
        "first_hit": """(and full (xor found (bvult first next)))""",
        "hit_cursor": f"""(and full found (or (distinct matched (bvmul first stride))
                            (distinct (bvmul matched {_u64(scale)}) (bvmul first {_u64(width)}))
                            (distinct (bvadd limit block) end)))""",
        "miss_progress": """(and full (not found) (or (bvugt next first) (bvule next i)
                            (distinct advance (bvmul next stride))
                            (xor (= advance (bvadd limit block)) (= next n))))""",
        "without_index_conversion": """(and full found (distinct (bvadd off bsf)
                                                      (bvmul first stride)))""",
    }
    if single_pass:
        scan.update(_single_pass(width, step, scale))
    solver = Solver()
    results = {}
    try:
        reload = f"(declare-const reloaded (_ BitVec {width * 8}))" if single_pass else ""
        for prefix, claims in ((domain, address), (domain + _lanes(width, step) + reload, scan)):
            for name, expr in claims.items():
                query = f"{prefix}\n(assert {expr}) (check-sat)"
                status = solver.run(solver.ctx, query.encode()).decode().strip()
                assert status == ("sat" if name.startswith("without_") else "unsat"), (name, status)
                results[name] = status
    finally:
        solver.close()
    # Shared with the scalar decoder: initial JB, last valid block, JBE
    # after eight misses, monotone suffix and the missing-JB control.
    return bounds(width, step) | results
