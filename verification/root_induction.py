"""Couple the coordinate loops at their last iteration, not at their seeds."""


def run(check,var):
    # BSR on a positive signed input returns k with n >> k == 1.  Shift
    # instructions use six bits of CL.  Prove the count is already in
    # range and the *unbounded* power of two is strictly above sqrt(n).
    # q < power implies n < power**2, without squaring 2**32 in 64 bits.
    start = var("n",64)+var("k",64)+"""
        (assert (bvuge n (_ bv2 64)))
        (assert (bvsgt n (_ bv0 64)))
        (assert (= (bvlshr n k) (_ bv1 64)))
        (define-fun s () (_ BitVec 64)
            ((_ zero_extend 32) (bvadd (bvlshr ((_ extract 31 0) k) (_ bv1 32)) (_ bv1 32))))
        (define-fun power () (_ BitVec 64) (bvshl (_ bv1 64) s))
        (define-fun q () (_ BitVec 64) (bvlshr n s))
    """
    check("coordinate seed: legal shift and strict upper bound",start+"""
        (assert (or (bvult s (_ bv1 64)) (bvugt s (_ bv32 64))
            (bvult power (_ bv2 64)) (bvugt power (_ bv4294967296 64))
            (bvuge q power) (bvult (bvadd power q) power)
            (bvslt (bvadd power q) (_ bv2 64))))""")
    check("coordinate loop: both DIV operands fit exactly on the short path",
          var("n",64)+var("y",64)+"""
        (assert (= (bvlshr (bvor n y) (_ bv32 64)) (_ bv0 64)))
        (assert (or (distinct n ((_ zero_extend 32) ((_ extract 31 0) n)))
                    (distinct y ((_ zero_extend 32) ((_ extract 31 0) y)))))""")
    check("coordinate loop: native signed rounding is positive floor division",
          var("sum",64)+"""
        (assert (bvsgt sum (_ bv0 64)))
        (assert (distinct (bvashr (bvadd sum (bvlshr sum (_ bv63 64))) (_ bv1 64))
                          (bvlshr sum (_ bv1 64))))""")

    # Divisions are characterized by their quotient inequalities.  An
    # arbitrary integer r satisfying these bounds is floor(sqrt(n)).
    domain = """
        (declare-const n Int) (declare-const r Int) (declare-const y Int)
        (assert (and (<= 2 n) (< n 9223372036854775808) (<= 1 r)
                     (<= (* r r) n) (< n (* (+ r 1) (+ r 1)))))
    """
    step = domain+"""
        (declare-const q Int) (declare-const next Int)
        (assert (and (<= r y) (<= y 4611686018427387903)
                     (<= (* y q) n) (< n (* y (+ q 1)))
                     (<= (* 2 next) (+ y q)) (< (+ y q) (* 2 (+ next 1)))))
    """

    def integer(label,base,claim,result="unsat"):
        check("coordinate "+label,base+"(assert "+claim+")",result,logic="QF_NIA")

    integer("original seed lies in the invariant",domain,"""(and
        (<= (* 2 y) n) (< n (* 2 (+ y 1)))
        (or (< y r) (> y 4611686018427387903)))""")
    integer("shift quotient bounds imply an upper seed",domain,"""(and
        (<= 2 y) (<= y 4294967296) (< n (* y y)) (< y r))""")
    integer("no DIV, IDIV or ADD overflow in either loop",step,"""(or
        (<= y 0) (< q 0) (> q 4294967295) (<= (+ y q) 0)
        (>= (+ y q) 9223372036854775808))""")
    integer("induction: successor cannot undershoot the integer root",
            step,"(< next r)")
    integer("strict descent above the root and identical exit at the root",
            step,"(distinct (>= next y) (= y r))")
    # Vacuity controls at the lower endpoint, at a 32-bit quotient
    # boundary and at the largest legal input.
    integer("control: n=2 starts at the answer",step,"(and (= n 2) (= y 1))","sat")
    integer("control: largest positive input enters the wide path",step,
            "(and (= n 9223372036854775807) (= y 4611686018427387903))","sat")
    integer("negative control: strict JG would repeat a fixed point",step,
            "(and (= n 4294967296) (= y r) (= next y))","sat")
