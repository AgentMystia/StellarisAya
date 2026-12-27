"""Inductive row relation for the two live short-key paths on x86-64."""
from . import fixed_predicates,length_refinement,name_exact
from .root_flow import require


FORMULAS="""
(reset)
(set-logic QF_BV)
(declare-const count (_ BitVec 64))
(declare-const i (_ BitVec 64))
(declare-const key (_ BitVec 64))
(declare-const row (_ BitVec 64))
(declare-const sp (_ BitVec 64))
(declare-const table (_ BitVec 64))
(declare-const mask (_ BitVec 32))
(declare-const reread_a (_ BitVec 8))
(declare-const reread_b (_ BitVec 8))
(define-fun zero () (_ BitVec 64) (_ bv0 64))
(define-fun one () (_ BitVec 64) (_ bv1 64))
(define-fun nonempty () Bool (and (bvugt count zero) (bvule count (_ bv2147483647 64)) (bvult i count)))
(define-fun n () (_ BitVec 64) (ite (bvugt row key) key row))
(define-fun d () (_ BitVec 64) (bvsub row key))
(define-fun new_index () (_ BitVec 64) (bvadd i one))
(define-fun end () Bool (= new_index count))
(define-fun caller_sp () (_ BitVec 64) (bvadd sp (_ bv8 64)))
(define-fun same () Bool (= mask #x00000000))
(define-fun reread_val () (_ BitVec 32)
 (bvsub ((_ zero_extend 24) reread_a) ((_ zero_extend 24) reread_b)))
(define-fun stock_ret () (_ BitVec 32) (ite same #x00000000 reread_val))
(define-fun returns_equal () Bool (or same (= reread_a reread_b)))
(define-fun table_entry ((j (_ BitVec 64))) (_ BitVec 64)
  (bvadd table (bvmul j (_ bv8 64))))
(assert nonempty)
(assert (bvugt key zero))
(assert (bvule key (_ bv32 64)))
"""


def proof():
    questions={
        "every_minimum_fits":"(bvugt n (_ bv32 64))",
        "empty_implies_unequal":"(and (= n zero) (= d zero))",
        "reread_subtraction":"(xor returns_equal (= stock_ret #x00000000))",
        "exhausted_returns_same_index":"(and end (distinct (bvsub new_index one) i))",
        "last_replays_cmp":"(and end (distinct (bvadd (bvsub new_index one) one) count))",
        "ordinary_range":"(and (not end) (not (bvult new_index count)))",
        "progress":"(not (bvult (bvsub count new_index) (bvsub count i)))",
        "next_pointer":"(distinct (table_entry new_index) (bvadd (table_entry i) (_ bv8 64)))",
        "stack_round_trip":"(distinct (bvsub caller_sp (_ bv8 64)) sp)",
        "private_key":"(distinct (bvadd caller_sp (_ bv96 64)) (bvadd sp (_ bv104 64)))",
        "negative_first_mask_only":"(and (not same) (= stock_ret #x00000000))",
        "negative_skip_last":"(and end (distinct (bvadd new_index one) count))",
        "negative_no_restore":"(distinct sp caller_sp)",
        "negative_clamp_by_result_only":"(and (distinct d zero) (= stock_ret #x00000000))",
    }
    replies={}
    solver=fixed_predicates.Solver()
    try:
        for label,question in questions.items():
            text=FORMULAS+"(assert "+question+") (check-sat)"
            status=solver.run(solver.ctx,text.encode()).decode().strip()
            require(status==("sat" if label.startswith("negative") else "unsat"),"row proof",label,status)
            replies[label]=status
    finally:
        solver.close()
    return dict(steps=replies,masks=name_exact.masks(),clamp=length_refinement.prove())
