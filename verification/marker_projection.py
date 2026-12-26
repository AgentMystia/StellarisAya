"""Inductive projection for marker-only rows with repeated script ORs.

For the current row, omit unrelated stores but preserve all FIFO orders.
K stores in both traces, H stores only in stock. Every carried payload
projects to the immutable low/background bits plus bit 29. The queue facts
are: has a store, contains K, starts with H. No queue-length bound is used.
"""
import ctypes as ct
import json

ENV = """
(declare-const base (_ BitVec 32))
(declare-const m (_ BitVec 32))
(declare-const n (_ BitVec 32))
(declare-const a (_ BitVec 32))
(declare-const b (_ BitVec 32))
(declare-const mask (_ BitVec 32))
(declare-const index (_ BitVec 32))
(declare-const any Bool)
(declare-const kept Bool)
(declare-const headH Bool)
(declare-const tailAny Bool)
(declare-const tailK Bool)
(declare-const tailH Bool)
(declare-const parser Bool)
(define-fun bg ((x (_ BitVec 32))) (_ BitVec 32) (bvand x #xdffffeff))
(define-fun obs ((x (_ BitVec 32))) (_ BitVec 32) (bvand x #xfffffeff))
(define-fun mark ((x (_ BitVec 32))) Bool (= (bvand x #x20000000) #x20000000))
(define-fun packet ((x (_ BitVec 32))) Bool (and (= (bg x) (bg base)) (mark x)))
(define-fun put ((x (_ BitVec 32))) (_ BitVec 32)
    (bvor x (ite parser #x20000100 #x20000000)))
(define-fun pair ((x (_ BitVec 32)) (y (_ BitVec 32))) Bool
    (and (= (bg x) (bg base)) (= (obs x) (obs y))))
(define-fun well ((q Bool) (k Bool) (h Bool)) Bool
    (and (= q (or h k)) (=> k q)))
(define-fun inv ((x (_ BitVec 32)) (y (_ BitVec 32)) (q Bool) (k Bool) (h Bool)) Bool
    (and (pair x y) (well q k h) (=> h (mark x))))
(define-fun pre () Bool (inv m n any kept headH))
(define-fun packets () Bool (and (packet a) (packet b)))
(define-fun readO () (_ BitVec 32) (ite any a m))
(define-fun readV () (_ BitVec 32) (ite kept b n))
(define-fun offset () (_ BitVec 64)
    (bvmul ((_ sign_extend 32) index) (_ bv176 64)))
(define-fun target () Bool (or (= index (_ bv597 32)) (= index (_ bv598 32)) (= index (_ bv599 32))))
(define-fun guard () Bool (and (bvuge offset (_ bv105072 64)) (bvule offset (_ bv105424 64))))
(define-fun write ((old (_ BitVec 32)) (new (_ BitVec 32))) (_ BitVec 32)
    (bvor (bvand old (bvnot mask)) (bvand new mask)))
"""


def verify():
    z3 = ct.CDLL("libz3.so.4")
    ptr = ct.c_void_p
    def fun(name,result,*args):
        f = getattr(z3,"Z3_"+name)
        f.restype,f.argtypes = result,args
        return f
    config = fun("mk_config",ptr)()
    context = fun("mk_context",ptr,ptr)(config)
    fun("del_config",None,ptr)(config)
    solve = fun("eval_smtlib2_string",ct.c_char_p,ptr,ct.c_char_p)
    results = {}
    def check(label,assertion,expected="unsat"):
        query = "(reset) (set-logic QF_BV) "+ENV+"(assert "+assertion+") (check-sat)"
        actual = solve(context,query.encode()).decode().strip()
        if actual!=expected:
            raise ValueError(label,actual)
        results[label] = actual
    try:
        check("initial","(not (inv base base false false false))")
        check("forwarded_word_except_bit8",
              "(and pre packets (distinct (obs readO) (obs readV)))")
        check("both_test_the_same_marker",
              "(and pre packets (distinct (mark readO) (mark readV)))")
        check("issue_parser_or_marker",
              "(and pre packets (not (and (packet (put readO)) (packet (put readV)))))")
        check("append_kept","(and pre (not (inv m n true true (and any headH))))")
        check("append_hidden_only_on_hit",
              "(and pre packets (mark readV) (not (inv m n true kept (or headH (not any)))))")
        check("publish_kept","(and pre packets (not headH) any (well tailAny tailK tailH) "
              "(not (inv a b tailAny tailK tailH)))")
        check("publish_hidden","(and pre packets headH (well tailAny tailK tailH) (= kept tailK) "
              "(not (inv a n tailAny tailK tailH)))")
        check("peer_publishes_kept","(and pre packets (not (inv a b any kept headH)))")
        check("peer_publishes_hidden",
              "(and pre packets (mark m) (not (inv a n any kept headH)))")
        check("unchanged_bit8_implies_complete_word",
              "(and (pair a b) "
              "(= (bvand a #x00000100) (bvand b #x00000100)) (distinct a b))")
        check("saturated_script_bit_inductive",
              "(and (= (bvand m #x00000100) #x00000100) "
              "(distinct (bvand (put m) #x00000100) #x00000100))")
        check("marker_without_parser_preserves_bit8",
              "(and (not parser) (distinct (bvand (put m) #x00000100) (bvand m #x00000100)))")
        check("parser_resets_projection_gap",
              "(and pre packets parser (distinct (put readO) (put readV)))")
        check("negative_stale_after_parser",
              "(and pre packets parser (not (mark base)) (mark m) "
              "(= a (bvor base #x20000000)) (distinct (bvand a #x00000100) "
              "(bvand (put m) #x00000100)))","sat")
        check("guard_exact_over_signed_index","(xor guard target)")
        check("paired_full_or_partial_store",
              "(and (= m n) (= a b) (distinct (write m a) (write n b)))")
        check("negative_bit8_observable",
              "(and (packet a) (packet b) (= (obs a) (obs b)) (distinct a b))","sat")
        check("negative_hidden_without_the_hit",
              "(and pre packets (not any) (not (mark n)) (not (pair a n)))","sat")
        check("negative_clear_breaks_ordinary_projection",
              "(and pre headH (= (bvand m #x00000004) #x00000004) "
              "(not (pair m (bvand n #xfffffffb))))","sat")
        check("negative_guard_excluding_last_row",
              "(and target (not (bvult offset (_ bv105424 64))))","sat")
    finally:
        fun("del_context",None,ptr)(context)
    return dict(proof=results,
                scope="Empty initial queues and equal initial memory. Ordinary rows permit only "
                      "full OR 0x20000000 or 0x20000100. Bit 8 is projected out unless constant. "
                      "Protected rows retain all stores, including clears. Paired order, no unproved "
                      "alias or intervening observer of a projected difference.")


if __name__=="__main__":
    print(json.dumps(verify(),indent=2))
