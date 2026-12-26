"""Induction rules for suppressing redundant marker stores in a FIFO.

Project every ordinary buffered store onto one aligned 32-bit word.  A
non-overlapping store has mask zero and keeps its place in the FIFO.  The
original queue can also contain a full-word write H(w) on a marker hit.
The v9 projection erases H, retaining the order of *all* other stores.

A segment has a masked update (k,v) and an entry predicate (z,o,bad).
The predicate says that each H would write the value at its own prefix.
It is stronger than equality of the two final forwarded values.  Testing
it on just the final forwarded values could hide a change visible to a
different thread when only a prefix has drained.  No FIFO length, number
of processors or number of stores is a parameter of these obligations.
"""
from dataclasses import dataclass


ZERO = "#x00000000"
ALL = "#xffffffff"
BIT = "#x20000000"
ENV = """
(define-fun put ((m (_ BitVec 32)) (k (_ BitVec 32)) (v (_ BitVec 32)))
  (_ BitVec 32) (bvor (bvand m (bvnot k)) (bvand k v)))
(define-fun clash ((m (_ BitVec 32)) (z (_ BitVec 32)) (o (_ BitVec 32)))
  (_ BitVec 32) (bvor (bvand m z) (bvand (bvnot m) o)))
"""


@dataclass(frozen=True)
class Segment:
    k: str
    v: str
    z: str = ZERO
    o: str = ZERO
    bad: str = "false"

    def view(self,m):
        return f"(put {m} {self.k} {self.v})"

    def valid(self,m):
        return f"(and (not {self.bad}) (= (clash {m} {self.z} {self.o}) {ZERO}))"

    def watch(self):
        return f"(bvor {self.z} {self.o})"

    def then(self,b):
        # B's requirements on bits supplied by A can be checked now.
        # The other requirements become constraints on the entry word.
        def require(early,late):
            return f"(bvor {early} (bvand (bvnot {self.k}) {late}))"
        clash = f"(bvand {self.k} (clash {self.v} {b.z} {b.o}))"
        return Segment(f"(bvor {self.k} {b.k})",b.view(self.v),
                       require(self.z,b.z),require(self.o,b.o),
                       f"(or {self.bad} {b.bad} (distinct {clash} {ZERO}))")


def hidden(word):
    return Segment(ZERO,ZERO,f"(bvnot {word})",word)


def run(check,var):
    observation_cut(check,var)
    declarations = [ENV]
    def word(name):
        declarations.append(var(name,32))
        return name

    def symbolic(name):
        bad = name+"_bad"
        declarations.append(f"(declare-const {bad} Bool)\n")
        return Segment(*(word(name+"_"+field) for field in "kvzo"),bad)

    m,n,w = map(word,("m","n","w"))
    a,b,c = map(symbolic,("a","b","c"))
    empty = Segment(ZERO,ZERO)
    real = Segment(word("mask"),word("value"))
    hit = hidden(w)

    def prove(label,conclusion,*premises):
        formula = "".join(declarations)+"".join(f"(assert {p})" for p in premises)
        check("FIFO "+label,formula+f"(assert (not {conclusion}))")

    def witness(label,*premises):
        formula = "".join(declarations)+"".join(f"(assert {p})" for p in premises)
        check("negative control: FIFO "+label,formula,"sat")

    def eq(x,y):
        return f"(= {x} {y})"

    def fits(word):
        return eq(f"(bvand {word} {BIT})",BIT)

    def equivalent(x,y):
        return f"(and {eq(x.view(m),y.view(m))} {eq(x.valid(m),y.valid(m))} {eq(x.watch(),y.watch())})"

    # Base cases and composition.  These equations cover both induction
    # directions, removing a head and extending the queue at the tail.
    prove("empty and retained stores need no assumptions",
          f"(and {empty.valid(m)} {eq(empty.view(m),m)} {real.valid(m)})")
    prove("a suppressed head is exactly a no-op at publication",
          eq(hit.valid(m),eq(m,w)))
    ab = a.then(b)
    prove("concatenation preserves the projected forwarding function",
          eq(ab.view(m),b.view(a.view(m))))
    prove("concatenation preserves every prefix condition in both directions",
          eq(ab.valid(m),f"(and {a.valid(m)} {b.valid(a.view(m))})"))
    prove("regrouping adjacent segments is immaterial",equivalent(ab.then(c),a.then(b.then(c))))
    prove("the empty queue is neutral on either side",
          f"(and {equivalent(empty.then(a),a)} {equivalent(a.then(empty),a)})")
    prove("draining a retained head leaves its suffix admissible",
          a.valid(real.view(m)),real.then(a).valid(m))
    prove("draining a suppressed head preserves memory and the suffix",
          f"(and {eq(m,w)} {a.valid(w)})",hit.then(a).valid(m))

    # Native OR and the fast TEST read the same forwarded word. On a
    # miss the second load is the retained OR's own load, possibly later.
    forwarded = a.view(m)
    native = f"(bvor {forwarded} {BIT})"
    prove("any hit can be erased when issued",
          a.then(hidden(native)).valid(m),a.valid(m),fits(forwarded))
    prove("a miss is not erasable on the first read",
          f"(not {a.then(hidden(native)).valid(m)})",f"(not {fits(forwarded)})")
    kept = a.then(Segment(ALL,f"(bvor {n} {BIT})"))
    prove("retaining the later OR handles any intervening value",
          f"(and {kept.valid(m)} {eq(kept.view(m),f'(bvor {n} {BIT})')})",a.valid(m))

    # Exact stability condition for this prefix relation. A peer may
    # change any subset of bits supplied by stores before the first H.
    stable = eq(f"(bvand (bvxor {m} {n}) {a.watch()})",ZERO)
    prove("a peer publication preserves all prefixes iff watched bits agree",
          eq(a.valid(n),stable),a.valid(m))
    prove("the first hidden store alone determines the watched mask",
          eq(real.then(hit).then(a).watch(),f"(bvnot {real.k})"))
    def no_zero(s):
        return eq(f"(bvand {s.z} {BIT})",ZERO)
    prove("a real marker hit never requires bit 29 to be zero",no_zero(hit),fits(w))
    prove("no zero demand on bit 29 is inductive under concatenation",
          no_zero(ab),no_zero(a),no_zero(b))
    prove("any peer setting just bit 29 preserves the relation",
          a.valid(f"(bvor {m} {BIT})"),a.valid(m),no_zero(a))
    prove("any repeated same-value clear is harmless",
          a.valid(f"(bvand {m} #xfffffffb)"),a.valid(m),eq(f"(bvand {m} #x00000004)",ZERO))
    prove("an earlier pending low-byte write shields the hit from a peer clear",
          real.then(hit).valid(f"(bvand {m} #xfffffffb)"),real.then(hit).valid(m),
          eq(real.k,"#x000000ff"))

    # A later real write can hide an unsafe prefix in the final view.
    # The earlier shield also ceases to protect after that store drains.
    cleared = f"(bvand {m} #xfffffffb)"
    tail = hit.then(Segment(ALL,cleared))
    witness("equal final forwarding can hide a changed published prefix",
            eq(m,"#x20000107"),eq(w,m),eq(tail.view(cleared),cleared),
            f"(not {tail.valid(cleared)})")
    witness("a shield must be recomputed when the older store drains",
            eq(m,"#x20000107"),eq(w,m),eq(real.k,"#x000000ff"),eq(real.v,m),
            real.then(hit).valid(cleared),eq(real.view(m),m),f"(not {hit.valid(cleared)})")
    witness("an unrelated earlier store does not shield a stale marker",
            eq(m,"#x20000107"),eq(w,m),eq(real.k,ZERO),real.then(hit).valid(m),
            f"(not {real.then(hit).valid(cleared)})")


def observation_cut(check,var):
    """Equality at observation points can hold even if prefix equality fails.

    Work with an already marked word and only its marker and clear writers.
    Each processor can forward its own pending bytes. The shared word and
    pending values belong to {base,base|4}. During the interval the consumer
    must factor through strip. Before a sensitive observation there must be
    a common published clear and no outstanding value capable of reviving
    the bit (including the operand of an in-flight read/modify/write).
    """
    family = ENV+"".join(var(name,32) for name in ("base","mem","read","peer","mask","view"))+"""
        (define-fun strip ((x (_ BitVec 32))) (_ BitVec 32) (bvand x #xfffffffb))
        (define-fun marked ((x (_ BitVec 32))) (_ BitVec 32) (bvor x #x20000000))
        (define-fun valid ((x (_ BitVec 32))) Bool (= (strip x) base))
        (assert (= (marked base) base))
        (assert (valid base))
        (assert (valid mem))
        (assert (valid read))
        (assert (valid peer))
        (assert (or (= mask #xffffffff) (= mask #x000000ff)))
        (define-fun cleared () (_ BitVec 32) (put mem mask (strip read)))
        (define-fun restored () (_ BitVec 32) (put mem #xffffffff (marked read)))
        (define-fun forward () (_ BitVec 32) (put mem mask peer))
    """
    def prove(label,violation):
        check("marker observation: "+label,family+f"(assert {violation})")

    prove("issuing a marker or clear preserves the two-value domain",
          "(or (not (valid (marked read))) (not (valid (strip read))) (distinct read (marked read)))")
    prove("any pending byte or word can forward or publish without changing the projection",
          "(or (not (valid forward)) (not (valid restored)) (not (valid cleared)))")
    prove("a masked read cannot distinguish the two executions",
          """(and (= (bvand view #x00000004) #x00000000)
                  (distinct (bvand mem view) (bvand peer view)))""")
    prove("either width of effective clear joins the executions independent of its read time",
          "(distinct cleared base)")
    # If each retained payload with a live byte has already lost bit 2,
    # the state after a common clear is closed under arbitrary continuations
    # made up of the permitted writers. Do not require empty store buffers.
    prove("no revival when the cleared word and all pending operands have bit 2 clear",
          """(and (= mem base) (= (strip read) read) (= (strip peer) peer)
              (or (distinct forward base) (distinct restored base) (distinct (marked forward) base)
                  (distinct cleared base)))""")
    check("negative control: a clear with an older publication outstanding does not suffice",
          family+"""(assert (= mem #x20000103))
                    (assert (= read #x20000107))
                    (assert (distinct (put cleared #xffffffff (marked read)) base))""","sat")
    check("negative control: a bit-2 consumer before the common clear can distinguish the words",
          family+"""(assert (= view #x00000004))
                    (assert (distinct (bvand restored view) (bvand peer view)))""","sat")
