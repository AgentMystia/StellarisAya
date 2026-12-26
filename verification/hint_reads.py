"""Readability of ordinary pointer loads used only for optional cache hints.

This check never assumes that the pointed-to object is alive at prefetch time.
Value stability and transient accessibility are separate questions. An ordinary
read still needs a mapped address at the time of that read.
"""
import json
from pathlib import Path
import sys

import patcher

if __package__:
    from . import fixed_predicates as fp,observer_flow,ordered_delta as od,retain_flow
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import fixed_predicates as fp
    import observer_flow
    import ordered_delta as od
    import retain_flow

check = od.check


def bounds():
    solver = fp.Solver()
    answer = {}
    def show(name,hypothesis,bad,wanted="unsat"):
        script = f"(reset) (set-logic QF_LIA) {hypothesis} (assert {bad}) (check-sat)"
        status = solver.run(solver.ctx,script.encode()).decode().strip()
        check(status==wanted,(name,status))
        answer[name] = status
    try:
        # left is the number of bytes remaining in the page including the
        # receiver's first byte. For the argument it suffices that the first
        # page contains the receiver or the immediately following page is
        # at least 186 bytes. No concrete page size or alignment is selected.
        common = """
        (declare-const base Int) (declare-const size Int)
        (declare-const left Int) (declare-const k Int)
        (assert (and (<= 186 size) (<= 1 left) (<= left size)
                     (<= 0 base) (<= (+ base 186) 18446744073709551616)))
        (define-fun page ((x Int)) Int (ite (< x left) 0 (ite (< x (+ left size)) 1 2)))
        (define-fun pointer () Bool (and (<= 120 k) (< k 128)))
        """
        for label,last in (("ordinary_getter",185),("return_to_child_test",128)):
            show(label,common,
                 f"(and pointer (distinct (page k) (page 0)) (distinct (page k) (page {last})))")
        show("same_alignment",common,"(distinct (mod base 8) (mod (+ base 120) 8))")
        show("extra_page_exact",common,
             "(xor (and (distinct (page 127) (page 0)) (distinct (page 127) (page 7))) "
             "(and (<= 8 left) (<= left 127)))")
        show("short_object",common,"(and (= left 8) (= k 120) (distinct (page k) (page 7)))","sat")
        show("two_page_limit",common,"(and pointer (> (page k) 1))")
        for stride in (8,32):
            seq = f"""
            (declare-const n Int) (declare-const i Int) (declare-const base Int)
            (define-fun offset ((j Int)) Int (* {stride} j))
            (define-fun cur () Int (+ base (offset i)))
            (define-fun future () Int (+ cur {16*stride}))
            (define-fun end () Int (+ base (offset n)))
            (assert (and (<= 0 base) (<= 0 i) (< i n) (<= n 2147483647)
                         (<= end 18446744073709551615)))
            """
            word = f"stride_{stride}_"
            show(word+"offset_guard",seq,
                 f"(xor (< (+ (offset i) {16*stride}) (offset n)) (< (+ i 16) n))")
            show(word+"offset_fits",seq,
                 f"(>= (+ (offset i) {16*stride}) 18446744073709551616)")
            show(word+"next",seq,"(or (> (+ i 1) n) (<= (offset (+ i 1)) (offset i)))")
            show(word+"slot_bytes",seq,"(and (< (+ i 16) n) "
                 "(or (< future base) (> (+ future 8) end) "
                 "(distinct (mod future 8) (mod cur 8))))")
            show(word+"first_extra",seq,"(and (< future end) (< n 17))")
            show(word+"equal_limit_is_not_inside",seq,
                 "(and (= future end) (> (+ future 8) end))","sat")
            if stride==32:
                show(word+"retain_absolute",seq,
                     "(and (<= end 9223372036854775808) (xor (< (+ i 16) n) "
                     "(< (mod future 18446744073709551616) end)))")
                show(word+"need_no_wrap",seq,
                     "(and (= n 1) (< (mod future 18446744073709551616) end))","sat")
        # Normal completion supplies a later load of the very slot.
        # A page which was never newly granted in the interval must already
        # have been readable. This permits loss of unrelated pages.
        show("later_access_without_grant",
             "(declare-const early Bool) (declare-const later Bool) (declare-const grant Bool)",
             "(and (=> (and (not early) later) grant) (not grant) later (not early))")
    finally:
        solver.close()
    return answer


def verify(stock,v9,candidate, *, v11=False):
    hashes = [od.digest(x) for x in (stock,v9,candidate)]
    check(hashes==[od.blocks.patch.SHA,od.V9,od.candidate_hash(v11)],"wrong images")
    reports = []
    for image,strict in ((v9,False),(candidate,True)):
        # Check the actual loop-entry and exit guards, re-reads after callbacks,
        # assignment to the saved current sibling and discard of hinted data.
        current = strict and v11 in patcher.CURRENT_BUILDS
        precise = strict and v11 in patcher.PRECISE_BUILDS
        observed = observer_flow.verify(stock,image,strict=strict,child=v11 and strict and not precise,
                                        current=current,precise=precise)
        retain_flow.native(stock)
        retain_flow.shortcuts(image,current=current)
        reports.append({k:r["redirect"] for k,r in observed["sites"].items()})
    if not v11:
        check(reports[0]==reports[1],"observer positions")
    boundary = [od.short_receiver(image) for image in (stock,v9,candidate)]
    check(boundary==["native dispatch","read +120","native dispatch"],"short receiver")
    retain = od.fc.code_at(candidate,od.blocks.patch.SITES["retain"][1])
    return dict(images=hashes,sites=dict(**reports[1],retain=hex(retain.operands[0].imm)),bounds=bounds(),short_receiver=boundary,
                scope="Ordinary private loads. Whole-page mapping and access permissions, "
                      "no loss of readability of the receiver's first page between its two "
                      "loads, no new grant before the cited later read, adequate live call stack, "
                      "no object remapping or racing mutations. Cache hints are treated as "
                      "non-observable. The absolute pointer guard requires nonwrapping "
                      "speculative pointer arithmetic. Abrupt exit needs independent storage proof.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(s).read_bytes() for s in sys.argv[1:])),indent=2))
