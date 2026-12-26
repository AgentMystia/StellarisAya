"""Rebuild the v10 evidence directly from the candidate, stock and the v9 control."""
import json
from pathlib import Path
import struct
import sys

if __package__:
    from . import country_prefix,country_rolls,hint_reads
    from . import observation_sets,coupled_flags,decision_effects,weight_cases,vector_lifetime
    from . import (blocks, entry_flags, marker_projection, ordered_copy, ordered_delta,
                   parser_publish, random_contract, residual_cases, retain_flow, search,
                   starbase_names, negated_logic, stream_overlay, header_exclusion)
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import blocks, entry_flags, marker_projection, ordered_copy, ordered_delta
    import parser_publish, random_contract, residual_cases, retain_flow, search, starbase_names
    import negated_logic, stream_overlay, header_exclusion
    import observation_sets,coupled_flags,decision_effects,weight_cases,vector_lifetime
    import country_prefix,country_rolls,hint_reads

FOLDER = Path(__file__).resolve().parents[1]/("evidence" if __package__ else "results")
check = ordered_delta.check


def evidence(key):
    return json.loads((FOLDER/(key+".json")).read_text())


def controls(stock, v9, new):
    """Require the structural checks to reject single broken premises."""
    changed = bytearray(new)
    d = ordered_delta
    done = []
    def attempt(label, address, test, bit=1):
        changed[address] ^= bit
        try:
            test()
        except (ValueError, AssertionError):
            done.append(label)
        else:
            raise AssertionError(("accepted changed premise",label,hex(address)))
        finally:
            changed[address] ^= bit

    for pc in d.MARKS:
        attempt("marker "+hex(pc),pc+10,lambda:d.markers(stock,v9,changed))
    for pc in d.BRANCHES:
        attempt("edge "+hex(pc),pc+2,lambda:d.direct(v9,changed))
    attempt("padding",0x5910cb1,lambda:d.direct(v9,changed))
    attempt("unknown getter",0x5910ce1,lambda:d.observer_flow.verify(stock,changed,strict=True))
    loop = ordered_copy.instructions(stock,new)
    body = int(loop["loop"],16)
    end = int(loop["end"],16)
    code = list(d.dis.disasm(new[ordered_copy.NEW:end],ordered_copy.NEW))
    checks = (("capacity","cmp","r12d, dword ptr [rbp + 0x40]"),
              ("index","imul","rcx, rcx, 0xb0"),
              ("include","test","ecx, r15d"),
              ("exclude","test","ecx, ebx"),
              ("key length","mov","dword ptr [rbp + 0x1c], edx"),
              ("row length","mov","dword ptr [rbp + 0x44], edx"),
              ("row step","add","r9, 0x10"),
              ("source step","add","r13, 0x10"))
    for label,op,args in checks:
        i, = [x for x in code if x.mnemonic==op and x.op_str==args]
        attempt(label,i.address+i.size-1,lambda:ordered_copy.instructions(stock,changed))
    attempt("source",body+3,lambda:ordered_copy.instructions(stock,changed))
    # Check the state transition and the strict probability boundary too.
    # All changes are made to this buffer and never published.
    attempt("counter increment",0x3497AC9,lambda:random_contract.core(stock,changed),3)
    at = changed.index(struct.pack("<I",0x92d68ca2),0x3497A90,0x3497A90+64)
    attempt("same bad multiplier on both sides",at,lambda:random_contract.core(changed,changed))
    attempt("strict comparison",0x28C6F78,lambda:random_contract.chance(changed),2)
    with random_contract.sim.Guest(new) as guest:
        for pc in (0x2D75420,0x124AE95,0x2D841D0,0x38297AC):
            attempt("trigger "+hex(pc),pc,lambda:random_contract.logic(changed,guest,True),
                    0x38 if pc==0x2D841D0 else 0x18 if pc==0x38297AC else 1)
    attempt("NOR terminal comparison",0x2D76036,lambda:negated_logic.negations(changed))
    attempt("NAND continuation",0x2D76710,lambda:negated_logic.nand(stock,changed))
    check(bytes(changed)==new and len(done)==25,"control bookkeeping")
    return done


def incoming(stock,new, *, current=False, serial=False):
    """Recompute the robust status-flag proof on the new unwind entries."""
    ef = entry_flags
    first, second = ef.scope(stock), ef.scope(new)
    check((len(first[0]),len(second[0]))==(147531,147582 if serial else 147562 if current else 147563) and first[0]<=second[0]
          and first[1]==second[1],"entry sets")
    result = ef.analyze(new,second,robust=True)
    control = evidence("entry-robust")["stock"]
    check(control["image"]==ordered_delta.digest(stock) and
          result["boundaries"]==control["boundaries"] and not result["exposed_relative"],
          "changed syscall boundary")
    uses = evidence("fixed-predicates")["sites"]
    starts = ef.successors(new,uses)
    check(starts==ef.successors(stock,uses),"predicate successors")
    flow = ef.walk(new,starts,second[2],robust=True)
    check(not flow["boundaries"] and flow==ef.walk(stock,starts,first[2],robust=True),
          "exposed predicate continuation")
    return dict(image=result["image"],frames=result["frames"],states=result["states"],
                entries=result["roots"],relative=result["relative"],exposed=result["exposed"],
                comparisons=len(uses),successors=len(starts),continuation_states=flow["states"])


def verify(stock, v9, new):
    trio = stock,v9,new
    check(observation_sets.verify()==evidence("observation-sets"),"independent publication orders")
    print("Verified observation-sets",flush=True)
    for name,module in (("ordered-delta",ordered_delta),("ordered-copy",ordered_copy),
                        ("random-contract",random_contract),("negated-logic",negated_logic),
                        ("stream-overlay",stream_overlay),("header-exclusion",header_exclusion),
                        ("coupled-flags",coupled_flags),("vector-lifetime",vector_lifetime),
                        ("decision-effects",decision_effects),("weight-cases",weight_cases),
                        ("country-rolls",country_rolls),("country-prefix",country_prefix),
                        ("hint-reads",hint_reads)):
        check(module.verify(*trio)==evidence(name),"different "+name)
        print("Verified",name,flush=True)
    check(residual_cases.verify(stock,new)==evidence("residual-cases"),"dispatch conditions")
    for name,module in (("starbase-names",starbase_names),("parser-publish",parser_publish)):
        # Run on the candidate, require identical non-identity evidence.
        expected, got = evidence(name),module.verify(stock,new)
        if name=="starbase-names":
            check(expected.pop("images")==[ordered_delta.digest(x) for x in (stock,v9)] and
                  got.pop("images")==[ordered_delta.digest(x) for x in (stock,new)], "images")
        else:
            check(expected.pop("v9")==ordered_delta.digest(v9) and
                  got.pop("v9")==ordered_delta.digest(new),"parser images")
        check(got==expected,"different "+name)
        print("Verified",name,flush=True)
    check(marker_projection.verify()==evidence("marker-projection"),"marker controls")
    print("Rejected altered operations",controls(*trio),flush=True)
    scans = {name:blocks.patch.SITES[name] for name in blocks.ARG}
    print("Rejected changed lookups",search.negative(ordered_delta.dis,stock,new,scans),flush=True)
    print("Rejected changed retains",retain_flow.negative(stock,new),flush=True)
    result = incoming(stock,new)
    print("Verified incoming flags",result,flush=True)
    return result


if __name__=="__main__":
    verify(*(Path(p).read_bytes() for p in sys.argv[1:]))
