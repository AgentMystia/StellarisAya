"""Function-level checks shared by the precise search images."""
from random import Random
import unicorn as uc

from patcher import ORIGINAL, V12U, V13, V17, V18, SIMD_BUILDS, build
from . import blocks, future_rows, serial_vectors, store_contract, visibility_contract, v11_suite


def first_match(stock, prior, new, *, version="v13"):
    """Exercise a real v12u counterexample on each formerly packed ID scan."""
    entries = {name:build.SITES[name] for name in blocks.ARG}
    guests = [serial_vectors.guest(image,entries) for image in (stock,prior,new)]
    results = {}
    rng = Random(27144646)
    for name,(_,start,_,hit,miss) in entries.items():
        base,key,offset,limit = blocks.ARG[name]
        width = 2 if name=="flag" else 4
        first = blocks.END-width
        state = blocks.registers(rng)
        state.update({base:first,offset:0,limit:8 if width==2 else 32})
        needle = state[key] if isinstance(key,str) else key
        data = blocks.q(needle)[:width]
        observations = []
        for g in guests:
            g.enter = blocks.B+start
            g.exits = [blocks.B+hit,blocks.B+miss]
            g.uc.ctl_set_exits(g.exits)
            observations.append(serial_vectors.run(g,state,first,data))
        ref,old,actual = observations
        assert ref[:2]==(hit,[(uc.UC_MEM_READ,first,width)]), name
        if version == "v17":
            # Cross-page fallback. Even the dead scratch word has a
            # predictable value from the page test on this path.
            last = first + 8 * width - 1
            assert actual == (hit, ref[1], ref[2] | {"r10": (first ^ last) & ~4095}), name
        else:
            assert actual == ref, name
        assert old[0] is None and old[1][-1][:2]==(uc.UC_MEM_READ_UNMAPPED,blocks.END),name
        results[name] = {"one_read_bytes": width, "stock_and_"+version: hex(hit), "v12u": "unmapped next page"}
    return results


def verify(stock, baseline, ordered, previous, stack, prior, new, *, version="v13"):
    """Use the original image as oracle, older patches as negative controls."""
    if not __debug__:
        raise RuntimeError("Assertions are required")
    candidate = {"v13": V13, "v17": V17, "v18": V18}[version]
    assert [build.digest(x) for x in (stock,prior,new)]==[ORIGINAL,V12U,candidate]
    suite = v11_suite.verify(stock,baseline,ordered,new,previous=previous,
                             current=True,serial=True,precise=True,simd=version in SIMD_BUILDS,
                             single_pass=version=="v18")
    if version in SIMD_BUILDS:
        from . import v17
        scans = v17.verify(stock, new, single_pass=version == "v18")
    else:
        scans = serial_vectors.verify(stock,new,precise=True)
    stores = store_contract.verify(stock,new)
    old = store_contract.stack_rows(prior)
    assert old==dict(append=102,merge=110)
    stores["v12u_control"] = old
    return dict(suite=suite,scans=scans,first_match=first_match(stock,prior,new,version=version),
                future=future_rows.verify(stock,stack,new),stores=stores,
                visibility=visibility_contract.verify(stock,prior,new,candidate=candidate))
