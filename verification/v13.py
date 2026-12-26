"""Function-level decision for v13. No saved games, launcher or live results."""
from random import Random
import unicorn as uc

from patcher import ORIGINAL, V12U, V13, build
from . import blocks, future_rows, serial_vectors, store_contract, visibility_contract, v11_suite


def first_match(stock, prior, new):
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
        assert ref==actual and ref[:2]==(hit,[(uc.UC_MEM_READ,first,width)]), name
        assert old[0] is None and old[1][-1][:2]==(uc.UC_MEM_READ_UNMAPPED,blocks.END),name
        results[name] = dict(one_read_bytes=width,stock_and_v13=hex(hit),v12u="unmapped next page")
    return results


def verify(stock, baseline, ordered, previous, stack, prior, new):
    """Use the original image as oracle, older patches as negative controls."""
    if not __debug__:
        raise RuntimeError("Assertions are required")
    assert [build.digest(x) for x in (stock,prior,new)]==[ORIGINAL,V12U,V13]
    suite = v11_suite.verify(stock,baseline,ordered,new,previous=previous,
                             current=True,serial=True,precise=True)
    scans = serial_vectors.verify(stock,new,precise=True)
    stores = store_contract.verify(stock,new)
    old = store_contract.stack_rows(prior)
    assert old==dict(append=102,merge=110)
    stores["v12u_control"] = old
    return dict(suite=suite,scans=scans,first_match=first_match(stock,prior,new),
                future=future_rows.verify(stock,stack,new),stores=stores,
                visibility=visibility_contract.verify(stock,prior,new))
