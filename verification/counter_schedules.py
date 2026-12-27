"""Exact laws of ordered read/increment/write interleavings at fixed loads.

No access to processes or game files. Each worker executes its own alternating
reads and writes, stopping immediately after its last write. A read snapshots
the shared value. Its matching write publishes that snapshot plus one.
"""
from collections import Counter
from fractions import Fraction
from itertools import groupby
from math import comb, lcm, prod


MAX = (1 << 32)-1
MAX_STATES = 100_000
MAX_LAYER_BITS = 1 << 30  # integer payload per layer, up to 128 MiB


class StateLimit(ValueError):
    """Refuse a large exact calculation without returning a truncated law."""


def _loads(loads, initial):
    loads = tuple(loads)
    if any(type(n) is not int or n < 0 for n in loads):
        raise ValueError("worker loads must be nonnegative integers")
    if type(initial) is not int or not 0 <= initial <= initial+sum(loads) <= MAX:
        raise ValueError("non-wrapping domain requires initial + total <= UINT32_MAX")
    return loads


def support(loads, *, initial=0):
    """All possible final counts as an integer range, without state expansion."""
    positive = [n for n in _loads(loads,initial) if n]
    high = sum(positive)
    low = high if len(positive) < 2 else min(2,min(positive))
    return range(initial+low,initial+high+1)


def witness(loads, final, *, initial=0):
    """Construct a schedule or return None. ('serial', i, k) means k whole calls."""
    loads = _loads(loads,initial)
    if type(final) is not int or not 0 <= final <= MAX:
        raise ValueError("invalid final count")
    if final not in support(loads,initial=initial):
        return None
    active = [i for i,n in enumerate(loads) if n]
    if len(active)<2:
        return [("serial",i,loads[i]) for i in active]
    delta = final-initial
    last = min(active,key=loads.__getitem__)
    order = []

    def serial(i,n):
        if n:
            order.append(("serial",i,n))

    if delta >= loads[last]:
        # Last worker holds a read of delta-1 while all other workers finish.
        serial(last,loads[last]-1)
        need = delta-loads[last]
        for i in active:
            if i != last:
                take = min(need,loads[i])
                serial(i,take)
                need -= take
        order.append(("read",last,1))
        need = delta-loads[last]
        for i in active:
            if i != last:
                take = min(need,loads[i])
                serial(i,loads[i]-take)
                need -= take
    else:
        # Publish an old first read to restore increment 1. The other
        # worker has one call left and can capture increment delta-1.
        first = next(i for i in active if i != last)
        order.append(("read",first,1))
        for i in active:
            if i != first:
                serial(i,loads[i]-int(i==last))
        order.append(("write",first,1))
        serial(first,delta-2)
        order.append(("read",last,1))
        serial(first,loads[first]-delta+1)
    order.append(("write",last,1))
    return order


def _multinomial(parts):
    count, total = 1, 0
    for n in parts:
        total += n
        count *= comb(total,n)
    return count


def _options(policy, max_states):
    if policy not in ("active","orders"):
        raise ValueError("policy must be active or orders")
    if type(max_states) is not int or max_states < 1:
        raise ValueError("invalid state limit")


def _weights(actions, policy, max_states):
    if sum(actions)+1 > max_states or len(actions)>512:
        raise StateLimit("more layers than allowed states")
    if policy == "orders":
        # A completed word contributes 1. Prefixes are counts, not probabilities.
        return 0, _multinomial(actions)
    # Exact integer weights on each layer; no per-branch rational reductions.
    unit = lcm(*range(1,len(actions)+1))
    if unit.bit_length()*sum(actions) > 1_000_000:
        raise StateLimit("active scheduler denominator too large")
    return unit, unit**sum(actions)


def _groups(items):
    """Representative position and multiplicity, with equal workers contiguous."""
    i = 0
    for value, group in groupby(items):
        number = sum(1 for _ in group)
        yield i,value,number
        i += number


def _moments(actions, unit, denominator, max_loss, max_states):
    """One endpoint needs only one marginal per class, even after many reads.

    Each polynomial is packed into an integer. Digit d counts the weight
    for a deficit of d relative to the number of completed writes. Key 0
    is shared memory. Odd key m sums outstanding reads over workers with
    m remaining actions. The sums require no independence assumption.
    """
    bits = (denominator*len(actions)).bit_length()
    # Each state needs at most one global and one polynomial per worker.
    if bits*(max_loss+1) > 8_000_000:
        raise StateLimit("packed marginal too large")
    front = {actions:{0:1}}
    seen = 1
    masks = {}
    for _ in range(sum(actions)):
        after = {}
        for control, src in front.items():
            factor = unit//len(control) if unit else 1
            held = sum(m&1 for m in control)
            for i,m,n in _groups(control):
                # Among held reads at most one is on the dependency chain
                # ending at the final write. All others cost at least one loss.
                if m%2 == 0 and held > max_loss:
                    continue
                successor = control[:i]+((m-1,) if m>1 else ())+control[i+1:]
                if successor not in after:
                    seen += 1
                    if seen > max_states:
                        raise StateLimit("too many endpoint states")
                    after[successor] = {}
                dst = after[successor]
                if m&1:
                    # Publishing x+1 increments the write count too. Its
                    # deficit equals the old deficit of the chosen snapshot.
                    if m in src:
                        dst[0] = dst.get(0,0)+factor*src[m]
                    for key,poly in src.items():
                        copies = n-int(key==m)
                        if key and copies:
                            dst[key] = dst.get(key,0)+((factor*copies*poly)<<bits)
                else:
                    # The read copies the old shared marginal. The previous
                    # pending snapshots remain unrelated to the read decision.
                    copies = factor*n
                    for key,poly in src.items():
                        if key:
                            dst[key] = dst.get(key,0)+copies*poly
                    if 0 in src:
                        added = copies*src[0]
                        dst[m-1] = dst.get(m-1,0)+added
                        # If the chain continues from current shared memory,
                        # every already-held read is off that chain.
                        if held not in masks:
                            masks[held] = (1<<(bits*(max_loss-held)))-1
                        saved = added & masks[held]
                        if saved:
                            dst[0] = dst.get(0,0)+saved
        front = {k:v for k,v in after.items() if v}
        if sum(x.bit_length() for row in front.values() for x in row.values()) > MAX_LAYER_BITS:
            raise StateLimit("large marginal layer")
    packed = front.get((),{}).get(0,0)
    mask = (1<<bits)-1
    result = {}
    for loss in range(max_loss+1):
        if count := packed & mask:
            result[loss] = Fraction(count,denominator)
        packed >>= bits
    return result


def endpoint_tail(loads, max_loss, *, policy="active", initial=0, max_states=MAX_STATES):
    """Unconditional endpoint masses for initial+sum(loads)-final <= max_loss."""
    loads = _loads(loads,initial)
    _options(policy,max_states)
    if type(max_loss) is not int or max_loss<0:
        raise ValueError("invalid loss bound")
    actions = tuple(sorted(2*n for n in loads if n))
    ceiling = initial+sum(loads)
    if len(actions) <= 1:
        return {ceiling:Fraction(1)}
    unit,denominator = _weights(actions,policy,max_states)
    loss = min(max_loss,sum(loads))
    masses = _moments(actions,unit,denominator,loss,max_states)
    result = {ceiling-d:p for d,p in masses.items()}
    if loss == sum(loads) and (sum(result.values())!=1 or set(result)!=set(support(loads,initial=initial))):
        raise ArithmeticError("incomplete endpoint distribution")
    return result


def _histories(loads, initial, policy, max_states, *, stops=(), by_write=True, sequence=None):
    """Retain the joint state for several observations or a subsequence test."""
    actions = tuple(sorted(2*n for n in loads if n))
    unit, denominator = _weights(actions,policy,max_states)
    slots = tuple((m,None) for m in actions)
    progress = 0 if sequence is not None else ((initial,) if 0 in stops else ())
    front = {(slots,initial,progress):1}
    seen, matched = 1, 0
    steps = sum(actions)
    if sequence is not None:
        goals = list(sequence)
        minima = list(sequence)
        for i in reversed(range(len(goals)-1)):
            goals[i] = max(goals[i], goals[i+1])
            minima[i] = min(minima[i], minima[i+1])
    for t in range(1,steps+1):
        after = Counter()
        for (slots,value,prefix), weight in front.items():
            factor = unit//len(slots) if unit else 1
            for i,(m,saved),n in _groups(slots):
                writing = bool(m&1)
                out = (-1 if saved == -1 else saved+1) if writing else value
                next_slot = ((m-1,None if writing else value),) if m>1 else ()
                following = tuple(sorted(slots[:i]+next_slot+slots[i+1:]))
                mass = weight*factor*n
                key = prefix
                if sequence is not None:
                    if writing and out == sequence[prefix]:
                        key += 1
                        if key == len(sequence):
                            # A whole compatible path counts exactly once,
                            # at its earliest accepting prefix.
                            suffix = unit**(steps-t) if unit else _multinomial(k for k,_ in following)
                            matched += mass*suffix
                            continue
                    # Every later value descends from the current count
                    # or a held snapshot plus one. Only not-yet-started
                    # increments can increase that upper envelope.
                    held = sum(m&1 for m,_ in following)
                    fresh = (steps-t-held)//2
                    if fresh+held < len(sequence)-key:
                        continue
                    # Collapse roots whose descendants cannot match any
                    # remaining required observation. -1 is a permanent
                    # unobservable value, distinct from idle (None).
                    lo, hi = minima[key]-fresh, goals[key]
                    if not lo <= out <= hi:
                        out = -1
                    peak = out
                    renamed = []
                    for rem,v in following:
                        if v is not None and v!=-1:
                            if lo <= v+1 <= hi:
                                peak = max(peak,v+1)
                            else:
                                v = -1
                        renamed.append((rem,v))
                    if peak == -1 or peak+fresh < hi:
                        continue
                    following = tuple(sorted(renamed))
                elif not by_write or writing:
                    index = (t-sum(k&1 for k,_ in following))//2 if by_write else t
                    if index in stops:
                        key = prefix+(out,)
                after[following,out,key] += mass
                if seen+len(after)>max_states:
                    raise StateLimit("too many joint history states")
        seen += len(after)
        front = after
    if sequence is not None:
        return Fraction(matched,denominator)
    if sum(front.values())!=denominator:
        raise ArithmeticError("incomplete prefix distribution")
    return {key:Fraction(mass,denominator) for (_,_,key),mass in front.items()}


def _ancestry(actions, initial, policy, stops, by_write, max_states):
    """Pull joint observations back along the read or write that produced them.

    Each future observed value equals one source in the current state (shared
    cell or a particular outstanding read) plus an offset. Keep the source
    tuple and a multivariate generating polynomial of offsets. At the initial
    state every source is the same known cell. This computes a *joint* law.
    """
    unit, denominator = _weights(actions,policy,max_states)
    points = set(stops)
    width = (denominator.bit_length()+7)//8
    bits = width*8
    places = [1]
    for stop in reversed(stops):
        places.append(places[-1]*(1+(stop if by_write else stop//2)))
        if places[-1]*width > 1 << 20:
            raise StateLimit("too many joint coefficient slots")
    layers = [{actions}]
    seen = 1
    for _ in range(sum(actions)):
        next_layer=set()
        for state in layers[-1]:
            for i,m,_ in _groups(state):
                next_layer.add(state[:i]+((m-1,) if m>1 else ())+state[i+1:])
        seen += len(next_layer)
        if seen > max_states:
            raise StateLimit("too many ancestry states")
        layers.append(next_layer)

    suffix = {():{():1}}
    for tick in reversed(range(sum(actions))):
        parent = {}
        allocated = 0
        for state in layers[tick]:
            out = parent[state] = {}
            factor = unit//len(state) if unit else 1
            before = (tick-sum(m&1 for m in state))//2
            for i,m,n in _groups(state):
                child = state[:i]+((m-1,) if m>1 else ())+state[i+1:]
                write = m&1
                mark = (write and before+1 in points) if by_write else tick+1 in points
                # Sources are numbered from 1 in sorted worker order. Global
                # is 0. All workers with equal even m are idle and symmetric.
                # Equal odd m can still have different outstanding values.
                for selected in range(i,i+(n if write else 1)):
                    ids = list(range(1,len(state)+1))
                    chosen = ids.pop(selected)
                    if m>1:
                        ids.insert(i,0)
                    link = [chosen if write else 0,*ids]
                    multiplier = factor if write else n*factor
                    for sources, poly in suffix[child].items():
                        extended = sources+(0,) if mark else sources
                        shift = sum(places[j] for j,k in enumerate(extended) if k==0) if write else 0
                        old = tuple(link[k] for k in extended)
                        previous = out.get(old,0)
                        updated = previous+((poly*multiplier)<<(bits*shift))
                        allocated += updated.bit_length()-previous.bit_length()
                        if allocated > MAX_LAYER_BITS:
                            raise StateLimit("large joint layer")
                        out[old] = updated
        suffix = parent
    source = (0,)*len(stops[1:] if stops[0]==0 else stops)
    if set(suffix[actions]) != {source}:
        raise ArithmeticError("unresolved read at the initial state")
    packed = suffix[actions][source]
    digits = packed.to_bytes(places[-1]*width,"little")
    result = {}
    for j in range(places[-1]):
        weight = int.from_bytes(digits[j*width:(j+1)*width],"little")
        if weight:
            key = tuple(initial+(j%places[k+1])//places[k] for k in reversed(range(len(stops))))
            result[key] = Fraction(weight,denominator)
    if sum(result.values()) != 1:
        raise ArithmeticError("incomplete ancestry distribution")
    return result


def distribution(loads, *, stops=(), unit="writes", policy="active", initial=0,
                 max_states=MAX_STATES):
    """Joint count law after each given stop and the endpoint (included once).

    Stops are strictly increasing counts of completed writes or elementary
    steps. Stop 0 is the initial count. Keys are tuples, even for one endpoint.
    """
    loads = _loads(loads,initial)
    _options(policy,max_states)
    if unit not in ("writes","steps"):
        raise ValueError("unknown stop unit")
    total = sum(loads)
    end = total if unit=="writes" else 2*total
    stops = tuple(stops)
    if (not all(type(k) is int and 0<=k<=end for k in stops) or
            any(a>=b for a,b in zip(stops,stops[1:]))):
        raise ValueError("invalid stop order")
    if not stops or stops[-1]!=end:
        stops += (end,)
    if sum(n>0 for n in loads)<=1:
        return {tuple(initial+(t if unit=="writes" else t//2) for t in stops):Fraction(1)}
    if len(stops)==1 or stops==(0,end):
        head = (initial,) if stops[0]==0 else ()
        law = endpoint_tail(loads,total,policy=policy,initial=initial,max_states=max_states)
        return {head+(x,):p for x,p in law.items()}
    # Dense offset packing is convenient for a few stops. For many
    # closely-spaced stops a sparse forward history may be much smaller.
    if len(stops)<=4 and prod(1+(t if unit=="writes" else t//2) for t in stops) <= 50_000:
        return _ancestry(actions=tuple(sorted(2*n for n in loads if n)), initial=initial,
                         policy=policy, stops=stops, by_write=unit=="writes", max_states=max_states)
    return _histories(loads,initial,policy,max_states,stops=set(stops),by_write=unit=="writes")


def compatible(loads, values, *, mode="reads", policy="active", initial=0,
               max_states=MAX_STATES):
    """Mass of paths admitting these ordered observations at unspecified times.

    This is the probability of existence of a sampling embedding. No
    probability is assigned to when an observer actually takes samples.
    """
    loads = _loads(loads,initial)
    _options(policy,max_states)
    if mode not in ("reads","changes","writes"):
        raise ValueError("unknown observation mode")
    sequence = []
    previous = initial
    for x in values:
        if type(x) is not int or not 0<=x<=MAX:
            raise ValueError("invalid observed count")
        if mode=="writes" or x!=previous:
            sequence.append(x)
        previous = x
    if not sequence:
        return Fraction(1)
    if len(sequence)>sum(loads) or min(sequence)<=initial or max(sequence)>initial+sum(loads):
        return Fraction(0)
    if sum(n>0 for n in loads)<=1:
        return Fraction(int(all(x<y for x,y in zip(sequence,sequence[1:]))))
    return _histories(loads,initial,policy,max_states,sequence=sequence)


def barrier_distribution(batches, *, policy="active", initial=0, max_states=MAX_STATES):
    """Endpoint when all workers finish each listed batch before starting the next.

    Each row specifies a quota per worker in a single batch. For both
    policies the suffix law at the barrier depends only on the remaining
    quotas and adds its increment to the current count.
    """
    _options(policy,max_states)
    _loads((),initial)
    current = {initial:Fraction(1)}
    size = None
    ceiling = initial
    for row in batches:
        loads = _loads(row,ceiling)
        if size is not None and len(loads)!=size:
            raise ValueError("inconsistent worker population")
        size = len(loads)
        ceiling += sum(loads)
        law = distribution(loads,policy=policy,max_states=max_states)
        if len(law)*len(current)>max_states:
            raise StateLimit("too many convolution terms")
        after = Counter()
        for count,p in current.items():
            for (increase,),q in law.items():
                after[count+increase] += p*q
        current = after
    return dict(current)


def examples(*, fifteen=False):
    """Recompute numerical examples using exact masses and synthetic loads."""
    result = {}
    for policy in ("active","orders"):
        loads = [(1,56),(2,55),(6,51),(28,29),(19,19,19),(1,)*57]
        if fifteen:
            loads.append((4,)*12+(3,)*3)
        tails = []
        for workers in loads:
            law = endpoint_tail(workers,3,policy=policy,max_states=150_000)
            tails.append(dict(loads=workers, counts={x:str(p) for x,p in law.items()},
                              sum=str(sum(law.values())), approximate=float(sum(law.values()))))
        batches = [(25,0),(0,26),(1,1),(1,1),(1,1)]
        stopped = barrier_distribution(batches,policy=policy)
        joint = distribution((28,29),stops=(28,),policy=policy)
        sample = distribution((2,2),stops=(2,3),policy=policy)
        result[policy] = dict(tails=tails,barriers={x:str(p) for x,p in stopped.items()},
                              pairs_28_57=len(joint),both_maximum=str(joint[28,57]),
                              three_stops={str(k):str(v) for k,v in sorted(sample.items())})
    return result


if __name__=="__main__":
    import argparse
    import json
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--fifteen",action="store_true",help="also evaluate the larger 15-worker example")
    print(json.dumps(examples(fifteen=cli.parse_args().fifteen),indent=1,sort_keys=True))
