"""First-match scans over a fixed sequence of externally published lists.

Each atomic read chooses a version no earlier than its predecessor. All
versions, including the initial and final ones, may be used repeatedly.
"""
from collections import defaultdict
from fractions import Fraction
from math import comb
from typing import NamedTuple


class Entry(NamedTuple):
    kind: str
    label: object


def hit(label=1):
    return Entry("hit",label)


def miss(label=0):
    return Entry("miss",label)


def fault(label=None):
    return Entry("fault",label)


class Outcome(NamedTuple):
    kind: str
    index: int
    detail: object = None


def _entry(x):
    if isinstance(x,Entry) and x.kind in ("miss","hit","fault"):
        try:
            hash(x)
        except TypeError as e:
            raise ValueError("entry label must be hashable") from e
        return x
    if x is None:
        return fault()
    if type(x) in (bool,int):
        return hit(x) if x else miss(x)
    raise ValueError("use hit, miss, fault, None or integer entries")


def _prepare(history,width,view,faults):
    history = tuple(tuple(map(_entry,row)) for row in history)
    if not history or any(len(row)!=len(history[0]) for row in history):
        raise ValueError("need initial snapshot and a fixed list length")
    if view not in ("position","item","prefix","reads") or faults not in ("eager","ordered"):
        raise ValueError("invalid observation or fault policy")
    n = len(history[0])
    if type(width) is int and width>0:
        blocks = [(i,min(i+width,n)) for i in range(0,n,width)]
    elif isinstance(width,(tuple,list)):
        blocks = []
        i = 0
        for size in width:
            if type(size) is not int or size<=0:
                raise ValueError("positive block sizes required")
            blocks.append((i,i+size))
            i += size
        if i!=n:
            raise ValueError("block sizes must cover the list exactly")
    else:
        raise ValueError("positive width or partition required")
    return history,blocks


def _stop(row,start,end,faults):
    selected = None
    for i in range(start,end):
        if row[i].kind=="fault":
            return i
        if selected is None and row[i].kind=="hit":
            if faults=="ordered":
                return i
            selected = i
    return selected


def _read(row,start,end,trace,view,faults):
    i = _stop(row,start,end,faults)
    if view=="prefix":
        trace += row[start:end if i is None else i+1]
    elif view=="reads":
        # Eager success returns the whole block. Ordered masking exposes
        # only the logical prefix. A failed read returns no values.
        if i is not None and row[i].kind=="fault":
            values = row[i]
        else:
            values = row[start:i+1 if faults=="ordered" and i is not None else end]
        trace += ((start,end,values),)
    if i is None:
        return None,trace
    detail = row[i].label if view=="item" else trace
    return Outcome(row[i].kind,i,detail),trace


def _paths(history,blocks,view,faults):
    # Prefixes with equal observations need only their earliest final
    # publication. This witness can be continued at ANY later version.
    work = {() if view in ("prefix","reads") else None:(0,None)}
    finished = {}
    for start,end in blocks:
        next_work = {}
        for trace,(earliest,path) in work.items():
            for version in range(earliest,len(history)):
                outcome,new = _read(history[version],start,end,trace,view,faults)
                if outcome is not None:
                    finished.setdefault(outcome,(path,version))
                elif new not in next_work or version<next_work[new][0]:
                    next_work[new] = (version,(path,version))
        work = next_work
        if not work:
            break
    for trace,(_,path) in work.items():
        finished[Outcome("end",len(history[0]),trace)] = path
    return finished


def _versions(path):
    sequence = []
    while path is not None:
        path,version = path
        sequence.append(version)
    return tuple(reversed(sequence))


def replay(history,width,versions,*,view="position",faults="eager"):
    """Check an exact witness up to and including its terminating read."""
    rows,blocks = _prepare(history,width,view,faults)
    sequence = tuple(versions)
    trace = () if view in ("prefix","reads") else None
    earliest = 0
    for j,(start,end) in enumerate(blocks):
        if j>=len(sequence):
            raise ValueError("missing read")
        v = sequence[j]
        if type(v) is not int or not earliest<=v<len(rows):
            raise ValueError("invalid publication order")
        earliest = v
        outcome,trace = _read(rows[v],start,end,trace,view,faults)
        if outcome is not None:
            if j+1!=len(sequence):
                raise ValueError("reads after short circuit")
            return outcome
    if len(sequence)!=len(blocks):
        raise ValueError("reads past end")
    return Outcome("end",len(rows[0]),trace)


def outcomes(history,width=1,*,view="position",faults="eager"):
    """Return the entire support. Prefixes and read traces can be exponential."""
    rows,blocks = _prepare(history,width,view,faults)
    return frozenset(_paths(rows,blocks,view,faults))


def compare(history,width,*,view="position",faults="eager"):
    """Compare exact supports and supply one witness per nonempty difference."""
    rows,blocks = _prepare(history,width,view,faults)
    scalar_blocks = [(i,i+1) for i in range(len(rows[0]))]
    left = _paths(rows,scalar_blocks,view,faults)
    right = _paths(rows,blocks,view,faults)
    a,b = frozenset(left),frozenset(right)

    def evidence(source,other):
        for result,path in source.items():
            if result not in other:
                return dict(outcome=result,versions=_versions(path))
        return None

    return dict(equal=a==b, scalar=a, grouped=b, only_scalar=a-b, only_grouped=b-a,
                scalar_witness=evidence(left,right),grouped_witness=evidence(right,left))


def equivalent(history,width,*,view="position",faults="eager"):
    """Decide support equality without enumerating all observable prefixes."""
    rows,blocks = _prepare(history,width,view,faults)
    if all(end-start==1 for start,end in blocks):
        return True
    if view=="reads":
        # Prior to the first wide block both sides perform identical
        # single reads. One path reaching that block suffices to separate.
        earliest = 0
        for start,end in blocks:
            if end-start>1:
                return False
            while earliest<len(rows) and rows[earliest][start].kind!="miss":
                earliest += 1
            if earliest==len(rows):
                return True
        return True
    if view in ("position","item"):
        scalar = [(i,i+1) for i in range(len(rows[0]))]
        return _paths(rows,scalar,view,faults).keys()==_paths(rows,blocks,view,faults).keys()
    # Each pair consists of the earliest compatible version on each side
    # after a common visible prefix. Future languages depend on these alone.
    pairs = {(0,0)}
    for start,end in blocks:
        if not pairs:
            break
        following = set()
        for scalar,group in pairs:
            # Group words form a trie with at most one path per version.
            # A terminal fault after a match cannot be a scalar prefix.
            children = [{}]
            complete = {}
            for v in range(group,len(rows)):
                row = rows[v]
                stop = _stop(row,start,end,faults)
                if stop is not None and stop!=_stop(row,start,end,"ordered"):
                    return False
                node = 0
                for i in range(start,end if stop is None else stop+1):
                    if row[i] not in children[node]:
                        children[node][row[i]] = len(children)
                        children.append({})
                    node = children[node][row[i]]
                if stop is None:
                    complete.setdefault(node,v)
            stack = [(0,start,scalar)]
            while stack:
                node,i,earliest = stack.pop()
                if i==end:
                    following.add((earliest,complete[node]))
                    continue
                available = {}
                for v in range(earliest,len(rows)):
                    available.setdefault(rows[v][i],v)
                if available.keys()!=children[node].keys():
                    return False
                for x,v in available.items():
                    if x.kind=="miss":
                        stack.append((children[node][x],i+1,v))
        pairs = following
    return True


def uniform(history,width=1,*,view="position",faults="eager"):
    """Uniform *planned* read/publication interleavings, ignoring unused suffixes.

    This is one specified probability law. It is not a timing assumption
    of the reachability checker or an inferred scheduler distribution.
    """
    rows,blocks = _prepare(history,width,view,faults)
    if view not in ("position","item"):
        raise ValueError("uniform supports position or item observations")
    versions = len(rows)
    ways = [1]+[0]*(versions-1)
    counts = defaultdict(int)
    for j,(start,end) in enumerate(blocks):
        remaining = len(blocks)-j-1
        prefix = 0
        for v,row in enumerate(rows):
            prefix += ways[v]
            outcome,_ = _read(row,start,end,None,view,faults)
            if outcome is None:
                ways[v] = prefix
            else:
                ways[v] = 0
                # Already stopped. Any nondecreasing suffix is admissible.
                if prefix:
                    counts[outcome] += prefix*comb(remaining+versions-v-1,remaining)
    if sum(ways):
        counts[Outcome("end",len(rows[0]))] = sum(ways)
    total = comb(len(blocks)+versions-1,len(blocks))
    if sum(counts.values())!=total:
        raise ArithmeticError("interleaving count mismatch")
    return {outcome:Fraction(n,total) for outcome,n in counts.items()}


def conditions(history,width,*,view="position",faults="eager"):
    """Check sufficient hypotheses and two exact special-case criteria."""
    rows,blocks = _prepare(history,width,view,faults)
    if view not in ("position","item","prefix"):
        raise ValueError("physical reads require a separate observation")
    readable = all(x.kind!="fault" for row in rows for x in row)
    hits = [[i for i,x in enumerate(row) if x.kind=="hit"] for row in rows]
    local_unique = True
    one_slot = True
    increasing = decreasing = True
    reverse = True
    no_late_fault = True
    for start,end in blocks:
        previous = end
        for row in rows:
            if sum(row[i].kind=="hit" for i in range(start,end))>1:
                local_unique = False
            if _stop(row,start,end,"ordered")!=_stop(row,start,end,faults):
                no_late_fault = False
        for before,after in zip(rows,rows[1:]):
            updates = []
            for i in range(start,end):
                a,b = before[i],after[i]
                if a.kind=="hit" and b.kind!="hit":
                    increasing = False
                if b.kind=="hit" and a.kind!="hit":
                    decreasing = False
                if a.kind!=b.kind or (a!=b and (view=="prefix" or
                                                 (view=="item" and a.kind!="miss"))):
                    updates.append(i)
            if updates:
                if len(updates)>1:
                    one_slot = False
                if len(updates)>1 or updates[0]>previous:
                    reverse = False
                previous = updates[0]
    # With a fixed miss label at each index the terminal item determines
    # every preceding miss, hence the entire readable logical prefix.
    coarse = view in ("position","item") or all(
        len({row[i].label for row in rows if row[i].kind=="miss"})<=1
        for i in range(len(rows[0])))
    add_only_equal = None
    if readable and increasing and coarse:
        first = next((i for i,x in enumerate(rows[0]) if x.kind=="hit"),len(rows[0]))
        add_only_equal = True
        for start,end in blocks:
            previous = len(rows)
            for i in range(start,min(end,first+1)):
                if rows[-1][i].kind=="hit":
                    activation = next(v for v,row in enumerate(rows) if row[i].kind=="hit")
                    if activation>=previous:
                        add_only_equal = False
                    elif view!="position":
                        observable = {row[i].label for row in rows[activation:previous]}
                        if any(row[i].label not in observable for row in rows[previous:]):
                            add_only_equal = False
                    previous = min(previous,activation)
    unique_equal = None
    if readable and coarse and all(len(p)<=1 for p in hits):
        if any(not p for p in hits):
            unique_equal = True
        else:
            group = [k for k,(a,b) in enumerate(blocks) for _ in range(a,b)]
            moved_left = moved_group_left = False
            for (i,),(j,) in zip(hits,hits[1:]):
                moved_left |= i>j
                moved_group_left |= group[i]>group[j]
            unique_equal = not moved_left or moved_group_left
    return dict(reverse_order=reverse and no_late_fault,
                deletion_only=coarse and readable and decreasing,
                unique_single_update=coarse and readable and local_unique and one_slot,
                add_only_equal=add_only_equal, unique_equal=unique_equal)
