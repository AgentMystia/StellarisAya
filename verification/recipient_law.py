"""Count the complete, no-lost-update recipient language with exact weights.

Condition a uniform interleaving of labelled read/write chains on every
increment contributing to the final count. This is also a uniform shuffle
of atomic calls. The worker label is hidden from the recipient projection.
"""
from collections import Counter,defaultdict
from fractions import Fraction
from itertools import combinations
from math import factorial,prod
import json

from . import counter_assignment as target
from .root_flow import require


def multinomial(counts):
    counts=tuple(counts)
    return factorial(sum(counts))//prod(map(factorial,counts))


def components(a,b):
    """Every worker is contained in one common connected set of labels."""
    groups=[]
    for worker in a+b:
        labels=set(worker)
        if not labels:
            continue
        for group in list(groups):
            if group & labels:
                labels.update(group)
                groups.remove(group)
        groups.append(labels)
    groups=sorted(map(sorted,groups))
    return [(tuple(t),tuple(x for x in a if x and x[0] in t),tuple(x for x in b if x and x[0] in t))
            for t in groups]


def shrink(work):
    """One pure chain per label. Its hidden allocations are a constant factor."""
    pure=defaultdict(list)
    changed=[]
    for chain in work:
        if len(set(chain))==1:
            pure[chain[0]].append(len(chain))
        elif chain:
            changed.append(chain)
    changed.extend((label,)*sum(lengths) for label,lengths in pure.items())
    return tuple(sorted(changed)),prod(multinomial(g) for g in pure.values())


def successor(state):
    """Each counter entry counts labelled-worker realizations of one prefix."""
    table=defaultdict(Counter)
    for suffixes,ways in state:
        for q,multiplicity in Counter(suffixes).items():
            pos=suffixes.index(q)
            rest=suffixes[:pos]+suffixes[pos+1:]
            if len(q)>1:
                rest=tuple(sorted(rest+(q[1:],)))
            table[q[0]][rest]+=ways*multiplicity
    return {label:tuple(sorted(totals.items())) for label,totals in table.items()}


def put(table,state,mass,witness):
    if state in table:
        n,example=table[state]
        table[state]=n+mass,example
    else:
        table[state]=mass,witness


def calculate(left,right):
    a,la=shrink(left)
    b,lb=shrink(right)
    n=sum(map(len,a))
    state={(((a,la),),((b,lb),)):(1,())}
    peak=1
    nodes=1
    for _ in range(n):
        layer={}
        for (x,y),(count,prefix) in state.items():
            l,r=successor(x),successor(y)
            for k in sorted(l.keys()|r.keys()):
                put(layer,(l.get(k,()),r.get(k,())),count,prefix+(k,))
        peak=max(peak,len(layer))
        nodes+=len(layer)
        state=layer
    distribution={}
    for (x,y),(count,witness) in state.items():
        require((not x or len(x)==1 and x[0][0]==()) and (not y or len(y)==1 and y[0][0]==()),
                "unfinished state")
        put(distribution,(x[0][1] if x else 0,y[0][1] if y else 0),count,witness)
    return distribution,dict(calls=n,peak=peak,states=nodes,classes=len(distribution),
                            hidden=[la,lb],reduced=[len(a),len(b)])


def combine(prior,part):
    result={}
    for (p,q),(x,u) in prior.items():
        for (a,b),(y,v) in part.items():
            if p*a or q*b:
                put(result,(p*a,q*b),x*y,u+v)
    return result


def fraction(value):
    return [value.numerator,value.denominator]


def pieces(a,b,*,separate=True):
    # A single worker admits one word. Avoid having that word join
    # otherwise independent alphabets of the other workload.
    if separate and (len(a)==1 or len(b)==1):
        serial,other=(a,b) if len(a)==1 else (b,a)
        parts=components(other,other)
        if len(parts)>1:
            word=serial[0]
            matches=target.check(other,list(enumerate(word,1)),len(word))["schedules"]
            areas,orders,own=pieces(other,other,separate=False)
            putative={}
            for (amount,same),(count,example) in own.items():
                require(amount==same and amount>0,"self comparison")
                total=count*orders-int(amount==matches)
                if total:
                    if example==word:
                        # Components have disjoint alphabets. Permuting
                        # whole components preserves the number of lifts.
                        offset=areas[0]["calls"]
                        example=example[offset:]+example[:offset]
                        require(example!=word,"not an independent component")
                    pair=(0,amount) if len(a)==1 else (amount,0)
                    put(putative,pair,total,example)
            put(putative,(1,matches) if len(a)==1 else (matches,1),1,word)
            return [dict(serial="left" if len(a)==1 else "right",parts=areas,
                         part_orders=orders,peak=max(r["peak"] for r in areas))],1,putative
    areas=[]
    weights={(1,1):(1,())}
    for group,ws,vs in components(a,b):
        counts,stats=calculate(ws,vs)
        weights=combine(weights,counts)
        areas.append(dict(labels=group,**stats))
    return areas,multinomial(s["calls"] for s in areas),weights


def compare(first,second,*,verify=True,separate=True):
    a,b=(tuple(sorted(tuple(seq) for seq in x if seq)) for x in (first,second))
    shape=lambda h:Counter(letter for worker in h for letter in worker)
    labels=shape(a)
    require(labels==shape(b) and all(type(k) is str and k for k in labels),"workload labels")
    total_a,total_b=(multinomial(map(len,x)) for x in (a,b))
    areas,interleavings,weights=pieces(a,b,separate=separate)
    l=r=common=mass_l=mass_r=0
    distance=Fraction(0)
    examples={}
    histogram=[]
    for (p,q),(n,word) in sorted(weights.items()):
        c=n*interleavings
        mass_l+=p*c
        mass_r+=q*c
        l+=c*(p>0)
        r+=c*(q>0)
        common+=c*(p>0 and q>0)
        gap=Fraction(p,total_a)-Fraction(q,total_b)
        if gap>0:
            distance+=gap*c
        kind="left" if not q else "right" if not p else "shared_weight" if gap else None
        if kind and kind not in examples:
            if verify:
                assignment=list(enumerate(word,1))
                for program,expected in ((a,p),(b,q)):
                    report=target.check(program,assignment,len(word))
                    require(report["schedules"]==expected,"wrong representative allocation")
            examples[kind]=dict(recipient=word,realizations=[p,q],difference=fraction(gap))
        histogram.append([p,q,c])
    require(mass_l==total_a and mass_r==total_b and 0<=distance<=1,"total projection mass")
    require(bool(distance)==bool(examples),"inconsistent distribution")
    return dict(total=labels.total(),shuffles=[total_a,total_b],components=areas,
                component_orders=interleavings,left=l,right=r,intersection=common,
                left_only=l-common,right_only=r-common,same_set=l==r==common,
                same_law=distance==0,total_variation=fraction(distance),witnesses=examples,classes=histogram)


def annual(samples,table):
    from . import opening_assignment as audit
    require(table["distinct"][0]==len(table["positions"]),"draw projection is not injective")
    work={r["tag"]:audit.verify_history(r,table)[0] for r in samples}
    return [dict(tags=[x,y],**compare(work[x],work[y])) for x,y in combinations(work,2)]


if __name__=="__main__":
    from .opening_assignment import archive,digest
    table=archive("v28m-opening-calls")
    inputs=[archive(k) for k in ("opening-stores","v28m-opening")]
    result=dict(calls=digest(table),inputs=[digest(s) for s in inputs],
                results=[annual(data["runs"],table) for data in inputs])
    print(json.dumps(result,sort_keys=True,indent=1))
