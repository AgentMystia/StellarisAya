"""Worker bijections preserving all local operations, including post-publication observations."""
from collections import Counter,defaultdict
from itertools import combinations
from math import factorial,prod
import json

from . import opening_assignment as assignment,publication_orders
from .root_flow import require


def chains(record):
    programs=defaultdict(list)
    row=record["counter"]
    for tid,ret,written,seen,value in row["rows"]:
        programs[tid].append(ret)
    return {k:tuple(v) for k,v in programs.items()}


def match(first,second):
    a,b=Counter(first.values()),Counter(second.values())
    if a!=b:
        return dict(same=False,bijections=0,
                    left=[[list(p),n] for p,n in sorted((a-b).items())],
                    right=[[list(p),n] for p,n in sorted((b-a).items())])
    left=sorted(first,key=lambda i:(first[i],i))
    right=sorted(second,key=lambda i:(second[i],i))
    permutation=list(zip(left,right,strict=True))
    require(len(left)==len(set(left))==len(set(right)) and all(first[i]==second[j]
            for i,j in permutation),"not a worker bijection")
    return dict(same=True,bijections=prod(factorial(k) for k in a.values()),mapping=permutation)


def replay(record,other,permutation,table):
    a,b=chains(record),chains(other)
    require(set(permutation)==a.keys() and len(set(permutation.values()))==len(a) and
            set(permutation.values())==b.keys() and all(a[i]==b[j] for i,j in permutation.items()),
            "invalid worker renaming")
    observed=record["counter"]
    start=observed["start"]
    require(start==other["counter"]["start"]==table["start"] and
            observed["seed"]==other["counter"]["seed"]==table["stream"],"different initial state")
    writes,seen=defaultdict(list),defaultdict(list)
    for i,pc,q,r,value in observed["rows"]:
        j=permutation[i]
        require(b[j][len(writes[j])]==pc and table["positions"][q-1][1]==value,"wrong recipient")
        writes[j].append(q+start)
        seen[j].append(r+start)
    history=record["schedules"]["including_shared"]
    schedule=[[permutation[i],action,n,v] for i,action,n,v in history["schedule"]]
    publication_orders.validate(start,writes,observed["stop"],dict(possible=True,schedule=schedule),
                                observations=seen)
    return dict(tag=record["tag"],end=observed["stop"],steps=len(schedule),
                renamed=assignment.digest(schedule))


def audit(rows,table):
    output=[]
    for left,right in combinations(rows,2):
        result=match(chains(left),chains(right))
        result["tags"]=[left["tag"],right["tag"]]
        if result["same"]:
            perm=dict(result["mapping"])
            result["replays"]=[replay(left,right,perm,table),
                               replay(right,left,{j:i for i,j in perm.items()},table)]
        output.append(result)
    return output


if __name__=="__main__":
    table=assignment.archive("v28m-opening-calls")
    archives=[assignment.archive(name) for name in ("opening-stores","v28m-opening")]
    proof=dict(calls=assignment.digest(table),inputs=[assignment.digest(a) for a in archives],
               groups=[audit(a["runs"],table) for a in archives])
    print(json.dumps(proof,indent=1,sort_keys=True))
