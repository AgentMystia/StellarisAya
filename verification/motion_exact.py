"""Exact costs over all signed single-angle words, and independent component pairs."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from struct import pack

from benchmarks import band_trig as angles
from . import motion_total as initial,motion_cost as previous
from .root_flow import require


HERE=Path(__file__).resolve().parents[1]/"evidence"
FILE=HERE/"motion-exact.json"
LINK=HERE/"motion-linked.json"
HALF=314200
SIGN=1<<63
WORD=1<<64


def read(file):
    return json.loads(file.read_bytes())


def signed_count(residue,period,start,stop):
    """Multiplicity of a residue in the integer interval [start,stop)."""
    return (stop-1-residue)//period-(start-1-residue)//period


def normal_weight(y,half=HALF,sign=SIGN):
    # Signed input to the two conditional +/-2H loops. Positive and negative
    # multiples that reduce to +/-H do not select the same endpoint.
    require(-half<=y<=half and half>0 and sign>0,"folded interval")
    return (signed_count(y,2*half,0,sign) if y>-half else 0)+(
            signed_count(y,2*half,-sign,0) if y<half else 0)


def classify():
    """Keep equal input words, a direct folded interval, and D's original word weights."""
    period=angles.PERIOD
    split=SIGN-angles.QUARTER
    squares=[angles.first(k)**2 for k in range(period)]
    data={}
    classes={}
    def info(n):
        if n not in classes:
            kind,k,t=initial.counts(n)
            path,step=previous.partition(n)
            require(kind=="tangent" and path in ("wide","direct") and 20<=k==step<=21 and
                    1<=t<=3,"equal-read class",n)
            classes[n]=(k,t,path)
        return classes[n]
    def record(name,items,total):
        results={}
        trace=sha256()
        for angle,weight in items:
            n=squares[angle%period]+squares[angles.signed(angle+angles.QUARTER)%period]
            k,t,path=info(n)
            label=f"{k}/{t}/{path}"
            if label not in results:
                require(n==angles.pair(angle,angle),"wrong example")
                results[label]=dict(k=k,t=t,path=path,n=n,x=angle,weight=0,bins=0)
            results[label]["weight"]+=weight
            results[label]["bins"]+=1
            require(0<weight<WORD,"incorrect weight")
            trace.update(pack("<qQQ",angle,n,weight))
        require(sum(x["weight"] for x in results.values())==total,"lost input words",name)
        data[name]=dict(total=total,classes=results,trace=trace.hexdigest())
    record("ordinary",((p,signed_count(p,period,-SIGN,split)) for p in range(period)),WORD-angles.QUARTER)
    record("wrap",((p,1) for p in range(split,SIGN)),angles.QUARTER)
    record("folded",((p,1) for p in range(-HALF,HALF+1)),2*HALF+1)
    record("normalized",((p,normal_weight(p)) for p in range(-HALF,HALF+1)),WORD)
    # Check both endpoints of each half-open residue range.
    require(set(data["normalized"]["classes"])==set(data["folded"]["classes"])==
            set(data["ordinary"]["classes"]),"different normal support")
    for label,row in data["normalized"]["classes"].items():
        require(row["path"]=="direct" and row["t"]<=2,"unexpected D case",label)
    return data


def convert(raw):
    return {k:tuple(v) for k,v in raw.items()}


def exact_rows(archived,changes):
    """Replace the earlier upper bound by the measured encoding lengths of each path."""
    records=convert(archived["domains"]["paired"]["rows"])
    before=convert(archived["domains"]["independent"]["rows"])
    old_wave=before["Wave/direct"]
    current=changes["direct"]
    require(old_wave[0]==current[0] and old_wave[2:]==current[2:] and current[1]<=old_wave[1],"weaker bound")
    offset=2*(current[1]-old_wave[1])
    for kind in ("direct","large_square","general","unchanged"):
        key="Wave/"+kind
        require(before[key][0]==changes[kind][0] and before[key][2:]==changes[kind][2:] and
                before[key][1]>=changes[kind][1],"wrong Wave comparison")
        before[key]=changes[kind]
    result={}
    for k,row in records.items():
        require(k.startswith(("A/","B/","C/","Motion/","K/")),"unknown operation",k)
        result[k]=row if k.startswith("K/") else initial.add(row,(0,offset,0,0,0))
    return before,result,offset


def equal_rows(rows,names,hot,models):
    """One feasible representative of every distinct per-site cost vector."""
    outcomes={}
    for key in names:
        for label,c in rows[key]["classes"].items():
            obs=[]
            n=c["n"]
            for site in "ABC":
                obs.append((site,initial.delta(site,n)))
            pair=previous.d_cost(models,c["path"],c["k"])
            obs.append(("D",previous.delta(pair)[:5]))
            for s,v in obs:
                ident=f"{s}/{label}"
                complete=initial.add(hot,hot,v)
                require(outcomes.setdefault(ident,complete)==complete,"same class price",ident)
    return outcomes


def certify(rows,point):
    """Cross-multiply the proposed limiting ratio. Preserve componentwise slack."""
    base=rows[point]
    price=base[4]
    require(price>0 and all(a<=0 for a in base[:4]),"missing tradeoff")
    margins={}
    for label,vec in sorted(rows.items()):
        # If no additional multiply is present the row must stand alone.
        factor=max(0,vec[4])
        diff=tuple(factor*x-price*y for x,y in zip(base,vec,strict=True))
        require(min(diff)>=0,"not a dominating constraint",point,label,diff)
        margins[label]=diff
    def at(multiplier):
        return dict(multiply=multiplier,delta=price*multiplier+base[1])
    whole=-base[1]//price
    return dict(test=point,delta=base,slack=margins,byte_examples=[at(whole),at(whole+1)])


def verify_cert(rows,proof):
    key=proof["test"]
    x=tuple(rows[key])
    require(tuple(proof["delta"])==x and len(x)==5 and x[4]>0 and max(x[:4])<=0 and
            proof["slack"].keys()==rows.keys(),"invalid extremum")
    for tag,v in rows.items():
        for j,(a,b,slack) in enumerate(zip(x,v,proof["slack"][tag],strict=True)):
            require(type(slack) is int and slack>=0 and max(0,v[4])*a==x[4]*b+slack,"bad slack",tag,j)
    for i,item in enumerate(proof["byte_examples"]):
        amount=item["multiply"]
        require(amount==-x[1]//x[4]+i and item["delta"]==x[1]+x[4]*amount
                and (item["delta"]>0)==bool(i),"missing price counterexample")


def reports(raw,rows,hot,models):
    sections={}
    def take(name,cases,point):
        proof=certify(cases,point)
        verify_cert(cases,proof)
        sections[name]=dict(rows=cases,certificate=proof)
    take("independent",rows,"A/9")
    for key,names,worst in (("same",("ordinary","wrap"),"A/20/3/wide"),
                            ("folded",("folded",),"A/20/2/direct")):
        costs=equal_rows(raw,names,hot,models)
        triple={k:v for k,v in costs.items() if k[0] in "ABC"}
        take(key+"_abc",triple,worst)
        take(key+"_all",costs,"D/20/2/direct")
    take("normal_D",{k:v for k,v in sections["same_abc"]["rows"].items()}|
         {k:v for k,v in sections["folded_all"]["rows"].items() if k.startswith("D/")},
         "D/20/2/direct")
    return sections


def calculate():
    require(__debug__,"assertions are required")
    verify=read(LINK)
    former,prior=read(initial.FILE),read(previous.FILE)
    require(verify["earlier"]==build_hash(initial.FILE) and verify["cost"]==build_hash(previous.FILE),
            "different input reports")
    require(json.loads(json.dumps(initial.build()))==former,"outdated model")
    paths=verify["components"]
    changes={k:initial.diff(v["stock"],v["candidate"]) for k,v in paths.items()}
    before,independent,offset=exact_rows(former,changes)
    isolated=initial.price_certificate({"independent":before})
    typed=classify()
    root_cost=read(HERE/"proof-v27dc.json")["costs"]["models"]
    results=reports(typed,independent,changes["direct"],root_cost)
    groups={}
    for name,info in former["groups"].items():
        visits=prior["ledger"][name]["wave_visits"]
        exact=initial.add(info["delta_upper"],(0,visits*offset//2,0,0,0))
        groups[name]=dict(calls=info["calls"],visits=visits,delta=exact)
    for label in ("independent","same_all","folded_all","same_abc","folded_abc"):
        require(verify["parents"][label]["delta"]==list(results[label]["certificate"]["delta"]),
                "price not achieved in complete caller",label)
    return dict(link=build_hash(LINK),samples=typed,isolated=isolated,
                scope=results,visits=groups,wave=changes,adjustment=offset)


def build_hash(path):
    return sha256(path.read_bytes()).hexdigest()


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("--check",action="store_true")
    args=cli.parse_args()
    report=calculate()
    output=json.dumps(report,sort_keys=True,indent=1)+"\n"
    if args.check:
        require(FILE.read_text()==output,"different receipt")
    else:
        print(output,end="")
