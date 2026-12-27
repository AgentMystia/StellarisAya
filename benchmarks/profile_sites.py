"""Keep PC residence at original bytes separate from a redirect's code and its caller."""
from collections import Counter
from capstone import CS_GRP_CALL
from verification.scan_refinement import instructions
from verification.year_hot_origins import Frames, direct
from .controlled_history import require

# A and R stay aligned outside the redirect intervals, including at the cuts.
COPY = 0xa2acb0
LINK = 0xa2afc0
INSERT = (0xa2b210, 0xa2b3b0, 0xa2b560)
CUTS = {COPY: [(COPY,"setup"),(0xa2adf6,"advance"),(0xa2ae0d,"check"),
               (0xa2ae3b,"insert"),(0xa2ae5f,"reload"),(0xa2ae68,"scale"),(0xa2afa8,"end")],
        LINK: [(LINK,"setup"),(0xa2b0d0,"advance"),(0xa2b0d9,"read"),(0xa2b0e8,"virtual"),
               (0xa2b113,"insert"),(0xa2b13a,"drop"),(0xa2b155,"end")]}


def direct_edges(stock):
    targets = {COPY,LINK,*INSERT}
    hits,others = Frames(stock).incoming(targets)
    rows = {hex(addr):[] for addr in sorted(targets)}
    for pc,fn in sorted(hits.items()):
        op = fn.code[pc]
        require(op.group(CS_GRP_CALL) and pc in fn.reached,"unresolved caller")
        rows[hex(direct(op))].append([hex(fn.start),hex(pc)])
    return dict(edges=rows,additional=others)


def table(regions,sites):
    parents = {}
    helpers = set()
    prev = 0
    for lo,hi,family,name in regions:
        require(prev<=lo<hi,"overlapping or empty frames")
        prev = hi
        if name=="parent":
            parents[lo] = dict(stop=hi,family=family,sites={})
        else:
            spec = sites[name]
            require(spec["helper"]==hex(lo) and spec["family"]==family,"wrong helper")
            helpers.add(name)
    for key,site in sites.items():
        start,end = [int(site[k],16) for k in ("start","end")]
        lo = int(site["parent"],16)
        frame = parents[lo]
        require(frame["family"]==site["family"] and lo<=start<end<=frame["stop"]
                and (key in helpers)==bool(site["helper"]),"site attribution")
        for i,j in frame["sites"].values():
            require(end<=i or j<=start,"overlapping sites")
        frame["sites"][key]=(start,end)
    return parents


def catalog(blob,regions,sites):
    code = table(regions,sites)
    for start,spec in code.items():
        stop = spec["stop"]
        ops = instructions(blob,start,stop)
        points = {t.address for t in ops}
        needed = {pos for b in spec["sites"].values() for pos in b}
        needed.update(pos for pos,_ in CUTS.get(start,()))
        require(needed<=points|{stop},"cut inside instruction")
        spec.update(points=points,calls={t.address for t in ops if t.group(CS_GRP_CALL)})
    return code


def counts(pcs,code,sites,detail,role):
    require(role in ("A","R"),"role")
    results = {}
    accounted = set()
    for lo,spec in code.items():
        entry = hex(lo)
        frame = detail[entry]
        accounted.add(entry)
        require(frame["stop"]==hex(spec["stop"]) and frame["family"]==spec["family"]
                and frame["kind"]=="parent","unmatched frame")
        n = sum(pcs[x] for x in spec["points"])
        calls = sum(pcs[x] for x in spec["calls"])
        require(n==frame["samples"] and calls==frame["call_samples"],"inconsistent PCs")
        def count(a,b):
            return sum(pcs[x] for x in spec["points"] if a<=x<b)
        hits = {}
        aux = replaced = 0
        for key,(a,b) in sorted(spec["sites"].items()):
            k = sites[key]["helper"]
            m = 0
            if role=="R" and k:
                helper = detail[k]
                require(k not in accounted and helper["kind"]==key and
                        helper["family"]==spec["family"],"inconsistent helper")
                accounted.add(k)
                m = helper["samples"]
                aux += m
            local = count(a,b)
            replaced += local
            hits[key] = dict(at=local,helper=m)
        row = results[entry] = dict(parent=n,call=calls,rest=n-replaced,helpers=aux,
                                    total=n+aux,sites=hits)
        if lo in CUTS:
            cuts = CUTS[lo]+[(spec["stop"],None)]
            part = row["parts"] = {key:count(a,b) for (a,key),(b,_) in zip(cuts,cuts[1:])}
            require(sum(part.values())==n,"incomplete partition")
    require(accounted==detail.keys() and sum(v["total"] for v in results.values())==
            sum(v["samples"] for v in detail.values()),"lost or double-counted samples")
    return results


def audit(rows,sites,detail,role):
    """Recheck the aggregation even without the private PC stream."""
    expected = {k for k,t in detail.items() if t["kind"]=="parent"}
    require(set(rows)==expected,"missing frames")
    extra = set()
    for key,v in rows.items():
        inside = {s for s,site in sites.items() if site["parent"]==key}
        require(inside==v["sites"].keys(),"missing site")
        n = detail[key]["samples"]
        require(v["parent"]==n and v["call"]==detail[key]["call_samples"] and
                v["total"]==n+v["helpers"],"incorrect parent")
        remaining = n
        aux = 0
        for name,a in v["sites"].items():
            target = sites[name]["helper"]
            if role=="R" and target:
                require(target not in extra and detail[target]["kind"]==name and
                        a["helper"]==detail[target]["samples"],"auxiliary misattribution")
                extra.add(target)
            else:
                require(a["helper"]==0,"spurious helper")
            require(a["at"]>=0,"negative count")
            aux += a["helper"]
            remaining -= a["at"]
        require(aux==v["helpers"] and v["rest"]==remaining>=0,"count changed")
        addr = int(key,16)
        if addr in CUTS:
            values = v["parts"]
            require({k for _,k in CUTS[addr]}==values.keys() and
                    all(h>=0 for h in values.values()) and sum(values.values())==n,"lost split")
    require(extra|expected==detail.keys(),"omitted helpers")
    return sum(v["total"] for v in rows.values())
