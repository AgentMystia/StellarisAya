"""Disjoint stock-frame and v9 helper attribution in paired serial profiles."""
from collections import Counter,defaultdict
from fractions import Fraction
import json

from capstone import CS_GRP_CALL
from patcher import ORIGINAL,RELEASE,build
from . import scan_refinement as scans
from .root_flow import require
from .year_hot_origins import Frames,HERE,LAB,DIS,profile,direct


TAGS = ("eqAnnualR2307","eqAnnualR2311")
SAMPLER = "8869574187025f79d844bf64f4ffc237f9e308d0db303eab783998abb878aad8"
FAMILIES = {
    "copy":"append extract filter link retain",
    "merge":"combine scale mark_merge mark_scale merge_append",
    "ship":"ship_a ship_b",
    "economy":"econ_category econ_resource",
    "capacity":"cap_dd cap_de cap_fc cap_179",
    "costs":"cost_1 cost_2 cost_3 cost_4 cost_5",
    "roots":"root_a root_b root_c",
    "trigger":"and_child or_head or_next validate",
    "flag":"flag","visibility":"visibility","release":"release_hint",
    "update":"update_hint","rarity":"rarity",
}
# Keep other callees separate. PC samples have no call stack.
NEIGHBORS = {"copy_children":(0xa2b210,0xa2b3b0,0xa2b560),
             "visible_getter":(0x1e9bd00,),"country":(0x13bd080,),
             "scope":(0x1249a50,),"scope_body":(0x16c1950,)}


def records(tag,ref,image):
    folder = LAB/"live"/tag
    def read(name):
        return json.loads((folder/(name+".json")).read_bytes())
    meta = read("identity")
    window,finish = read("profile"),read("complete")
    begin,stop = read("year00"),read("year01")
    user = folder/"home/.local/share/Paradox Interactive/Stellaris"
    file, = (user/"save games").glob("*/"+ref["date"]+".sav")
    require(meta["image"]==image and meta["save"]==ref["save"]==build.digest(file.read_bytes())
            and meta["date"]==ref["date"]==begin["date"] and
            meta["arguments"]==["-loadrandomseed","-threads=1"] and
            not meta["tick_trace"] and meta["observer"] is None,"wrong profile identity",tag)
    require(json.loads((user/"dlc_load.json").read_bytes())==dict(enabled_mods=[],disabled_dlcs=[]),
            "wrong content")
    require(read("options00")==read("options01")==dict(ai=1,workers=0) and
            finish["mode"]=="serialprofile" and window["final"]==stop and
            stop["day"]==begin["day"]+360 and stop["tick"]==0,"wrong serial year",tag)
    lo,hi = window["start_ns"],window["stop_ns"]
    data = (folder/"whole.tsv").read_bytes()
    rows = iter(data.splitlines())
    header = next(rows).split()
    require(header[:2]==[b"#",b"pid"] and header[3::2]==
            [b"start_ns",b"stop_ns",b"period_ns",b"samples",b"lost"],"bad profile header")
    pid,start,end,period,total,lost = map(int,header[2::2])
    require(pid>0 and period==503000 and lo<=start<hi<=end and not lost,"incomplete sample",tag)
    pc,split,modules = Counter(),Counter(),Counter()
    last = 0
    for row in rows:
        if row.startswith(b"#"):
            continue
        stamp,tid,library,offset = row.split(b"\t")
        stamp = int(stamp)
        require(last<=stamp,"out of order",tag)
        last = stamp
        if not lo<=stamp<hi:
            split["outside"] += 1
        elif int(tid)!=pid:
            split["worker"] += 1
        else:
            split["main"] += 1
            modules[library.decode()] += 1
            if library==b"main":
                pc[int(offset,16)] += 1
    require(split.total()==total and pc.total()==modules["main"],"incorrect total")
    if image==ORIGINAL:
        require(split==ref["split"] and modules==ref["modules"] and
                build.digest(data)==ref["trace"] and pc==profile(ref),"wrong stock stream")
    return pc,dict(tag=tag,date=meta["date"],image=image,save=meta["save"],end=stop["count"],
                   annual=build.digest((folder/"year01.trace").read_bytes()),
                   checkpoint=[build.digest(json.dumps(r,sort_keys=True).encode()) for r in (begin,stop)],
                   prefix_gap=start-lo,period=period,lost=lost,total=total,
                   trace=build.digest(data),split=dict(split),modules=dict(modules))


def regions(stock,v9):
    """Recover helper ownership from the real outgoing transfer of each changed site."""
    require(build.digest(stock)==ORIGINAL and build.digest(v9)==RELEASE,"wrong images")
    original,alternative = Frames(stock),Frames(v9)
    owners = {site:key for key,group in FAMILIES.items() for site in group.split()}
    require(set(owners)==set(build.SITES),"unclassified sites")
    extensions = scans.extensions(alternative.elf)
    helpers,parents,sites = {},{},{}
    for name,(kind,lo,hi,*_) in build.SITES.items():
        fn = original.routine(lo)
        family = owners[name]
        require(parents.setdefault(fn.start,(fn.stop,family))==(fn.stop,family),"mixed parent")
        targets = [direct(t) for t in scans.instructions(v9,lo,hi) if direct(t) in extensions]
        require(len(targets)==int(name!="extract"),"unexpected auxiliary edge",name)
        for target in targets:
            require(target not in helpers,"shared helper",name)
            helpers[target] = (target+extensions[target]["address_range"],name)
        sites[name] = dict(family=family,parent=hex(fn.start),start=hex(lo),end=hex(hi),
                           helper=hex(targets[0]) if targets else None)
    require(set(helpers)==set(extensions),"missing auxiliary code")
    for name,starts in NEIGHBORS.items():
        for start in starts:
            fn = original.routine(start)
            require(fn.start==start and start not in parents,"overlapping reference")
            parents[start] = (fn.stop,name)
    result = []
    for start,(end,family) in parents.items():
        result.append((start,end,family,"parent"))
    for start,(end,name) in helpers.items():
        result.append((start,end,owners[name],name))
    result.sort()
    require(all(a[1]<=b[0] for a,b in zip(result,result[1:])),"overlap")
    return result,sites


def classify(blob,parts,samples,stock):
    groups = defaultdict(Counter)
    detail = {}
    for lo,hi,family,name in parts:
        if stock and name!="parent":
            continue
        ops = scans.instructions(blob,lo,hi)
        by_pc = {i.address:i for i in ops}
        counts = {p:samples[p] for p in by_pc if samples[p]}
        hits = sum(counts.values())
        require(hits==sum(samples[p] for p in range(lo,hi)),"noninstruction sample",hex(lo))
        calls = [i for i in ops if i.group(CS_GRP_CALL)]
        direct_calls = [i for i in calls if direct(i) is not None]
        stats = dict(samples=hits,direct_sites=len(direct_calls),indirect_sites=len(calls)-len(direct_calls),
                     call_samples=sum(samples[i.address] for i in calls),
                     **{"original_region" if name=="parent" else "helper":hits})
        groups[family].update(stats)
        top = sorted(counts,key=lambda p:(-counts[p],p))[:6]
        detail[hex(lo)] = dict(stop=hex(hi),family=family,kind=name,
                               top=[[hex(p),by_pc[p].mnemonic,counts[p]] for p in top],**stats)
    return dict(groups={k:dict(v) for k,v in groups.items()},detail=detail)


def report():
    refs = json.loads((HERE/"evidence/register-traffic.json").read_bytes())["profiles"]
    require(build.digest((LAB/"profiler/sample").read_bytes())==SAMPLER,"different current sampler")
    stock = (HERE.parent.parent/"bootstrap/stellaris").read_bytes()
    v9 = (LAB/"candidates/v9/stellaris").read_bytes()
    parts,sites = regions(stock,v9)
    years = {}
    for ref,new in zip(refs,TAGS,strict=True):
        pair = {}
        for k,tag,blob,expected in (("A",ref["tag"],stock,ORIGINAL),("R",new,v9,RELEASE)):
            pc,meta = records(tag,ref,expected)
            pair[k] = meta|classify(blob,parts,pc,k=="A")
        a,r = pair["A"],pair["R"]
        pair["same_checkpoint"] = [x==y for x,y in zip(a["checkpoint"],r["checkpoint"],strict=True)]
        pair["same_annual_trace"] = a["annual"]==r["annual"]
        def delta(name):
            return (Fraction(a["groups"][name]["samples"],a["split"]["main"])
                    -Fraction(r["groups"][name]["samples"],r["split"]["main"]))
        pair["order"] = sorted(a["groups"],key=lambda k:(-delta(k),k))
        years[ref["date"]] = pair
    return dict(sampler=SAMPLER,sites=sites,years=years)


if __name__=="__main__":
    print(json.dumps(report(),sort_keys=True,indent=1))
