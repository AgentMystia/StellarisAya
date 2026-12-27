"""Rank *observed residence* separately from throughput and game-time evidence."""
from fractions import Fraction
from .controlled_history import require
from . import profile_shapes as shapes

CUTS = (32,64,128,256,512)
ARMS = ("A","R")
VIEWS = ("year","fixed","moving")


def cell(n,count,ns):
    require(type(count) is type(n) is int and 0<=n<=count and count>0, "incorrect denominator")
    return dict(sample=n,of=count,ppm=round(Fraction(n*10**6,count)),
                # Divide by 10^6 only after taking the ratio. Neither summary
                # represents a potential reduction in actual player time.
                ms=None if ns is None else round(Fraction(n*ns,count*10**6)),
                half_ms=None if ns is None else round(Fraction(n*ns,count*2*10**6)))


def old_clocks(ref):
    a = [ref["ms"]["A"+k] for k in ("1","2")]
    delta = ref["shortfall_ms"]
    require(all(x>0 for x in a+delta) and len(a)==len(delta)==2,"wrong prior interval")
    minimum = []
    for wall,diff in zip(a,delta,strict=True):
        minimum.append(dict(stock_ms=wall,gap_ms=diff,
                            eliminate_ppm=(diff*10**6+wall-1)//wall,
                            halve_ppm=(2*diff*10**6+wall-1)//wall))
    return minimum


def long_table(row):
    dist = row["lengths"]
    eligible = sum(n for _,n in dist)
    require(eligible+row["invalid"]==row["points"],"discarded table length")
    return dict(valid=eligible,**{"n"+str(k):sum(n for length,n in dist if length>=k) for k in CUTS})


def frame_check(all_frames,view):
    """All designated intervals are whole FDEs. Check this against the independent histogram."""
    require(all(type(n) is int and n>0 and hex(int(pc,16))==pc for pc,n in all_frames.items()),
            "invalid FDE count")
    classified = view["regions"]["detail"]
    require(all(all_frames.get(pc,0)==row["samples"] for pc,row in classified.items()),
            "unmatched work attribution")
    require(sum(all_frames.values())+view["missing_frames"]==view["modules"]["stellaris"],
            "mismatched FDE denominator")
    remaining = {pc:n for pc,n in all_frames.items() if pc not in classified}
    require(sum(remaining.values())+view["missing_frames"]==view["coverage"]["remaining_main"],
            "loss of unclassified work")
    return remaining


def views(record):
    pair = record["windows"]
    return dict(year=pair["year"],fixed=pair["fixed"],moving=pair["year"]["advancing"])


def measure(samples,keys,metric):
    # Rank on original annual residence only. Use the exact ratios for ordering,
    # then round into the human-facing table.
    entries = {}
    scores = {}
    for unit in keys:
        entry = {}
        minimum = []
        for date,arms in samples.items():
            row = entry[date] = {}
            for k in ARMS:
                data = views(arms[k])
                points = row[k] = {}
                for label,one in data.items():
                    count = metric(unit,date,k,label,one)
                    if count is None:
                        continue
                    cap = one["coverage"]["denominator"]
                    time = one.get("observed_ns")
                    points[label] = cell(count,cap,time)
                    if k=="A" and label=="year":
                        minimum.append(Fraction(count*time,cap))
        require(len(minimum)==len(samples)==2,"incomplete opportunities")
        scores[unit] = min(minimum)
        entries[unit] = entry
    return [dict(key=key,minimum_ms=round(scores[key]/10**6),samples=entries[key])
            for key in sorted(scores,key=lambda k:(-scores[k],k))]


def named(samples):
    first = next(iter(samples.values()))["A"]["windows"]["year"]
    keys = first["regions"]["groups"].keys()
    families = measure(samples,keys,lambda key,d,r,l,t:t["regions"]["groups"][key]["samples"])
    for arms in samples.values():
        for player in arms.values():
            for k,q in views(player).items():
                require(keys==q["regions"]["groups"].keys(),"inconsistent labels")
                if k!="moving":
                    shapes.audit(q["scans"])
    sites = measure(samples,shapes.SPECS,
                    lambda key,d,r,l,t:t["scans"][key]["points"] if l!="moving" else None)
    total = measure(samples,["scans"],lambda key,d,r,l,t:
                    sum(v["points"] for v in t["scans"].values()) if l!="moving" else None)
    lengths = measure(samples,["valid",*["n"+str(k) for k in CUTS]],lambda key,d,r,l,t:
                      sum(long_table(row)[key] for row in t["scans"].values()) if l!="moving" else None)
    for row in sites:
        key = row["key"]
        for date,arms in row["samples"].items():
            for role,sets in arms.items():
                for window,numbers in sets.items():
                    numbers["distribution"] = long_table(samples[date][role]["windows"][window]["scans"][key])
    return dict(families=families,scans=sites,combined=total[0],lengths=lengths)


def unclassified(samples,frames,limit=24):
    all_keys = set()
    leftovers = {}
    for date,arms in samples.items():
        for key,player in arms.items():
            actual = frames[date][key]
            for label,view in views(player).items():
                others = frame_check(actual[label],view)
                leftovers[date,key,label] = others
                if key=="A" and label=="year":
                    all_keys.update(others)
    # Restrict to the top locations using both A denominators, then attach R
    # as an independent comparator. No location is selected on R's result.
    def lower_bound(pc):
        return min(Fraction(leftovers[d,"A","year"].get(pc,0)*views(arms["A"])["year"]["observed_ns"],
                            views(arms["A"])["year"]["total"]) for d,arms in samples.items())
    best = sorted(all_keys,key=lambda k:(-lower_bound(k),k))[:limit]
    return measure(samples,best,lambda pc,date,k,label,t:leftovers[date,k,label].get(pc,0))


def bundle(samples,frames,ref):
    summary = named(samples)
    summary.update(historical=old_clocks(ref),other=unclassified(samples,frames))
    return summary
