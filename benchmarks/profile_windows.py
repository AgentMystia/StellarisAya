"""Keep wall-sampled main-thread PCs, lost intervals and UI phases separate."""
from bisect import bisect_right
from collections import Counter
from .controlled_history import require

PERIOD = 503000
DESIGN = {"2307.03.17":150, "2311.01.01":280}


def bounds(date, start, end, sampler_start, sampler_end):
    require(date in DESIGN and 0 < sampler_start <= start < end, "invalid annual interval")
    require(sampler_start < sampler_end <= sampler_start+1800*10**9, "invalid sampling bounds")
    return {"fixed": (start,min(end,start+DESIGN[date]*10**9)), "year":(start,end)}


def parts(polls, start, end):
    """Conservative brackets. Never reconstruct a game step by interpolation."""
    prior = None
    out = []
    for row in polls:
        a,b = row["begin"],row["end"]
        state = row["state"]
        require(start <= a <= b <= end and (state["ai"],state["workers"])==(1,0),
                "invalid poll")
        point = state["day"]*10+state["tick"]
        if prior is not None:
            high,when = prior
            require(high <= a, "overlapping poll read")
            if a > high:
                label = ("advanced" if point>when else "same" if point==when else "reversed")
                out.append((high,a,label))
        prior = b,point
    return out


def divide(points, segments):
    starts = []
    last = 0
    for a,b,name in segments:
        require(last<=a<b, "overlapping phase spans")
        starts.append(a)
        last = b
    categories = Counter()
    moving = []
    for sample in points:
        t = sample[0]
        j = bisect_right(starts,t)-1
        label = segments[j][2] if j>=0 and t<segments[j][1] else "outside"
        categories[label] += 1
        if label == "advanced":
            moving.append(sample)
    require(sum(categories.values())==len(points), "phase coverage")
    return dict(categories),moving


def account(points, interval, active):
    """Use half-open windows. Timer overruns need not align to a clip boundary."""
    lo,hi = interval
    start,stop = active
    require(0 < start <= lo < hi and stop > lo and points, "empty sample interval")
    previous = 0
    longest = 0
    missed = 0
    for ts,ip,lost in points:
        require(type(ts) is int and type(ip) is int and type(lost) is int and
                lo <= ts < min(hi,stop) and previous < ts and ip > 0 and lost >= 0,
                "invalid or reordered sample")
        longest = max(longest, ts-(previous or lo))
        previous = ts
        missed += lost
    return dict(total=len(points),span_ns=hi-lo,observed_ns=min(stop,hi)-lo,
                complete=stop>=hi,unobserved_ns=max(0,hi-stop),overruns=missed,
                nominal=(min(stop,hi)-lo)//PERIOD,first_ns=points[0][0]-lo,
                last_ns=previous-lo,longest_gap_ns=max(longest,min(stop,hi)-previous))


def check_groups(main, modules, classification, denominator):
    """Include helper costs and unknown modules in the denominator exactly once."""
    require(0 < main==modules["stellaris"] <= denominator==sum(modules.values()), "module coverage")
    groups = classification["groups"]
    totals = Counter()
    for item in classification["detail"].values():
        totals[item["family"]] += item["samples"]
    require(set(groups)==set(totals) and all(x["samples"]==totals[k]==
            x.get("original_region",0)+x.get("helper",0) for k,x in groups.items()),
            "duplicated or missing helper work")
    require(sum(totals.values()) <= main, "double attribution")
    return dict(denominator=denominator,in_groups=sum(totals.values()),
                remaining_main=main-sum(totals.values()),external=denominator-main)


def boundary(polls,start,end,stop):
    """Nearest whole observations to a window endpoint. No interpolation."""
    require(start<stop<=end,"invalid clip")
    parts(polls,start,end)
    near={}
    for i,row in enumerate(polls):
        if row["end"]<=stop:
            label="before"
        elif row["begin"]>=stop:
            if "following" in near:
                break
            label="following"
        else:
            label="overlap"
        near[label]=dict(index=i,lo=row["begin"]-start,hi=row["end"]-start,
                         day=row["state"]["day"],tick=row["state"]["tick"])
    validate_boundary(near,len(polls),end-start,stop-start)
    return near


def validate_boundary(near,size,total,cut):
    allowed=("before","overlap","following")
    require(size>0 and near and set(near)<=set(allowed) and 0<cut<=total,"missing observations")
    prev=None
    for k in allowed:
        if k not in near:
            continue
        p=near[k]
        require(0<=p["index"]<size and 0<=p["lo"]<=p["hi"]<=total,
                "unexpected sample coordinates")
        if prev is not None:
            require(prev["index"]+1==p["index"] and prev["hi"]<=p["lo"],"skipped observation")
        prev=p
        require((p["hi"]<=cut if k=="before" else p["lo"]>=cut if k=="following"
                 else p["lo"]<cut<p["hi"]),"wrong probe boundary")
    require("before" in near or min(v["index"]for v in near.values())==0,"missing earlier state")
    require("following" in near or max(v["index"]for v in near.values())==size-1,"missing later state")
