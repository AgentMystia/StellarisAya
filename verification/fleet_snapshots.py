"""Inspect numeric Stellaris fleet slots and distinguish omitted fields from zero."""
from collections import Counter
import re

from .change_scope import require,sha
from .stock_closure import canonical

SELECT = {"2320.03.25":(3407,), "2311.01.01":(50332335,268436558,117441763)}
FLEET = b"\nfleet=\n{"
START = re.compile(rb"\n\t(\d+)=(?=\n\t\{|none(?:\n|\Z))")
PARENT = re.compile(rb"\n\t\torder_id=(\d+)(?=\n|\Z)")
CHILD = re.compile(rb"\n\t\t\t\torder_id=(\d+)(?=\n|\Z)")
KIND = re.compile(rb"\n\t\tcurrent_order=\n\t\t\{\n\t\t\t(\w+)=\n\t\t\t\{")


def number(pattern,block):
    m = list(pattern.finditer(block))
    require(len(m)<=1,"ambiguous order number")
    if not m:
        return None
    row,=m
    n=int(row[1])
    require(n<1<<32,"oversized order")
    return [n,row.start(1)]


def parse(raw):
    require(raw.count(FLEET+b"\n")==1,"no unique fleet section")
    lo = raw.index(FLEET)
    stop = raw.index(b"\n}",lo)
    data = raw[lo:stop]
    entries = list(START.finditer(data))
    require(entries and entries[0].start()==len(FLEET) and
            len(entries)==len(re.findall(rb"\n\t[^\t\n{}]",data)),"malformed slots")
    result = {}
    for i,entry in enumerate(entries):
        ident = int(entry[1])
        slot = ident&0xffffff
        require(slot not in result and ident<1<<32,"duplicate slot or invalid generation")
        end = entries[i+1].start() if i+1<len(entries) else len(data)
        block = data[entry.end():end]
        filled = block!=b"none"
        item = dict(ident=ident,occupied=filled,block=sha(block))
        if filled:
            require(block.startswith(b"\n\t{") and block.endswith(b"\n\t}") and
                    block.count(b"\n\t}")==1,"malformed object")
            parent = number(PARENT,block)
            require(block.count(b"\n\t\torder_id=")==int(parent is not None),"invalid next order")
            child = head = None
            if b"\n\t\tcurrent_order=" in block:
                require(block.count(b"\n\t\tcurrent_order=")==1,"ambiguous command")
                m=KIND.search(block)
                require(m is not None,"unknown current order shape")
                head=m[1].decode("ascii")
                part=block[m.start():block.index(b"\n\t\t}",m.start())]
                child=number(CHILD,part)
                require(part.count(b"\n\t\t\t\torder_id=")==int(child is not None),"invalid command ID")
                if child:
                    child[1]+=m.start()
            item.update(next=parent,current=child,kind=head)
            for key in ("next","current"):
                if item[key]:
                    item[key][1]+=lo+entry.end()
                    n,offset=item[key]
                    require(raw[offset:offset+len(str(n))]==str(n).encode(),"wrong field offset")
        result[slot]=item
    return result,dict(gamestate=sha(raw),fleet=sha(raw[lo:stop+2]),slots=len(entries),
                       occupied=sum(r["occupied"] for r in result.values()),order=sha(canonical(list(result))))


def target(table,ident):
    row=table.get(ident&0xffffff)
    if row is None:
        return dict(state="absent")
    return dict(state=("empty" if not row["occupied"] else "exact" if row["ident"]==ident else "other"),**row)


def field(record,key):
    item=record[key]
    return item[0] if item else None


def compare(left,right):
    changed=Counter()
    first={}
    def note(key,slot):
        changed[key]+=1
        first.setdefault(key,slot)
    for slot in dict.fromkeys([*left,*right]):
        a,b=left.get(slot),right.get(slot)
        if a is None or b is None:
            note("unpaired",slot)
        elif a["ident"]!=b["ident"]:
            note("generation",slot)
        elif a["occupied"]!=b["occupied"]:
            note("occupancy",slot)
        elif not a["occupied"]:
            note("both_empty",slot)
        else:
            note("both_live",slot)
            if a["block"]!=b["block"]:
                note("live_bytes",slot)
            if a["kind"]!=b["kind"]:
                note("kind",slot)
            for key in ("next","current"):
                if field(a,key)!=field(b,key):
                    note(key,slot)
    return dict(union=len(left.keys()|right.keys()),counts=dict(changed),first=first)


def pair(date,x,y):
    (a,meta),(b,other)=map(parse,(x,y))
    return dict(archives=[meta,other],differences=compare(a,b),
                targets={str(k):[target(t,k) for t in (a,b)] for k in SELECT[date]})


def audit(records,pairs):
    selected = {arm["saves"]["ayastart"]["date"]:trial["arms"] for trial in pairs
                for arm in trial["arms"][:1] if arm["saves"]["ayastart"]["date"] in SELECT}
    require(set(records)==set(selected)==set(SELECT),"unverified late fleet dates")
    for date,record in records.items():
        arms = selected[date]
        require(record["runs"]==[r["id"] for r in arms] and
                set(record["frames"])==set(arms[0]["saves"])|{"ayabase"},"unexpected archive set")
        for name,r in record["frames"].items():
            archive = r["archives"]
            for meta,side in zip(archive,arms,strict=True):
                require(0<=meta["occupied"]<=meta["slots"] and
                        (meta==archive[0] if name=="ayabase" else
                         meta["gamestate"]==side["saves"][name]["gamestate"]),"invalid archive identity")
            delta = r["differences"]
            counts = Counter(delta["counts"])
            require(sum(counts[k] for k in ("unpaired","generation","occupancy","both_live","both_empty"))==
                    delta["union"] and
                    sum(y["slots"] for y in archive)==2*delta["union"]-counts["unpaired"] and
                    set(delta["first"])==set(counts) and all(q>0 for q in counts.values()) and
                    max(counts[k] for k in ("next","current","kind"))<=counts["live_bytes"]<=counts["both_live"],
                    "incomplete matched slots")
            if archive[0]["gamestate"]==archive[1]["gamestate"]:
                require(archive[0]==archive[1] and set(counts)<={"both_live","both_empty"},"false delta")
            require(set(r["targets"])==set(map(str,SELECT[date])),"missing watched slot")
            for ident,states in r["targets"].items():
                require(len(states)==2,"missing fleet side")
                for st in states:
                    if st["state"]=="absent":
                        require(st==dict(state="absent"),"absent with object")
                        continue
                    value = int(ident)
                    require((st["ident"]&0xffffff)==(value&0xffffff) and
                            st["state"]==("empty" if not st["occupied"] else
                                          "exact" if st["ident"]==value else "other"),
                            "wrong fleet generation")
                    if st["occupied"]:
                        for k in ("current","next"):
                            if st[k] is not None:
                                require(0<=st[k][0]<2**32 and st[k][1]>0,"wrong order field")
    return sum(len(v["frames"]) for v in records.values())
