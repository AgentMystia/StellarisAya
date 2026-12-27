"""Build private native fixture inputs from ordered, independently audited observations."""
from dataclasses import dataclass
from itertools import groupby
import json
from struct import pack

from patcher import ORIGINAL,build
from verification.root_flow import require
from . import flag_page as old


SOURCE=old.HERE.parent/"evidence/flag-windows.json"
STEPS=(31,1801,3451)
LENGTHS=(0,1,2,7,14,38,54,60,337)
OFFSETS=(0,4094)
QUERIES=524288


@dataclass(frozen=True)
class Row:
    words:tuple
    offset:int
    count:int
    key:int
    index:int

    def validate(self):
        require(type(self.count) is int and 0<=self.count<2**32 and
                len(self.words)==(self.count if self.count<2**31 else 0) and len(self.words)<=65536,
                "invalid size")
        require(type(self.offset) is int and 0<=self.offset<4096 and
                all(type(x) is int and 0<=x<65536 for x in (*self.words,self.key)),"invalid address or key")
        require(type(self.index) is int and self.index==(self.words.index(self.key) if self.key in self.words else -1),
                "wrong first match")
        return self

    @property
    def table(self):
        return self.words,self.offset,self.count

    @property
    def result(self):
        return 0 if self.index<0 else (self.index&~255)|1

    @property
    def reads(self):
        return len(self.words) if self.index<0 else self.index+1


def select(rows):
    return [Row(tuple(r["items"]),r["offset"] or 0,r["size"],r["key"],r["observed"]).validate()
            for r in rows if r["global_table"] and r["literal"]]


def recorded(source):
    meta=json.loads(SOURCE.read_bytes())
    stock=meta["runs"][0]
    require(len(meta["runs"])==2 and stock["product"]==ORIGINAL and stock["tag"]=="eq21fO" and
            build.digest(source.read_bytes())==stock["log"],"different recorded workload")
    rows=[json.loads(line) for line in source.read_bytes().splitlines()]
    require(len(rows)==513*len(STEPS),"incomplete recorded windows")
    for i,(step,w) in enumerate(zip(STEPS,stock["windows"],strict=True)):
        data=rows[i*513:(i+1)*513]
        require(data[-1]==dict(kind="window",count=512,first=step,stop=step+100),"wrong endpoint")
        require(all(r["kind"]=="query" and r["index"]==j and step<=r["step"]<step+100
                    for j,r in enumerate(data[:-1])),"wrong source order")
        series=select(data[:-1])
        require(len(series)==w["replay"]["count"]==w["scope"].get("global/literal",0),"coverage")
        yield step,series


def synthetic(off,n,d):
    """Same questions and order as the earlier 300-case trial for a fixed subset."""
    x=27144646^(n<<8)^d
    def draw():
        nonlocal x
        x^=(x<<13)&0xffffffff
        x^=x>>17
        x^=(x<<5)&0xffffffff
        return x
    seq=[]
    keys=tuple(0x1200+j for j in range(n))
    for _ in range(old.N):
        j=n
        if n:
            if d==0:
                j=0
            elif d==1:
                j=n-1
            elif d==3 and draw()&1:
                j=draw()%n
        seq.append(Row(keys,off,n,0x1200+j,-1 if j==n else j))
    require(sum(r.result for r in seq)==old.expected(n,d),"old control")
    return seq


def tasks(pairs):
    for first,series in pairs:
        if not series:
            continue
        yield "live/"+str(first),series
    for n in LENGTHS:
        for off in OFFSETS:
            for d,label in enumerate(old.SHAPES):
                yield f"control/{off}/{n}/{label}",synthetic(off,n,d)


def signature(label,rows):
    require(rows,"empty series")
    return dict(name=label,calls=len(rows),answer=sum(r.result for r in rows),
                reads=sum(r.reads for r in rows),spans=sum(1 for _ in groupby(rows,key=lambda x:x.table)),
                hits=sum(r.index>=0 for r in rows),first=sum(r.index==0 for r in rows),
                affected=sum(r.reads-(r.index>=0) for r in rows),
                changes_page=sum(r.offset+2*r.reads>4096 for r in rows),
                total=len(rows)*((QUERIES+len(rows)-1)//len(rows)))


def header(pairs):
    tables={}
    declarations=[]
    all_series=[]
    records=[]
    for label,inputs in tasks(pairs):
        name="s"+str(len(records))
        spans=[]
        for table,group in groupby(inputs,key=lambda x:x.table):
            if table not in tables:
                words,off,count=table
                tag=tables[table]="a"+str(len(tables))
                data=pack(f"<{len(words)}H",*words) or b"\0"
                content=",".join(map(str,data))
                declarations.append(f"_Alignas(4096) static const unsigned char {tag}[]={{[{off}]={content}}};")
            else:
                tag=tables[table]
                words,off,count=table
            qname=name+"q"+str(len(spans))
            queries=[(q.key,q.validate().result) for q in group]
            values=",".join(f"{{{x},{y}}}" for x,y in queries)
            declarations.append(f"static const Query {qname}[]={{{values}}};")
            spans.append(f"{{{tag}+{off},{off},{count}u,{qname},{len(queries)}}}")
        declarations.append(f"static const Span {name}[]={{{','.join(spans)}}};")
        item=signature(label,inputs)
        records.append(item)
        all_series.append(f"{{{name},{len(spans)},{len(inputs)},{item['answer']}ull}}")
    declarations.append("static const Series series[]={"+",".join(all_series)+"};")
    require(len({r["name"] for r in records})==len(records),"duplicate series")
    data=("\n".join([f"#define QUERIES {QUERIES}u",*declarations])+"\n").encode()
    return data,records
