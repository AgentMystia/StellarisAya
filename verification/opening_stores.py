"""Independently check per-thread post-increment values at the opening tick."""
from collections import Counter,defaultdict
from hashlib import sha256
from struct import unpack_from

from patcher import ORIGINAL,V24T,angle_product,motion_local
from . import random_contract as contract,random_event_fixture as formula
from .root_flow import require

BEGIN=0x3497a90
CALLER=0x34361b0
POSITION=0x3497acc
MASK=2**32-1


def functions(raw,image,sites,*,candidate=V24T):
    require(candidate in (V24T,angle_product.PRODUCT,motion_local.PRODUCT) and sha256(raw).hexdigest()==ORIGINAL and
            sha256(image).hexdigest()==candidate,"input identity")
    for a,b in ((BEGIN,0x3497ad4),(CALLER,0x34361c1)):
        require(raw[a:b]==image[a:b],"different word implementation")
    require(contract.expect(image,CALLER,"mov eax, 0x32c","add rax, qword ptr [rdi + 8]",
                            "mov rdi, rax","jmp 0x3497a90")==0x34361c1,"wrapper")
    require(contract.expect(image,BEGIN,"mov ecx, dword ptr [rdi]")==BEGIN+2 and
            contract.expect(image,0x3497ac7,"add ecx, 1","mov dword ptr [rdi], ecx")==POSITION and
            contract.expect(image,POSITION,"and eax, 0x7ffffffe","xor eax, edx","ret")==0x3497ad4,
            "write position or returned registers")
    result={}
    for site in sorted(sites):
        require(image[site-5]==0xe8 and image[site-5:site]==raw[site-5:site],"unexpected return address")
        dst=site+unpack_from("<i",image,site-4)[0]
        require(dst in (BEGIN,CALLER) and contract.expect(image,site-5,f"call {dst:#x}")==site,
                "unrecognized direct call",hex(site))
        result[hex(site)]=hex(dst)
    return dict(position=hex(POSITION),calls=result,
                arithmetic=contract.derive_word(image,BEGIN,True,True))


def check_sample(previous,stream,x,y):
    require(all(type(v) is int and 0<=v<=MASK for v in (previous,stream,x,y)),"word size")
    actual=formula.word(previous,stream)
    require(y==x>>8 and x^y==actual and not x&1,"registers before mask")
    result=(x&0x7ffffffe)^y
    require(result==actual&0x7fffffff,"returned word")
    return result


def parse(data,start,stop,seed):
    ids={1:0}
    events=[]
    workers=Counter()
    sites=Counter()
    by_value=defaultdict(list)
    for line in data.splitlines():
        tid,ret,wrote,sampled,stream,x,y=(int(v,0) for v in line.split())
        require(tid>0 and 0<ret<1<<32 and stream==seed and 0<=wrote<=MASK and
                0<=sampled<=MASK,"observation fields")
        draws=check_sample((wrote-1)&MASK,stream,x,y)
        thread=ids.setdefault(tid,len(ids))
        name=hex(ret)
        by_value[wrote].append(len(events))
        events.append([thread,name,wrote-start,sampled-start,draws])
        workers[thread]+=1
        sites[name]+=1
    require(events,"empty write log")
    dup={str(v-start):idx for v,idx in sorted(by_value.items()) if len(idx)>1}
    for idx in dup.values():
        require(len({events[i][-1] for i in idx})==1,"equal old count did not give equal return")
    return dict(start=start,stop=stop,step=stop-start,seed=seed,rows=events,calls=len(events),
                workload={str(k):n for k,n in workers.items()},workers=len(workers.keys()-{0}),
                sites=dict(sites),duplicates=dup,distinct_values=len(by_value),
                different_shared=sum(w!=v for _,_,w,v,_ in events),sha256=sha256(data).hexdigest(),
                contiguous=sorted(by_value)==list(range(start+1,stop+1)) if 0<=stop-start<=len(events) else False)


def schedules(row):
    from .publication_orders import solve,validate
    writes,reads=defaultdict(list),defaultdict(list)
    initial,final=row["start"],row["stop"]
    for worker,_,value,sample,_ in row["rows"]:
        writes[worker].append(initial+value)
        reads[worker].append(initial+sample)
    result={}
    for key,observations in (("writes",None),("including_shared",dict(reads))):
        report=solve(initial,dict(writes),final,observations=observations)
        if report["possible"]:
            validate(initial,dict(writes),final,report,observations=observations)
        result[key]=report
    return result
