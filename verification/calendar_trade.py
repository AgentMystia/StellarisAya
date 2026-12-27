"""Replay genuine clock requests in the already-audited, unchanged game pages.

The score sign and divisor come from the two independent observed gates.
We do not simulate the high-level calls that produced those inputs.
"""
import json
from pathlib import Path

from . import trade_arithmetic as arithmetic, trade_decision as trade, random_contract
from .change_scope import sha, require
from .stock_closure import identities

SLICES=(0x1959000,0x195b000,0x348d000,0x3497000)
RECORDED=Path(__file__).resolve().parents[1]/"evidence"/"trade-arithmetic.json"


def bind(a,j):
    images = identities(a,j)
    model=trade.Decision(a)
    pages={}
    for pc in SLICES:
        code=a[pc:pc+4096]
        require(len(code)==4096 and code==j[pc:pc+4096] and
                code==model.vm.mem_read(trade.B+pc,4096),"unbound machine-code page")
        pages[hex(pc)]=sha(code)
    # Reject a fixture which can execute outside the verified game ranges.
    executable = sorted((left,right+1) for left,right,perms in model.vm.mem_regions()
                        if perms & trade.uc.UC_PROT_EXEC)
    # Guest stack/data memory may have default permissions; prevent execution
    # before using this model for any captured request.
    for lo,stop in executable:
        if lo in (trade.SP&-4096,trade.HEAP+4096):
            model.vm.mem_protect(lo,stop-lo,trade.uc.UC_PROT_READ|trade.uc.UC_PROT_WRITE)
    executable = sorted((left,right+1) for left,right,perms in model.vm.mem_regions()
                        if perms & trade.uc.UC_PROT_EXEC)
    require(executable==[(trade.B+pc,trade.B+pc+4096) for pc in SLICES],"unexpected executable region")
    ref=json.loads(RECORDED.read_bytes())
    require(a[trade.BEGIN:model.take] == j[trade.BEGIN:model.take] and
            arithmetic.identify(j),"direct clock interval changed")
    core=random_contract.core(a,j)
    digest=sha(json.dumps(core,sort_keys=True).encode())
    expected=ref["rows"]["A"]
    require(digest==expected["core"] and len(core["contracts"])==expected["functions"]
            and core["positions"]==expected["positions"],"different RNG contract")
    proofs=arithmetic.proof()
    require(proofs==ref["proof"],"arithmetic contract")
    exits=arithmetic.exercise(model)
    require(exits==expected["exits"] and model.formulas==expected["fields"],"signed arithmetic")
    report=dict(images=images,pages=pages,core=digest,positions=core["positions"],
                functions=len(core["contracts"]),proofs=proofs,exits=exits,
                actions=model.action_domain())
    return model,report


def observed(events):
    """The observed input and the game's decision must already form a complete pair."""
    result=[]
    require(len(events)%2==0,"unpaired time or gate")
    for before,after in zip(events[::2],events[1::2],strict=True):
        require(before["point"]=="time" and after["point"]=="gate" and
                all(before[k]==after[k] for k in ("day","tick")),"reordered request")
        result.append([before[k] for k in ("day","tick","source","target","seconds")]+
                      [after[k] for k in ("modulus","threshold","remainder","passed")])
    return result


def replay(model, first, other, natural):
    a,b = observed(first),observed(other)
    require(a and a==b and len(natural)==len(a), "clock records differ")
    rows=[]
    for fields,wall in zip(a,natural,strict=True):
        day,tick,source,target,seconds,modulus,threshold,remainder,passed=fields
        require(type(wall) is int and wall>0 and type(passed) is bool, "clock or outcome type")
        values = [model.observe(t,source,target,modulus,threshold) for t in (seconds,seconds+1,wall)]
        actual=values[0]
        require(actual["remainder"]==remainder and actual["passed"] is passed,"different gate")
        rows.append(dict(request=fields[:7],actual=actual,plus_one=values[1],
                         natural_second=wall,natural=values[2]))
    return dict(cases=rows,summary=summary(rows))


def summary(rows):
    result={}
    for key in ("plus_one","natural"):
        changed={}
        for field in ("counter","draw","remainder","passed","next_count"):
            indices=[i for i,item in enumerate(rows) if item["actual"][field]!=item[key][field]]
            changed[field]=dict(count=len(indices),first=indices[0] if indices else None)
        result[key]=changed
    return dict(changed=result,requests=len(rows),
                passed=sum(v["actual"]["passed"] for v in rows),
                different_natural_seconds=sum(v["request"][4]!=v["natural_second"] for v in rows))


def audit(report, pair):
    """Recreate both ordered controller records from the arithmetic and recorded inputs."""
    arms = pair["arms"]
    require(pair["label"] == "verified-2310" and report["trials"] == [x["id"] for x in arms],
            "wrong real clock pair")
    require(report["summary"] == summary(report["cases"]) and
            all(x["sync"]["time_calls"] == len(report["cases"]) == x["sync"]["decisions"] for x in arms),
            "incomplete clock report")
    events = []
    for row in report["cases"]:
        day, tick, source, target, seconds, modulus, threshold = row["request"]
        for label, t in (("actual",seconds), ("natural",row["natural_second"]), ("plus_one",seconds+1)):
            require(row[label] == trade.calculate(t,source,target,modulus,threshold), "wrong decision")
        actual = row["actual"]
        events += [
            dict(point="time",day=day,tick=tick,source=source,target=target,seconds=seconds),
            dict(point="gate",day=day,tick=tick,modulus=modulus,remainder=actual["remainder"],
                 threshold=threshold,passed=actual["passed"])]
    trace = b"".join((json.dumps(event,separators=(",",":"))+"\n").encode() for event in events)
    require(all(x["sync"]["clock_sha256"] == sha(trace) == report["source_sha256"] for x in arms),
            "wrong order or input")
    expected = json.loads(RECORDED.read_bytes())
    model = report["machine"]
    require(model["core"] == expected["rows"]["A"]["core"] and model["proofs"] == expected["proof"] and
            model["positions"] == expected["rows"]["A"]["positions"] and
            model["exits"] == expected["rows"]["A"]["exits"], "changed arithmetic basis")
    return len(events)//2
