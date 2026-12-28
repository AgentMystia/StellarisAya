"""Execute stock and v30d for each compatible order of the observed 57 calls.

Each operand trace supplies a witness, not an assertion that the operating
system selected that particular instruction order. Each worker has private
registers and stack. Only the counter and its fixed stream are shared.
"""
from argparse import ArgumentParser
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack

import unicorn as uc
from patcher import ORIGINAL, motion_local
from . import blocks, opening_assignment as calls, opening_stores as stores
from .root_flow import require


FILE = calls.HERE/"v30d/workers.json"
STORE = stores.POSITION-2


def step(state, start, stop):
    state.cpu.emu_start(blocks.B+start,blocks.B+stop,count=128)
    require(state.cpu.reg_read(blocks.REG["rip"]) == blocks.B+stop, "wrong continuation")
    return tuple(state.cpu.reg_read_batch(tuple(blocks.REG.values())))


def replay(image, mapping, run):
    """Observe a real CALL before its store, after its store, and on return."""
    work, _, _ = calls.verify_history(run, mapping)
    row = run["counter"]
    current, stream = row["start"], row["seed"]
    queue = defaultdict(list)
    for thread, name, wrote, reported, number in row["rows"]:
        queue[thread].append((int(name,16),wrote+current,reported+current,number))
    workers = {k:calls.Draw(image,mapping["linked"]["calls"]) for k in queue}
    result = []
    for k,kind,i,value in run["schedules"]["including_shared"]["schedule"]:
        ret,written,observed,draw = queue[k][i]
        engine = workers[k]
        vm = engine.cpu
        if kind == "read":
            require(current == value and value+1==written, "wrong source counter")
            vm.context_restore(engine.clean)
            vm.mem_write(calls.CELL,pack("<II",current,stream))
            regs = blocks.registers(Random(ret*1000+current))
            wrapped = engine.targets[ret] == stores.CALLER
            regs["rdi"] = blocks.HEAP if wrapped else calls.CELL
            for key,v in regs.items():
                vm.reg_write(blocks.REG[key],v)
            engine.accesses.clear()
            state = step(engine,ret-5,STORE)
            expected = [(uc.UC_MEM_WRITE,blocks.SP-8,8)]
            if wrapped:
                expected.append((uc.UC_MEM_READ,blocks.HEAP+8,8))
            expected.extend([(uc.UC_MEM_READ,calls.CELL,4),(uc.UC_MEM_READ,calls.CELL+4,4)])
            require(engine.accesses==expected and vm.reg_read(blocks.REG["rcx"])==written,
                    "different pre-store state",i)
        elif kind == "write":
            # A different worker may have published since the corresponding read.
            vm.mem_write(calls.CELL,pack("<II",current,stream))
            engine.accesses.clear()
            state = step(engine,STORE,stores.POSITION)
            require(value==written and engine.accesses==[(uc.UC_MEM_WRITE,calls.CELL,4)] and
                    vm.mem_read(calls.CELL,8)==pack("<II",written,stream), "different publication")
            current = written
        else:
            require(kind=="observe" and value==current==observed, "wrong observer response")
            vm.mem_write(calls.CELL,pack("<II",current,stream))
            engine.accesses.clear()
            state = step(engine,stores.POSITION,ret)
            require(engine.accesses==[(uc.UC_MEM_READ,blocks.SP-8,8)] and
                    vm.reg_read(blocks.REG["rax"])==draw and vm.reg_read(blocks.REG["rsp"])==blocks.SP,
                    "different return to receiver",k,i)
        result.append((k,kind,i,ret,value,state,tuple(engine.accesses)))
    require(current==row["stop"] and len(result)==3*row["calls"], "incomplete schedule")
    return tuple(sorted(work)),result


def audit(stock, trial, report):
    require(sha256(stock).hexdigest()==ORIGINAL and
            sha256(trial).hexdigest()==report["product"]==motion_local.PRODUCT, "image identity")
    mapping = calls.executions(stock,trial,calls.archive("v28m-opening"),candidate=motion_local.PRODUCT)
    require(json.loads(json.dumps(mapping))==report["mapping"],"changed receiver mapping")
    rows = report["runs"]
    require([r["tag"] for r in rows]==["eq29wA1","eq29wA2","eq33wL"] and
            [r["image"] for r in rows]==[ORIGINAL,ORIGINAL,motion_local.PRODUCT],"different cohort")
    receipts = {}
    chains = None
    for record in rows:
        first = replay(stock,mapping,record)
        second = replay(trial,mapping,record)
        require(first==second,"same schedule produced different states",record["tag"])
        workers, steps = first
        if chains is None:
            chains = workers
        require(workers==chains,"different thread programs")
        receipts[record["tag"]] = dict(steps=len(steps), trace=calls.digest(steps))
    projections = calls.cross(rows,mapping)
    return dict(replay=receipts, workers=len(chains), programs=calls.digest(chains),
                assignments=[{k:p[k] for k in ("work","target","schedules")} for p in projections])


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stock",type=Path)
    cli.add_argument("product",type=Path)
    cli.add_argument("--runs",type=Path,default=FILE)
    args = cli.parse_args()
    print(json.dumps(audit(args.stock.read_bytes(), args.product.read_bytes(),
                           json.loads(args.runs.read_bytes())), sort_keys=True, indent=1))
