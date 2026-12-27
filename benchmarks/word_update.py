"""Same-RVA native benchmark of the complete state update function."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from elftools.elf.elffile import ELFFile
from patcher import ORIGINAL
from verification.word_update import START, END, FLAGS, digest, experiment, require


HERE = Path(__file__).resolve().parent
PLAN = HERE/"word_update_plan.zh-CN.md"
RUNNER = HERE/"word_update.cpp"
SIZES = (0,1,2,3,4,5,7,8,9,12,15,16,17,31,32,63,64,128,255,256,512,1024,4096,16384)
MIX = (0,1,2,3,4,5,7,8,9,15,16,17,31,64,128,256)
NAMES = tuple(str(n) for n in SIZES) + ("offset1", "offset63", "buffer1", "buffer2", "buffer3", "mixed")
ORDERS = ("ORAB", "BARO", "RABO", "OBAR", "ABOR", "ROBA", "BORA", "AROB")


def tasks(index):
    seq = list(range(len(NAMES)))
    if index == 255:
        return seq
    start = (index//2*7) % len(seq)
    order = seq[start:]+seq[:start]
    return order[::-1] if index%2 else order


def work(name):
    n = int(name) if name.isdecimal() else 64
    calls = 65536 if name == "mixed" else max(256, min(262144, -(-2097152//max(1, n))))
    buf = int(name[-1]) if name.startswith("buffer") else 0
    lengths = MIX if name == "mixed" else (n,)*4
    # A complete cycle consumes a multiple of four bytes. Track the
    # residual count, not the number of updates from completed prefixes.
    sizes = lengths*4
    words = []
    for length in sizes:
        words.append(max(0, length-((-buf)&3))//4)
        buf = (buf+length)&3
    rounds, residual = divmod(calls, len(sizes))
    return (calls, rounds*sum(sizes)+sum(sizes[:residual]),
            rounds*sum(words)+sum(words[:residual]))


def inputs(folder,keys=FLAGS,plan=PLAN):
    names = ("proof.json", *keys, *(label+".parent" for label in keys))
    return {p: digest((folder/p).read_bytes()) for p in names} | dict(
        plan=digest(plan.read_bytes()), runner=digest(RUNNER.read_bytes()))


def launch(folder, key, index):
    out = subprocess.check_output([str(folder/key), str(index)], text=True, timeout=20)
    records = {}
    for expected, line in zip(tasks(index), out.splitlines(), strict=True):
        task, calls, size, words, first, last, ns = map(int, line.split())
        require(task == expected and (ns > 0) == (index != 255), "native task order")
        name = NAMES[task]
        require((calls, size, words) == work(name), "different work", name)
        records[name] = (dict(calls=calls, size=size, words=words, first=first, last=last), ns)
    return records


def build(stock, folder):
    proof = experiment(stock.read_bytes(), folder)
    native(folder,proof,FLAGS,PLAN)


def native(folder,proof,keys,plan):
    common = set()
    states = None
    for key in keys:
        asm = f"""
            .section .parent,"ax",@progbits
            .global word_update
            word_update:
            .incbin "{key}.parent"
            .section .note.GNU-stack,"",@progbits
        """
        (folder/(key+".S")).write_text(asm)
        subprocess.run(["g++", "-std=c++20", "-Wall", "-Wextra", "-Werror", "-O2", "-no-pie",
                        "-Wl,--build-id=none", f"-Wl,--section-start=.parent={START:#x}",
                        RUNNER, key+".S", "-o", key], cwd=folder, check=True)
        binary = (folder/key).read_bytes()
        elf = ELFFile(BytesIO(binary))
        parent = elf.get_section_by_name(".parent")
        require(parent["sh_addr"] == START and parent.data_size == END-START and
                digest(parent.data()) == proof["variants"][key]["parent"] and
                any(p["p_type"] == "PT_LOAD" and p["p_flags"] == 5 and p.section_in_segment(parent)
                    for p in elf.iter_segments()), "native interval", key)
        common.add(digest(b"".join(s.data() for s in elf.iter_sections()
                                  if s["sh_flags"] & 2 and s.name != ".parent")))
        observed = {name: state for name, (state, _) in launch(folder, key, 255).items()}
        if states is None:
            states = observed
        require(observed == states, "preflight state mismatch", key)
    require(len(common) == 1, "runner mismatch")
    meta = dict(files=inputs(folder,keys,plan), states=states, common=common.pop())
    (folder/"inputs.json").write_text(json.dumps(meta, indent=1)+"\n")
    print("Verified", len(meta["states"]), "tasks per version.", proof["parent"])


def measure(folder, cpu, *, keys=FLAGS, orders=ORDERS, plan=PLAN):
    meta = json.loads((folder/"inputs.json").read_bytes())
    require(meta["files"] == inputs(folder,keys,plan), "changed input or plan")
    os.sched_setaffinity(0, {cpu})
    require(os.sched_getaffinity(0) == {cpu}, "pinning")
    model = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                 if line.startswith("model name"))
    records = []
    with (folder/"runs.jsonl").open("x") as stream:
        for index, order in enumerate(orders):
            for key in order:
                result = launch(folder, key, index)
                row = dict(index=index, version=key, ns={k: x[1] for k, x in result.items()})
                stream.write(json.dumps(row)+"\n")
                stream.flush()
                require({k: x[0] for k, x in result.items()} == meta["states"], "changed output", key)
                records.append(row)
    require(meta["files"] == inputs(folder,keys,plan), "runner changed")
    result = dict(meta, cpu=cpu, model=model, records=records,
                  proof=json.loads((folder/"proof.json").read_bytes()))
    summary(result,keys=keys,orders=orders,plan=plan)
    with (folder/"results.json").open("x") as stream:
        text = json.dumps(result, separators=(",", ":")).replace('},{"index"', '},\n{"index"')
        stream.write(text+"\n")
    print("Recorded", len(records), "processes on CPU", cpu)


def summary(result, *, keys=FLAGS, orders=ORDERS, plan=PLAN):
    require(result["files"]["plan"] == digest(plan.read_bytes()) and
            result["files"]["runner"] == digest(RUNNER.read_bytes()), "different plan or runner")
    variants = result["proof"]["variants"]
    require(variants["O"]["image"] == ORIGINAL and set(variants) == set(keys) and
            all(variants[k]["parent"] == result["files"][k+".parent"] for k in keys),
            "different parent bytes")
    require(list(result["states"]) == list(NAMES) and len(result["records"]) == 32, "task set")
    ns = {key: {k: [] for k in keys} for key in NAMES}
    for j, row in enumerate(result["records"]):
        i, pos = divmod(j, 4)
        key = orders[i][pos]
        require(row["version"] == key and row["index"] == i and
                list(row["ns"]) == [NAMES[x] for x in tasks(i)], "process order", j)
        for name, value in row["ns"].items():
            require(value > 0, "invalid duration")
            ns[name][key].append(value)
    answer = {}
    for name, values in ns.items():
        case = result["states"][name]
        require(tuple(case[k] for k in ("calls", "size", "words")) == work(name), "work", name)
        require(all(len(v) == 8 for v in values.values()), "missing observation")
        spread = {k: 100*(max(v)-min(v))/median(v) for k, v in values.items()}
        answer[name] = {}
        for key, obs in values.items():
            changes = [100*(v/o-1) for v, o in zip(obs, values["O"], strict=True)]
            pct = median(changes)
            direction = "mixed"
            if abs(pct) > max(spread[key], spread["O"]) and all(v*pct > 0 for v in changes):
                direction = "faster" if pct < 0 else "slower"
            answer[name][key] = dict(ns=median(obs)/case["calls"], tail=max(obs)/case["calls"],
                                    spread=spread[key], changes=changes, pct=pct, direction=direction)
    return answer


def report(data):
    scores = summary(data)
    print("case          O ns      R ns      A ns      B ns    R/O %    A/O %    B/O %   R A B")
    for name, row in scores.items():
        variants = [row[k] for k in "RAB"]
        times = "".join(f'{row[k]["ns"]:10.3f}' for k in FLAGS)
        pct = "".join(f'{x["pct"]:+9.2f}' for x in variants)
        print(f"{name:10s}{times}{pct}   " + " ".join(x["direction"] for x in variants))
    for key in "RAB":
        count = Counter(v[key]["direction"] for v in scores.values())
        large = median(scores[str(n)][key]["pct"] for n in SIZES if n >= 32)
        print(key, dict(count), "median change for lengths >=32", round(large, 3))


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stage", choices=("build", "time", "report", "replay"))
    cli.add_argument("path", type=Path)
    cli.add_argument("--stock", type=Path, default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--cpu", type=int, default=31)
    args = cli.parse_args()
    path = args.path.resolve()
    if args.stage == "build":
        build(args.stock, path)
    elif args.stage == "time":
        measure(path, args.cpu)
    elif args.stage == "replay":
        data = json.loads((path/"results.json").read_bytes())
        log = [json.loads(x) for x in (path/"runs.jsonl").read_text().splitlines()]
        require(log == data["records"] and data["files"] == inputs(path) and
                data["states"] == json.loads((path/"inputs.json").read_bytes())["states"] and
                data["proof"] == json.loads((path/"proof.json").read_bytes()), "original record mismatch")
        report(data)
    else:
        report(json.loads(path.read_bytes()))
