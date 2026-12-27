"""Isolate caller slot and input ordering without moving the three game blocks."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
from random import Random
from statistics import median
from struct import unpack_from
import subprocess

from elftools.elf.elffile import ELFFile

from verification import piecewise_native
from verification.root_flow import LOOPS, require
from . import compact_roots as bench, guarded_roots as prior


HERE = Path(__file__).resolve().parent
PLAN = HERE/"root_order_plan.zh-CN.md"
OLD = HERE/"guarded_roots.json"
LABELS = prior.LABELS
MAPS = ("abc", "acb", "bca", "bac", "cab", "cba")
ORDERS = tuple((m, d, tuple(LABELS[(k+i)%4] for k in ((0,1,3,2) if not d else (2,3,1,0))))
               for m, i in zip(MAPS, (0,1,2,3,1,0), strict=True) for d in (0,1))
WINDOWS = ("shuffle", "grouped", "inverse", "descending")
EXTRA = ("ordered", "sequence", "alternating", "reshuffle")
BASE = (1,0,3,6,9,25,37,511,1<<20,(1<<32)-17,(1<<32)+71,100004**2,
        (3<<32)+9,(1<<35)+7,(1<<62)+3,(1<<63)+1)


def datasets():
    rng = Random(271446461)
    def shuffled(seq):
        vals = list(seq)
        rng.shuffle(vals)
        return vals
    rows = {}
    for i, rank in enumerate(((0,1), (1,0,1,1), (2,3), (3,4), (4,5), (5,6), (6,7), (7,6,3,2))):
        rows["lead"+str(i)] = (list(rank)*(256//len(rank)), 2048)
    rows["lead_mix"] = (shuffled(list(range(8))*32), 2048)
    window = shuffled(list(range(8,32))*10)
    for key, vals in zip(WINDOWS, (window, sorted(window), window[::-1], list(range(31,7,-1))*10), strict=True):
        rows[key] = vals, 1024
    rows["next"] = shuffled(range(32,260)), 512
    rows["switch"] = shuffled(range((1<<35)-112,(1<<35)+112)), 256
    index = shuffled(list(range(16))*13)
    for mask in range(8):
        domain = list(BASE)
        if not mask & 1:
            domain[4:6] = [63,64]
        if not mask & 2:
            domain[-2] = 100000**2
        if not mask & 4:
            domain[-1] = 1 << 40
        rows[f"mix{mask}"] = [domain[i] for i in index], 256
    full = list(BASE)*13
    seq = sorted(BASE)
    alternate = [x for pair in zip(seq[:8],seq[::-1][:8],strict=True) for x in pair]*13
    for key, vals in zip(EXTRA,(sorted(full),full,alternate,shuffled(full)),strict=True):
        rows[key] = vals, 256
    require(len(rows) == 27 and sum(len(seq) for seq,_ in rows.values()) == 6212, "size")
    require(all(bench.calculate(n, "stock")[0] is not None for seq,_ in rows.values() for n in seq),
            "unexpected signed fault")
    return rows


def executable(data):
    return {s["p_vaddr"]:s.data() for s in ELFFile(BytesIO(data)).iter_segments() if s["p_type"]=="PT_LOAD"}


def relink(root, key, mapping):
    src = root/key
    name = key+"_"+mapping
    dest = root/name
    dest.mkdir(mode=0o700)
    assembly = (src/"sites.S").read_text()
    for site, actual in zip("abc", mapping, strict=True):
        old = "jmp gate_root_"+site
        require(assembly.count(old) == 1, "wrapper dispatch")
        assembly = assembly.replace(old,"jmp _dispatch_"+actual)
    (dest/"sites.S").write_text(assembly.replace("_dispatch_","gate_root_"))
    subprocess.run(["gcc","-c","sites.S","-o","sites.o"],cwd=dest,check=True)
    subprocess.run(["ld","--build-id=none","-T",src/"link.ld","sites.o",root/"stock/runner.o",
                    "-o","fixture"],cwd=dest,check=True)
    data = (dest/"fixture").read_bytes()
    fresh = executable(data)
    expected = executable((src/"fixture").read_bytes())
    clock = bytearray(expected[0x6000000])
    for i, actual in enumerate(mapping):
        offset = 0x24+32*i
        require(clock[offset] == 0xe9 and
                0x6000000+offset+5+unpack_from("<i",clock,offset+1)[0] == LOOPS[bench.SITES[i]][1],
                "wrapper location")
        target = LOOPS["root_"+actual][1]
        clock[offset+1:offset+5] = (target-(0x6000000+offset+5)).to_bytes(4,"little",signed=True)
    expected[0x6000000] = bytes(clock)
    require(expected == fresh, "non-dispatch change", name)
    return name, dict(executable=bench.digest(data), runner=bench.digest(clock))


def build(root):
    root.mkdir(mode=0o700,parents=True)
    source, tasks = bench.table(datasets(),{})
    paths = prior.sources(root)
    old = json.loads(OLD.read_bytes())
    require({v["values"] for v in tasks.values()}.isdisjoint(
            v["values"] for v in old["cases"].values()), "repeat of an existing group")
    bases, images = {}, {}
    for key in LABELS:
        path = paths[key]
        data = path.read_bytes()
        require(bench.digest(data)==prior.IMAGES[key], "source")
        if key in LABELS[:2]:
            rec = bench.assemble(root/key,key,data,source)
        else:
            proof = json.loads((path.parent/"proof.json").read_bytes())
            rec = piecewise_native.fixture(root,key,path,data,proof["layout"]["roots"])
        bases[key] = rec
        old_fixture = (root.parent/"guarded-series1"/key/"fixture").read_bytes()
        require(bench.digest(old_fixture)==old["images"][key]["executable"] and
                rec["regions"]==old["images"][key]["regions"],"prior executable")
        before = executable(old_fixture)
        after = executable((root/key/"fixture").read_bytes())
        a, b = before.pop(0x6000000), after.pop(0x6000000)
        require(before == after and len(a)==len(b) and a[:0x580]==b[:0x580], "clock instruction change")
        for mapping in MAPS:
            name, item = relink(root,key,mapping)
            images[name] = item
    meta = dict(plan=bench.digest(PLAN.read_bytes()), old=bench.digest(OLD.read_bytes()),
                bases=bases, images=images, cases=tasks, orders=ORDERS)
    for key in images:
        bench.launch(root,meta,key,255)
    with (root/"inputs.json").open("x") as out:
        json.dump(meta,out,indent=1)
        out.write("\n")
    prepared(root)
    print("verified",len(images),"mapped fixtures")


def verify(data):
    require(data["plan"]==bench.digest(PLAN.read_bytes()) and data["old"]==bench.digest(OLD.read_bytes())
            and data["orders"]==json.loads(json.dumps(ORDERS)), "plan or order")
    cases = bench.table(datasets(),{})[1]
    require(list(data["cases"])==list(cases) and data["cases"]==cases, "inputs changed")
    require(set(data["images"])=={k+"_"+m for k in LABELS for m in MAPS},"permutations")
    require({k:v["image"] for k,v in data["bases"].items()}==prior.IMAGES,"images")
    baseline = json.loads(OLD.read_bytes())
    for label in LABELS:
        require(data["bases"][label]["regions"] == baseline["images"][label]["regions"],
                "different code range",label)
    for m in MAPS:
        require(len({data["images"][k+"_"+m]["runner"] for k in LABELS})==1,"clocks differ")
    return [s+"/"+k for k in cases for s in LOOPS]


def prepared(root):
    data = json.loads((root/"inputs.json").read_bytes())
    verify(data)
    for k,info in (data["images"] | data["bases"]).items():
        require(bench.digest((root/k/"fixture").read_bytes()) == info["executable"], "fixture changed", k)
    return data


def validate(data):
    keys = verify(data)
    require(data["cpu"]==31 and len(data["records"])==48, "process count")
    for i, rec in enumerate(data["records"]):
        turn, idx = divmod(i,4)
        mapping,direction,roles = ORDERS[turn]
        require((rec["mapping"],rec["direction"],rec["label"])==(mapping,direction,roles[idx])
                and list(rec["ns"])==(keys[::-1] if direction else keys)
                and all(t>0 for t in rec["ns"].values()),"order or time",i)


def measure(root):
    meta = prepared(root)
    os.sched_setaffinity(0,{31})
    require(os.sched_getaffinity(0)=={31}, "pinning")
    rows = []
    with (root/"runs.jsonl").open("x") as out:
        for m, d, labels in ORDERS:
            for label in labels:
                ns = bench.launch(root,meta,label+"_"+m,d)
                entry = dict(mapping=m,direction=d,label=label,ns=ns)
                out.write(json.dumps(entry)+"\n")
                out.flush()
                rows.append(entry)
    data = dict(meta,cpu=31,records=rows)
    validate(data)
    with (root/"results.json").open("x") as out:
        out.write(json.dumps(data,separators=(",",":")).replace('},{"mapping"', '},\n{"mapping"')+"\n")
    print("recorded",len(rows),"processes")


def cells(data):
    """Keep the actual target, separate from the caller slot logged by C."""
    validate(data)
    rows = {}
    for j, record in enumerate(data["records"]):
        turn = j//4
        mapping, direction, _ = ORDERS[turn]
        order = list(record["ns"])
        for pos, key in enumerate(order):
            slot, case = key.split("/")
            info = data["cases"][case]
            actual = mapping["abc".index(slot[-1])]
            target = (record["label"], turn, actual, case)
            prior_slot = order[pos-1].split("/")[0][-1] if pos else None
            predecessor = mapping["abc".index(prior_slot)] if prior_slot else None
            require(target not in rows,"duplicate cell")
            rows[target] = dict(slot=slot[-1], before=predecessor, direction=direction,
                                ns=record["ns"][key]/info["size"]/info["repeats"])
    require(len(rows)==3888, "missing cells")
    return rows


def effects(rows, site):
    """G minus F on matched inputs, then an equal-weight factorial contrast."""
    def difference(t, name):
        return rows["guarded",t,site,name]["ns"]-rows["inline",t,site,name]["ns"]
    contrasts = {}
    for bit in (1,2,4):
        contrasts[bit] = [sum(difference(t,f"mix{i|bit}")-difference(t,f"mix{i}")
                              for i in range(8) if not i & bit)/4 for t in range(12)]
    return contrasts


def historical():
    """Descriptive split of the 164 preceding processes by direction."""
    result = {}
    for experiment in ("piecewise","bridge","split","inline_small","guarded"):
        data = json.loads((HERE/(experiment+"_roots.json")).read_bytes())
        sheet = data["cases"]["threshold"]
        require((sheet["size"],sheet["repeats"]) == (240,1024), "historical size")
        for row in data["records"]:
            key = row["label"]
            record = result.setdefault(key,dict(executable=data["images"][key]["executable"],
                                      rounds=[0,0], slow={s:[0,0] for s in "abc"}))
            require(record["executable"]==data["images"][key]["executable"],"different executable")
            d = row["index"]%2
            record["rounds"][d] += 1
            for site in "abc":
                duration = row["ns"][f"root_{site}/threshold"]/sheet["size"]/sheet["repeats"]
                record["slow"][site][d] += int(duration > 5)
    return result


def report(data):
    for key, info in historical().items():
        print("earlier >5 ns, forward/reverse", key, info["rounds"], info["slow"])
    rows = cells(data)
    for label in LABELS:
        samples = [(k,r) for k,r in rows.items() if k[0]==label and k[3] in WINDOWS]
        slow = [(k,r) for k,r in samples if r["ns"]>5]
        print(label,"slow >5 ns",len(slow),"/",len(samples),
              "target", Counter(k[2] for k,_ in slow),
              *(str(f)+str(Counter(r[f] for _,r in slow)) for f in ("slot","before","direction")),
              "dataset",Counter(k[3] for k,_ in slow))
        for turn,(mapping,direction,_) in enumerate(ORDERS):
            print(label, mapping, direction, " ".join(
                name+" "+"/".join(f"{rows[label,turn,site,name]['ns']:.3f}" for site in "abc")
                for name in WINDOWS))
    for site in "abc":
        for bit,delta in effects(rows,site).items():
            print("factor",site,bit, "median",round(median(delta),3), "positive",sum(x>0 for x in delta),
                  "range",round(min(delta),3),round(max(delta),3))
        for name in [*(f"mix{i}" for i in range(8)),*EXTRA]:
            values = {label:[rows[label,t,site,name]["ns"] for t in range(12)] for label in LABELS}
            change = [g-f for g,f in zip(values["guarded"],values["inline"],strict=True)]
            print(site,name, *(f"{median(seq):.3f}/{max(seq):.3f}" for seq in values.values()),
                  "G-F ns",round(median(change),3), "positive",sum(x>0 for x in change))


def replay(root):
    meta = prepared(root)
    data = json.loads((root/"results.json").read_bytes())
    require(all(data[k]==v for k,v in meta.items()), "changed metadata")
    require(data["records"]==[json.loads(line) for line in (root/"runs.jsonl").read_text().splitlines()],
            "changed log")
    validate(data)
    return data


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stage",choices=("build","check","time","report","replay"))
    cli.add_argument("path",type=Path)
    args = cli.parse_args()
    root = args.path.resolve()
    if args.stage in ("report","replay"):
        report(replay(root) if args.stage == "replay" else json.loads(root.read_bytes()))
    else:
        {"build":build,"time":measure,"check":prepared}[args.stage](root)
