"""Offline 27144646 complete name-parent screening with an actual observed short target.

The two experimental alternatives exist only inside a native test harness.
The original and J parent bodies are copied from the verified ELF files.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
import subprocess
from unittest.mock import patch

from patcher import ORIGINAL, build, name_entry as entry
from . import name_parent as parent, name_minimum as short
from verification import name_entry_native as native, name_exact
from verification.root_flow import require

INC = build.PATCHES / "name_witness.inc"
PLAN = Path(__file__).with_name("name-witness-plan.zh-CN.md")
TASKS = native.TASKS + ("pages",)
RESULTS = native.RESULTS + ((4, 4),)
ORDERS = "AJDP PDJA JDPA APDJ DPAJ JAPD PAJD DJAP".split()
CPU = 2
TARGET = 0x172200


def body():
    libc = Path("/usr/lib/x86_64-linux-gnu/libc.so.6").read_bytes()
    require(build.digest(libc) == "9792e3cbb541c8f44c7acf5f14f4022ea62998ecc787d326bed4d8b6547dfd92",
            "different runtime")
    result = libc[TARGET:TARGET+62]
    name_exact.decode(result, 0, False)
    require(build.digest(result) == json.loads(name_exact.PROOF.read_bytes())["bodies"]["local_copy"]["body"],
            "unexpected short body")
    return result


def replace(text, old, new):
    require(text.count(old) == 1, "unexpected template", old)
    return text.replace(old, new)


def fragment(folder, key):
    """Only a spliced copy in the temporary linker directory is modified."""
    folder.mkdir()
    def insert(macro):
        return f'\n#define {macro}\n#include "name_witness.inc"\n#undef {macro}\n'
    text = entry.SOURCE.read_text()
    if key == "P":
        text = replace(text, '    .include "guard.inc"', '    .include "guard.inc"' + insert("CHECK_KEY_PAGE"))
        text = replace(text, "    fetch load_row,load_len,load_text",
                       "    fetch load_row,load_len,load_text" + insert("CHECK_NAME_PAGE"))
    else:
        require(key == "D", "unknown fixture")
        text = replace(text, "released:\n", "released:\n" + insert("LENGTH_AFTER_READS"))
    source = folder / "witness.S"
    source.write_text(text)
    (folder / INC.name).write_bytes(INC.read_bytes())
    with patch.object(entry.prior, "reference", body), patch.object(entry, "SOURCE", source):
        head, hot, symbols = entry.assemble(folder, "D")
    require(symbols["splice"] == entry.SITE and symbols["low"] == 0x10761f7, "unexpected entry")
    return head, hot, symbols


def inputs(folder, origin):
    obs = json.loads((origin / "static-comparisons.json").read_bytes())
    layout = json.loads((origin / "row-positions.json").read_bytes())
    raw = json.dumps(obs, sort_keys=True, separators=(",", ":")).encode()
    require(layout["image"] == ORIGINAL and len(layout["rows"]) == len(obs["rows"]) == 3320 and
            build.digest(raw) == json.loads(parent.META.read_bytes())["comparisons"], "different observations")
    pages = layout["stats"]["pages"]
    require(type(pages) is int and 0 < pages <= 13280, "invalid allocation")
    occupied = []
    desc = []
    for (p, name, n), shape in zip(layout["rows"], obs["rows"], strict=True):
        require(shape[0] == n and min(p, name) >= 0 and p % 8 == 0 and
                max(p+0x78, name+n+1) <= pages * 4096, "shape range")
        occupied.extend([(p, p+8), (p+32, p+48), (p+0x71, p+0x72), (name, name+n+1)])
        desc.append((p, name))
    occupied.sort()
    require(all(a[1] <= b[0] for a, b in zip(occupied, occupied[1:])), "overlapping names or fields")
    def initializer(t, name, values):
        return f"constexpr {t} {name}={{\n" + "".join(
            "{" + ",".join(map(str, row)) + "},\n" for row in values) + "};\n"
    (folder / "shapes.inc").write_text(
        "constexpr unsigned row_count = 3320;\n" +
        initializer("unsigned char", "shapes[row_count][5]", obs["rows"]) +
        initializer("unsigned", "where[row_count][2]", desc) +
        f"auto *const pool=static_cast<unsigned char*>(std::aligned_alloc(4096,{pages}*4096));\n")


def runner():
    s = native.runner()
    s = replace(s, "constexpr unsigned tests=19;", "constexpr unsigned tests=20;")
    require(s.count("id>=17") == 2, "runner task count")
    s = s.replace("id>=17", "(id==17 || id==18)")
    s = replace(s, "        set(obj.data(),0x20,p);", """        if (id==19) {
            require(pool!=nullptr);
            auto dst=pool+where[i][0];
            auto chars=pool+where[i][1];
            addresses[i]=dst;
            std::memcpy(chars,s.data(),s.size()+1);
            set(dst,0,real_methods);
            set(dst,0x20,chars);
            set(dst,0x28,s.size());
            dst[0x71]=0;
            continue;
        }
        set(obj.data(),0x20,p);""")
    return s


def check(folder, tag):
    raw = subprocess.check_output([folder / tag, "check"], text=True)
    actual = [tuple(map(int, line.split())) for line in raw.splitlines()]
    require(actual == [(i, *r) for i, r in enumerate(RESULTS)], "full parent check")


def assemble(stock, j, folder, origin):
    a, base = stock.read_bytes(), j.read_bytes()
    require(build.digest(a) == ORIGINAL and build.digest(base) == entry.prior.PREVIOUS, "wrong products")
    folder = folder.resolve()
    folder.mkdir(mode=0o700)
    (folder / "name_parent.cpp").write_text(runner())
    data = {}
    for key in "AJDP":
        image = a if key == "A" else base
        meta = {"stop": entry.START + 512}
        if key in "DP":
            head, hot, symbols = fragment(folder / (key+"-reloc"), key)
            require(len(hot) <= 512, "oversize screening block")
            sandbox = bytearray(image)
            sandbox[entry.SITE:entry.END] = head
            sandbox[entry.START:entry.START+len(hot)] = hot
            image = bytes(sandbox)
            meta.update(symbols=symbols, length=len(hot))
        root = folder / key
        with patch.object(parent, "HERE", folder), patch.object(short, "checked", check), \
                patch.object(short, "body", lambda: body()+b"\xcc\xcc\x0f\x0b"), \
                patch.object(parent, "inputs", lambda f: inputs(f, origin)):
            report = native.first.full(root, a, image, meta, key)
        data[key] = dict(parts=meta, **report)
        require(data[key]["common"] == data["A"]["common"] and
                data[key]["input"] == data["A"]["input"], "fixture drift", key)
    require(data["A"]["executable"] == data["J"]["executable"], "control mismatch")
    report = dict(programs=data, libc=build.digest(body()), plan=parent.digest(PLAN),
                  sources={p.name:parent.digest(p) for p in (Path(__file__), INC, entry.SOURCE, native.SOURCE,
                           Path(native.__file__), Path(native.first.__file__))},
                  parent=build.digest(runner().encode()), positions=parent.digest(origin/"row-positions.json"))
    (folder/"identity.json").write_bytes(parent.blob(report))
    return report


def run(folder):
    require(CPU in os.sched_getaffinity(0), "unavailable pinned CPU")
    meta = json.loads((folder/"identity.json").read_bytes())
    require(parent.digest(PLAN) == meta["plan"] and parent.digest(Path(__file__)) ==
            meta["sources"][Path(__file__).name], "changed plan or runner")
    commands = {}
    for key, rec in meta["programs"].items():
        exe = folder / key / "parent"
        require(parent.digest(exe) == rec["executable"], "changed program", key)
        commands[key] = str(exe)
    with (folder/"raw.jsonl").open("x") as stream:
        for cycle, order in enumerate(ORDERS):
            for key in order:
                child = subprocess.Popen(["taskset", "-c", str(CPU), commands[key], str(cycle)],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                out, err = child.communicate()
                record = dict(arm=key, pid=child.pid, code=child.returncode, cycle=cycle, stderr=err,
                              values=[list(map(int, line.split())) for line in out.splitlines()])
                print(json.dumps(record, separators=(",", ":")), file=stream, flush=True)
                require(not err and child.returncode == 0, "failed measurement")
    report = summarize((folder/"raw.jsonl").read_bytes())
    (folder/"result.json").write_bytes(parent.blob(report))
    return report


def stats(a, b):
    pairs = [100*(y/x-1) for x, y in zip(a, b, strict=True)]
    spread = [100*(max(q)-min(q))/median(q) for q in (a,b)]
    mid = median(pairs)
    return dict(change=mid, min=min(pairs), max=max(pairs), spread=spread,
                gain=max(pairs)<0 and -mid>max(spread), loss=min(pairs)>0 and mid>max(spread))


def summarize(raw):
    rows = list(map(json.loads, raw.splitlines()))
    require(len(rows) == len(set(x["pid"] for x in rows)) == 32, "run count")
    groups = {t:{k:[] for k in "AJDP"} for t in TASKS}
    for i, row in enumerate(rows):
        cycle = i//4
        key = ORDERS[cycle][i%4]
        require((row["arm"], row["cycle"], row["code"], row["stderr"]) == (key, cycle, 0, "")
                and len(row["values"]) == len(TASKS), "order, status or truncation")
        for j, (task, count, value, calls, ns) in enumerate(row["values"]):
            want = ((19-j if cycle%2 else j) + cycle//2*5) % 20
            reps = 8192 if (5 <= want <= 10 and want != 7) or 12 <= want <= 17 else 512
            require(task == want and count == reps and (value,calls) == RESULTS[want]
                    and type(ns) is int and ns > 0, "different work")
            groups[TASKS[task]][key].append(ns/count)
    result = {}
    for task, trials in groups.items():
        require(all(len(v) == 8 for v in trials.values()), "partial group")
        result[task] = dict(timing={k:dict(median=median(t), worst=max(t)) for k,t in trials.items()},
                            pairs={a+b:stats(trials[a],trials[b]) for a in "AJ" for b in "DP"})
    outcome = {}
    for k in "DP":
        main = all(result[t]["pairs"][b+k]["gain"] for t in ("none", "scattered", "pages") for b in "AJ")
        losses = [t for t in TASKS if any(result[t]["pairs"][b+k]["loss"] for b in "AJ")]
        outcome[k] = dict(main=main, losses=losses, timing_only=main and not losses)
    return dict(raw=build.digest(raw), cpu=CPU, orders=ORDERS, groups=result, decisions=outcome)


if __name__ == "__main__":
    p = ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=["prepare","measure","report"])
    p.add_argument("folder", type=Path)
    p.add_argument("--stock", type=Path)
    p.add_argument("--j", type=Path)
    p.add_argument("--origin", type=Path)
    args = p.parse_args()
    if args.mode == "prepare":
        print(assemble(args.stock,args.j,args.folder,args.origin)["parent"])
    elif args.mode == "measure":
        print(run(args.folder)["decisions"])
    else:
        result = summarize((args.folder/"raw.jsonl").read_bytes())
        require(parent.blob(result) == (args.folder/"result.json").read_bytes(), "different report")
        print(result["decisions"])
