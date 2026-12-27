"""Run or validate a pinned original-to-J static and local proof, without the game.

See docs/stock-closure.zh-CN.md for assumptions and the quick iteration workflow.
"""
from argparse import ArgumentParser
import ctypes
import importlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from patcher import ORIGINAL
from . import change_scope as scope
from .change_scope import require, sha, ROOT

PRODUCT = "e66f201625692109bdfc388f864927c4ea5d2853f1474b8aa0958ac4900fe0e2"
EVIDENCE = ("proof-v24k", "proof-v25ra", "proof-v27dc", "proof-v28m",
            "proof-v29cb", "flag-threshold", "flag-threshold-carry")
DEFAULT = ROOT/"evidence"/"stock-closure.json"


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",",":")).encode()


def hash_files(paths, parent):
    return sha(canonical({str(path.relative_to(parent)):sha(path.read_bytes()) for path in paths}))


def dependencies():
    """Cover imported project code, assembler inputs, certificates and the actual tools."""
    # Import all entry modules even on a warm check. A new import invalidates the receipt.
    from . import stock_layout, stock_entries, stock_proofs, metadata_reads
    from patcher import flag_carry_product
    project = set()
    tools = {}
    for name in ("capstone", "elftools", "unicorn"):
        module = importlib.import_module(name)
        path = Path(module.__file__).resolve().parent
        tools[name] = dict(version=module.__version__, sources=hash_files(path.rglob("*.py"),path))
    for name, module in tuple(sys.modules.items()):
        if name.split(".",1)[0] in ("verification","patcher","benchmarks") and getattr(module,"__file__",None):
            path = Path(module.__file__).resolve()
            require(path.is_relative_to(ROOT) and path.suffix==".py", "external project module")
            project.add(path)
    project.add(Path(__file__).resolve())
    # python -m executes the active CLI as __main__, not by its package name.
    project.add(ROOT/"verification/fast_iteration.py")
    # The active processes in the solver and disassembler are local native libraries.
    lib = ctypes.CDLL("libz3.so.4")
    libraries = {}
    for line in Path("/proc/self/maps").read_text().splitlines():
        parts = line.split(None,5)
        if len(parts)!=6 or not parts[5].startswith("/"):
            continue
        path = Path(parts[5])
        if path.name.startswith(("libz3.so", "libcapstone.so", "libunicorn.so", "libpython3")):
            if path.name not in libraries:
                libraries[path.name] = sha(path.read_bytes())
    require(lib and all(any(n.startswith(prefix) for n in libraries)
                        for prefix in ("libz3.", "libcapstone.", "libunicorn.")), "missing native solver or decoder")
    executables = {name:Path(shutil.which(name)).resolve() for name in ("gcc","ld","as")}
    executables["python"] = Path(sys.executable).resolve()
    executables["cc1"] = Path(subprocess.check_output(["gcc","-print-prog-name=cc1"],text=True).strip())
    sources = sorted(project)
    patches = [p for p in (ROOT/"patches").rglob("*") if p.is_file() and p.suffix in (".S",".inc",".ld",".s")]
    return dict(python=sys.version, architecture=os.uname().machine, libraries=libraries, tools=tools,
                executables={k:sha(v.read_bytes()) for k,v in executables.items()},
                certificates={name:sha((ROOT/"evidence"/(name+".json")).read_bytes()) for name in EVIDENCE},
                assembler_sources=hash_files(patches, ROOT),
                project_sources={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in sources})


def identities(stock, image):
    require(__debug__ and sys.platform=="linux" and os.uname().machine=="x86_64",
            "requires Linux x86-64 with assertions")
    ids = dict(stock=sha(stock), product=sha(image))
    require(ids == dict(stock=ORIGINAL,product=PRODUCT), "unknown original or product")
    return ids


def public_entries(observations):
    """Retain return PCs and instruction digests, omit game machine code."""
    return {name:dict(data, calls=[[pc,ret,sha(bytes.fromhex(code))]
                                   for pc,ret,code in data["calls"]])
            for name,data in observations.items()}


def prove(stock, image):
    from . import stock_entries as edges, stock_layout as layout, stock_proofs as proofs
    from . import metadata_reads
    from .root_flow import require as check
    ids = identities(stock,image)
    env = dependencies()
    regions = layout.regions(stock,image)
    partition = layout.partition(stock,image,regions)
    frames = layout.frame_directory(stock,image)
    entries = edges.compare(edges.inspect(stock,False),edges.inspect(image,True))
    refs = {}
    certified = proofs.read("proof-v29cb")
    require(certified["product"]==ids["product"], "wrong prior product")
    for key, data in (("stock",stock),("product",image)):
        indirect = edges.cfg.data_references(data,edges.REFERENCE)
        meta = metadata_reads.audit(data)
        check(meta["identity"]==ids[key] and meta["overlaps"]==0,"metadata reference")
        if key=="product":
            check(proofs.canonical(meta)==certified["references"]["metadata"],"prior metadata mismatch")
        refs[key]=dict(code=indirect,metadata=sha(canonical(meta)),
                       decoded=len(meta["decoded"]),candidates=meta["candidates"])
    check(refs["stock"]["code"]==refs["product"]["code"],"changed reference coverage")
    control = edges.controls(stock,image,regions)
    local = proofs.proof(stock,image)
    after = dependencies()
    require(env==after,"dependency set changed during cold run")
    require(set(local)==set(scope.ORIGINAL_FAMILIES) and
            all(scope.family(k) != "whole" for k in layout.CODE),"unclassified local proof")
    return dict(schema=1,scope=scope.SCOPE,images=ids,environment=env,
                layout=partition,frames=frames,entries=public_entries(entries),
                references=refs,controls=control,local=local)


def replay(stock, image, raw, trusted):
    receipt = scope.read_bound(raw,trusted,identities(stock,image),dependencies())
    from . import stock_layout as layout
    current = layout.regions(stock,image)
    expected = {k:(int(row["start"],16), int(row["stop"],16))
                for k,row in receipt["layout"]["regions"].items()}
    require(current==expected, "changed layout or dependency")
    return receipt


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("stock",type=Path)
    p.add_argument("product",type=Path)
    actions=p.add_mutually_exclusive_group(required=True)
    actions.add_argument("--write",type=Path,help="cold, new output file only")
    actions.add_argument("--replay",action="store_true",help="verify exact inputs against a reviewed receipt")
    actions.add_argument("--impact",type=Path,help="compare an edit with J, never approve it")
    p.add_argument("--receipt",type=Path,default=DEFAULT)
    p.add_argument("--expect",help="reviewed receipt SHA-256, required for replay or impact")
    args=p.parse_args()
    if not args.write and not args.expect:
        p.error("supply the reviewed digest with --expect")
    stock, image = args.stock.read_bytes(),args.product.read_bytes()
    if args.write:
        data = prove(stock,image)
        raw = (json.dumps(data,ensure_ascii=False,sort_keys=True,indent=1)+"\n").encode()
        with args.write.open("xb") as out:
            out.write(raw)
        print(sha(raw),args.write)
        return
    data = replay(stock,image,args.receipt.read_bytes(),args.expect)
    if args.impact:
        from .stock_layout import PADDING
        candidate = args.impact.read_bytes()
        domains = {k:(int(r["start"],16),int(r["stop"],16))
                   for k,r in data["layout"]["regions"].items()}
        result = scope.impact(image,candidate,domains,gaps=PADDING)
        print(json.dumps(dict(result,candidate=sha(candidate)),sort_keys=True))
        return 0 if result["same_image"] else 2
    print(json.dumps(dict(replayed=args.expect,scope=data["scope"],images=data["images"]),sort_keys=True))


if __name__=="__main__":
    sys.exit(main())
