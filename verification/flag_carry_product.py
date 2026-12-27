"""Verify complete v29cb against M, the original, and the measured country fixtures."""
from argparse import ArgumentParser
from concurrent.futures import ProcessPoolExecutor, as_completed
from io import BytesIO
import json
from pathlib import Path
from struct import iter_unpack
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase

from capstone import CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, angle_product, build, flag_carry_product as product
from patcher.flag_carry_product import START, HEAD, END, POP, TAIL, HELPER, MORE
from . import flag_carry_frames as frames, flag_carry_calls as calls, flag_threshold_carry as trial
from . import inplace_closure as cfg, scan_refinement as scans, metadata_reads
from .register_machine import code_at
from .root_flow import require


SECTIONS = ("references", "calls", "paired", "frames", "readelf", "entries")
M_PROOF = product.CERT.with_name("proof-v28m.json")
FILE = product.CERT.with_name("proof-v29cb.json")
PLAN = product.SOURCE.parents[1]/"benchmarks/flag-carry-product-plan.zh-CN.md"
ENTRY = HEAD-16


def entries(blob):
    elf = ELFFile(BytesIO(blob))
    gap = HELPER+trial.rem.WIDTH
    require(not any(blob[gap:MORE]) and gap < MORE, "nonzero helper padding")
    stream = code_at(blob, (START, END), (HELPER, gap), (MORE, frames.STOP))
    protected = {pc for pc in stream if pc >= ENTRY}
    targets = set(range(ENTRY, END)) | set(range(HELPER, frames.STOP))
    allowed = set()
    for pc in protected:
        op = stream[pc]
        require(not op.group(CS_GRP_CALL), "unexpected new call", hex(pc))
        if op.group(CS_GRP_JUMP):
            require(op.operands[0].type == X86_OP_IMM and op.operands[0].imm in protected,
                    "invalid scan jump", hex(pc))
            allowed.add(pc)
        if not op.group(CS_GRP_RET) and op.mnemonic != "jmp":
            require(pc+op.size in protected, "unintended fallthrough", hex(pc))
    # No control-flow edge can enter the unused bytes before the page tail.
    stream[gap] = SimpleNamespace(address=gap, size=MORE-gap)
    discovered = scans.direct(blob, elf, stream, protected | {gap}, allowed)
    require(discovered["edges"] == len(allowed), "unaccounted branch", discovered, len(allowed))
    symbols = [s["st_value"] for s in elf.get_section_by_name(".dynsym").iter_symbols()]
    require(targets.isdisjoint(symbols) and elf["e_entry"] not in targets, "other entry")
    for name in (".rela.dyn", ".rela.plt"):
        for address, info, offset in iter_unpack("<QQq", elf.get_section_by_name(name).data()):
            require(symbols[info >> 32]+offset not in targets and
                    all(address < lo-7 or address >= hi for lo, hi in ((ENTRY, END), (HELPER, frames.STOP))),
                    "relocation in scan", hex(address))
    dispatch = cfg.frames(blob, {"word": ("flag", ENTRY, POP, 0, 0)})
    require(not dispatch["frames"][hex(START)]["landing_pads"], "unexpected landing")
    return dict(incoming=discovered, caller=dispatch, helper_gap=MORE-gap)


def identify(blob, directory):
    manifest = json.loads((directory/"manifest.json").read_bytes())
    prior, cb = (json.loads(f.read_bytes()) for f in (M_PROOF, product.CERT))
    identity = build.digest(blob)
    require(prior["stock"] == cb["stock"] == ORIGINAL and prior["product"] == angle_product.PRODUCT and
            manifest == dict(version=product.VERSION, original=ORIGINAL, parent=angle_product.PRODUCT,
                sha256=identity, size=len(blob), code=[HELPER, frames.STOP], tail=[TAIL, END],
                source=build.digest(product.SOURCE.read_bytes()),
                base_source=build.digest(product.pages.SOURCE.read_bytes()), predicate=cb["predicate"],
                helper=cb["helper"], proof=build.digest(product.CERT.read_bytes())), "manifest")
    return identity, prior, cb


def inspect(section, args):
    path = args.folder/"stellaris"
    blob = path.read_bytes()
    digest, parent_proof, cert = identify(blob, args.folder)
    if section == "readelf":
        return frames.interpreted(path, digest, parent_proof["reader"])
    if section == "entries":
        return entries(blob)
    if section == "references":
        sites = dict(word=("flag", ENTRY-1, END, 0, 0), helper=("flag", HELPER-1, frames.STOP, 0, 0))
        return dict(addresses=cfg.data_references(blob, sites), metadata=metadata_reads.audit(blob))
    stock = args.stock.read_bytes()
    require(build.digest(stock) == ORIGINAL, "original")
    if section == "paired":
        return calls.paired_country(stock, blob, args.live)
    with TemporaryDirectory(dir=args.folder.parent) as temp:
        root = Path(temp).resolve()
        if section == "frames":
            parent = args.parent.read_bytes()
            require(build.digest(parent) == angle_product.PRODUCT, "different M")
            mapping = frames.regions(stock, parent, blob, cert)
            info = frames.frames(parent, blob)
            damage = frames.controls(stock, parent, blob, cert)
            return dict(layout=mapping, directory=info, negative=damage, signals=frames.native(root/"native", blob, info))
        require(section == "calls", "unknown verification stage")
        return dict(country=calls.linked(root, stock, blob, args.live),
                    observations=calls.reads(root, stock, blob, args.z8.read_bytes(), cert),
                    global_flags=calls.saves(stock, blob, args.live),
                    motion=calls.movement(root/"motion", path, stock, parent_proof))


def audit(args):
    path = args.folder/"stellaris"
    digest, _, _ = identify(path.read_bytes(), args.folder)
    if args.only:
        print(json.dumps(inspect(args.only, args), indent=1, sort_keys=True))
        return
    report = dict(version=product.VERSION, original=ORIGINAL, parent=angle_product.PRODUCT, product=digest,
                  manifest=json.loads((args.folder/"manifest.json").read_bytes()),
                  evidence={p.name:build.digest(p.read_bytes()) for p in (M_PROOF, product.CERT, PLAN)})
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:
        tasks = {pool.submit(inspect, name, args):name for name in SECTIONS}
        failures = []
        for task in as_completed(tasks):
            name = tasks[task]
            try:
                report[name] = task.result()
            except Exception as exc:
                print(name, repr(exc), flush=True)
                failures.append(exc)
            else:
                print(name, "checked", flush=True)
        if failures:
            raise failures[0]
    require(build.digest(path.read_bytes()) == digest, "file changed during audit")
    data = (json.dumps(report, sort_keys=True, indent=1)+"\n").encode()
    if args.check:
        require(data == FILE.read_bytes(), "different receipt")
    else:
        with (args.folder/"proof.json").open("xb") as out:
            out.write(data)
    print(digest, build.digest(data))


class CompleteProduct(TestCase):
    def test_evidence(self):
        data = json.loads(FILE.read_bytes())
        self.assertEqual(data["product"], data["manifest"]["sha256"])
        self.assertEqual((data["original"], data["parent"]), (ORIGINAL, angle_product.PRODUCT))
        self.assertEqual(set(SECTIONS)-data.keys(), set())
        for f in (M_PROOF, product.CERT, PLAN):
            self.assertEqual(data["evidence"][f.name], build.digest(f.read_bytes()))
        shared = data["frames"]
        self.assertEqual(shared["directory"]["entries"], 147533)
        self.assertEqual(shared["directory"]["cfa"], 32)
        self.assertEqual(shared["signals"]["samples"], dict(entry=33, tail=13, helper=trial.WIDTH, root=1205))
        self.assertEqual(data["readelf"]["rows"], 1271416)
        self.assertEqual(len(shared["negative"]), 8)
        self.assertEqual(data["references"]["metadata"]["overlaps"], 0)
        self.assertEqual(data["calls"]["observations"]["faults"], 10720)
        self.assertEqual(data["calls"]["country"]["series"], 78)
        self.assertEqual((data["paired"]["calls"], data["paired"]["controls"]), (4747, 108))
        self.assertEqual(data["calls"]["global_flags"]["calls"], 1116)
        self.assertEqual(data["calls"]["global_flags"]["updates"], 60)
        self.assertEqual(data["calls"]["motion"]["calls"], 1806)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--stock", type=Path, default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--parent", type=Path, default=Path("../build/static-recompile/candidates/v28m/stellaris"))
    cli.add_argument("--z8", type=Path, default=Path("../build/aya-equivalence/flag-set1/Z8/stellaris"))
    cli.add_argument("--live", type=Path, default=Path("../build/static-recompile/live"))
    cli.add_argument("--jobs", type=int, choices=(1, 2, 3, 4), default=2)
    cli.add_argument("--only", choices=SECTIONS)
    cli.add_argument("--check", action="store_true")
    audit(cli.parse_args())
