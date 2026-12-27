"""Certify the exact instruction bijection between Ra and a fall-through layout."""
from argparse import ArgumentParser
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_REG_RIP
import unicorn as uc

from patcher import build, composed
from verification import blocks, bridge_layout as layout, bridge_roots, inplace_closure
from verification import mutation_refinement_roots as vm, piecewise_native
from verification import signed_all as ra, split_paths, split_roots, tangent_faults
from verification.root_flow import LOOPS, require
from . import band_fallthrough as candidate, band_motion as control


class Profile(ra.Profile):
    @staticmethod
    def specification(site):
        src = ra.Profile.specification(site)
        require(src["entry"][-1] == "jae @other" and src["other"][:2] == ["cmp esi, 2", "je @tangent"],
                "predecessor changed")
        dst = {"entry": src["entry"][:-1] + ["jb @power"], "other": ["cmp esi, 2", "jne @rest"]}
        dst.update({k: src[k] for k in ("tangent", "middle", "cached")})
        dst["rest"] = src["other"][2:]
        dst.update({k: src[k] for k in ("cap", "linear", "power", "wide")})
        dst.update({k: src[k] for k in tuple(src)[tuple(src).index("low"):]})
        return dst

    @staticmethod
    def cuts(body):
        starts = {build.CODE+i*320: name for i, name in enumerate(LOOPS)}
        name = starts[body[0].address]
        ops = [i for i in body if i.mnemonic in ("div", "idiv")]
        pattern = ["div", "idiv", "div"] + (["idiv"]*3 if name == "root_c" else [])
        require([i.mnemonic for i in ops] == pattern, "different division sequence")
        return {"cached": ops[0].address, "wide": ops[1].address, "narrow": ops[2].address,
                "signed_retry": ra.RETRY[name]}


def paired(old, new, old_info, new_info):
    """Construct the source/destination map, then check *every* old outgoing edge."""
    mapping, ops = {}, {}
    entries, ends = set(), set()
    for name in LOOPS:
        before, after = old_info[name], new_info[name]
        a, b = before["positions"], after["positions"]
        require(a["entry"] == b["entry"] and a["low"] == b["low"] and before["size"] == after["size"],
                "region moved", name)
        entries.add(a["entry"])
        ends.add(a["low"])
        old_labels = a | {"rest": a["other"] + 5}
        old_code = list(layout.DIS.disasm(old[a["entry"]:a["low"]], a["entry"]))
        new_code = list(layout.DIS.disasm(new[b["entry"]:b["low"]], b["entry"]))
        for block, group in Profile.specification(name).items():
            if block == "low":
                break
            st, dest = old_labels[block], b[block]
            for _ in group:
                i, = (i for i in old_code if i.address == st)
                j, = (j for j in new_code if j.address == dest)
                require(st not in mapping and i.size == j.size and dest not in mapping.values(),
                        "non-bijective pairing", name, block)
                mapping[st] = dest
                ops[st] = i, j
                st += i.size
                dest += j.size
        require(all(i.address in mapping for i in old_code) and
                all(i.address in mapping.values() for i in new_code), "instruction coverage")
    reversed_at = {}
    transfers = 0
    for pc, (i, j) in ops.items():
        following, next_pc = pc+i.size, j.address+j.size
        mapped = mapping.get(following, following)
        if not i.group(CS_GRP_JUMP):
            require(i.bytes == j.bytes and next_pc == mapped and X86_REG_RIP not in i.regs_access()[0],
                    "changed arithmetic or fall-through", hex(pc))
            continue
        require(j.group(CS_GRP_JUMP) and i.operands[0].type == j.operands[0].type == X86_OP_IMM,
                "indirect edge", hex(pc))
        transfers += 1
        dst = i.operands[0].imm
        target = mapping.get(dst, dst)
        address = j.operands[0].imm
        if i.mnemonic == j.mnemonic:
            require(address == target and (i.mnemonic == "jmp" or mapped == next_pc),
                    "different branch", hex(pc))
        else:
            require((i.mnemonic, j.mnemonic) in (("jae", "jb"), ("je", "jne")) and
                    address == mapped and next_pc == target, "not an inverse", hex(pc))
            reversed_at[hex(pc)] = [hex(j.address), i.mnemonic, j.mnemonic]
    require(len(reversed_at) == 6 and len(entries) == len(ends) == 3, "unexpected branch count")
    return mapping, {"instructions": len(mapping), "branches": transfers,
                     "reversed": reversed_at, "regions": sorted([hex(p) for p in entries])}


def projection(old, image, prior, details):
    expected = bytearray(old)
    for name in LOOPS:
        first, low = (prior[name]["positions"][k] for k in ("entry", "low"))
        expected[first:low] = image[first:low]
    require(expected == image, "unlisted edit outside positive dispatch")
    mapping, receipt = paired(old, image, prior, details)
    # DIV/IDIV can move only in the independently proven non-faulting positive ranges.
    for site in LOOPS:
        for k in ("wide", "cached"):
            require(mapping[prior[site][k]] == details[site][k], "wrong divider")
        for k in ("narrow", "signed_retry"):
            require(prior[site][k] == details[site][k], "unrelated divider moved")
    return mapping, receipt


def route_samples(raw, old, new, mapping, details):
    values = set(range(33)) | set(tangent_faults.witnesses())
    for h in (1, 2, 3, 7, 8, 9, (1 << 29)-1, 1 << 29, 0x5a82799a, 1 << 31):
        values.update(h*(1 << 32)+j for j in range(-3, 4))
    result = {}
    mutants = {}
    for site, (reg, *_) in LOOPS.items():
        actual = vm.Run(raw, site)
        old_path, new_path = [], []
        left, right = vm.Run(old, site), vm.Run(new, site)
        left.vm.hook_add(uc.UC_HOOK_CODE, lambda machine, pc, size, _: old_path.append(pc-blocks.B))
        right.vm.hook_add(uc.UC_HOOK_CODE, lambda machine, pc, size, _: new_path.append(pc-blocks.B))
        for n in sorted(values):
            state = blocks.registers(Random(n)) | {reg: n}
            old_path.clear()
            new_path.clear()
            require(actual.run(state) == left.run(state) == right.run(state) and
                    [mapping.get(pc, pc) for pc in old_path] == new_path, "path mismatch", site, n)
        result[site] = len(values)
        p = details[site]["positions"]
        for label, at in (("power", p["entry"]+21), ("tangent", p["other"]+3)):
            require(new[at] in (0x72, 0x75), "expected short branch")
            mutant = bytearray(new)
            mutant[at] ^= 1
            try:
                paired(old, mutant, prior_roots(), details)
            except ValueError as exc:
                require(exc.args[0] == "different branch", "unexpected rejection", exc.args)
            else:
                raise ValueError("missed condition change")
            wrong = vm.Run(new, site)
            wrong.vm.mem_write(blocks.B+at, bytes([mutant[at]]))
            path = []
            wrong.vm.hook_add(uc.UC_HOOK_CODE, lambda machine, pc, size, _: path.append(pc-blocks.B))
            state = blocks.registers(Random(1234)) | {reg: 100000**2}
            new_path.clear()
            right.run(state)
            wrong.run(state)
            require(path != new_path and p["tangent"] in new_path and p["tangent"] not in path,
                    "inactive negative control")
            mutants[site+"/"+label] = {"pc": hex(at), "expected_steps": len(new_path), "changed_steps": len(path)}
    return {"paths": result, "mutations": mutants}


def prior_roots():
    return json.loads(control.PROOFS["ra"].read_bytes())["layout"]["roots"]


def verify(folder):
    product = folder / "stellaris"
    raw, old, new = (p.read_bytes() for p in (control.SOURCES["stock"], control.SOURCES["ra"], product))
    require(build.digest(raw) == control.IMAGES["stock"] and build.digest(old) == control.IMAGES["ra"]
            and build.digest(new) == candidate.EXPECTED, "different product")
    shape = layout.shape(raw, bridge_roots.linear_image(raw), new, full=True, profile=Profile)
    before = json.loads(control.PROOFS["ra"].read_bytes())
    details = shape["roots"]
    require(shape["size"] == before["layout"]["size"] == 1051, "helper length")
    mapping, equality = projection(old, new, prior_roots(), details)
    samples = route_samples(raw, old, new, mapping, details)
    proof = split_paths.verify(raw, new, details, guarded=True, full_inputs=("root_b",), exact_small=True)
    vectors, _ = split_roots.compare(raw, new, details, sorted(split_roots.samples()),
                                     arithmetic=ra.Arithmetic, guarded=True)
    ranges = composed.sites("v24e") | {"tail": ("tail", build.RX_END, build.CODE+1051, 0, 0)}
    references = inplace_closure.data_references(new, ranges)
    with TemporaryDirectory(dir=folder) as tmp:
        work = Path(tmp).resolve()
        frames = layout.native_frames(work/"frames", raw, new, shape)
        faults = piecewise_native.contexts(work, {"stock": control.SOURCES["stock"], "flow": product},
                                           {"flow": details})
        cuts = work / "cuts"
        cuts.mkdir()
        forced = ra.native_cuts(cuts, {"stock": control.SOURCES["stock"], "retry": product},
                                details, identity=candidate.EXPECTED)
    require(forced == before["forced_native"] and faults["native"] == before["faults"]["native"],
            "exception state changed")
    return {"candidate": candidate.EXPECTED, "original": control.IMAGES["stock"], "parent": control.IMAGES["ra"],
            "parent_proof": control.native.sha_file(control.PROOFS["ra"]), "layout": shape,
            "paired": equality, "samples": samples, "registers": proof, "vectors": vectors,
            "frames": frames, "faults": faults, "forced_native": forced, "references": references}


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--receipt", type=Path)
    options = cli.parse_args()
    data = verify(options.folder.resolve())
    payload = (json.dumps(data, sort_keys=True, indent=1) + "\n").encode()
    if options.receipt:
        require(payload == options.receipt.read_bytes(), "different proof")
    else:
        with (options.folder/"proof.json").open("xb") as f:
            f.write(payload)
    print(data["candidate"], data["paired"], data["samples"])
