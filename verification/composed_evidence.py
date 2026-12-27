"""Check linked combinations, including their shared callers."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, composed, inplace, refined, unwind
from . import (dispatch_refinement, distance, inplace_closure, inplace_evidence, insert_exact, linear_roots,
               mutation_refinement_release, name_walk, refined_layout, scan_refinement, serial_vectors,
               trigger_refinement)
from .root_flow import require


def digest(raw):
    return sha256(raw).hexdigest()


def grid_guards():
    return {key:(kind,at,end,hit,miss) for (key,(kind,_,end,hit,miss)),at in
            zip(composed.GRID.items(),(0x25b79b8,0x25b7ab4,0x25b7baa),strict=True)}


def grid_edges(raw):
    """A defined local switch uses one of four slots in the matching table."""
    guard=grid_guards()
    interior=inplace_closure.interior(guard)
    branches = {0x25b79d2:"rbx",0x25b7ace:"rcx",0x25b7bc3:"rbx"}
    code={i.address:i for i in distance.DIS.disasm(raw[distance.START:distance.END],distance.START)}
    require(sum(i.size for i in code.values())==distance.END-distance.START,"grid disassembly")
    for i in code.values():
        if i.group(CS_GRP_JUMP):
            op=i.operands[0]
            if op.type==X86_OP_IMM:
                require(op.imm in code and op.imm not in interior, "grid precondition",hex(i.address))
            else:
                require(i.mnemonic=="jmp" and branches.pop(i.address,None)==i.op_str,
                        "unexpected grid dispatch",hex(i.address))
    require(not branches and all(t in code and t not in interior for arm in distance.CASES for t in arm),
            "uncovered grid switch")
    return len(code)


def recover(raw, image, manifest, version):
    """Remove exactly the declared intervals, then verify the unique parent."""
    require(__debug__ and digest(raw)==ORIGINAL==manifest["original"], "unsupported input or checks disabled")
    require(manifest["version"]==version and digest(image)==manifest["sha256"]==composed.IMAGES[version],
            "wrong candidate")
    features=composed.VERSIONS[version]
    require(tuple(manifest["features"])==features,"feature disagreement")
    sites=composed.sites(version)
    parent=bytearray(image)
    for _,a,b,*_ in sites.values():
        parent[a:b]=raw[a:b]
    parent=bytes(parent)
    expected=composed.ORDERED_BASE if "ordered" in features else ORIGINAL
    require(digest(parent)==expected==manifest["base"],"unexpected parent")
    intervals=inplace_evidence.identity(parent,image,sites)
    actual=[dict(name=k,start=int(row["start"],16),end=int(row["stop"],16),
                 old_sha=row["old"],new_sha=row["new"]) for k,row in intervals.items()]
    require(manifest["regions"]==actual,"missing or reordered region")
    summary=dict(parent=expected, size=len(image), fixed_intervals=intervals,
                 fixed_changed_bytes=sum(row["changed"] for row in intervals.values()))
    if "ordered" in features:
        require(expected!=ORIGINAL and manifest["base_map"] is not None,"missing ordered parent")
        summary["parent_layout"]=refined_layout.verify(raw,parent,manifest["base_map"],composed.BASE_GROUPS)
    else:
        require(parent==raw and not manifest["base_map"],"base must equal original")
    return parent,summary


def layout(raw,image,parent,version):
    sites=composed.sites(version)
    local={k:v for k,v in sites.items() if k not in composed.GRID}
    guards=inplace_closure.guarded(local)
    if sites.keys() & composed.GRID.keys():
        guards.update(grid_guards())
    results={}
    for label,source in (("stock",raw),("final",image)):
        elf=ELFFile(BytesIO(source))
        text=elf.get_section_by_name(".text")
        require(text["sh_offset"]==text["sh_addr"] and text["sh_flags"]==6 and
                all(text["sh_addr"]<=a<b<=text["sh_addr"]+text.data_size for _,a,b,*_ in sites.values()),
                "non-text location")
        entries=serial_vectors.incoming(source,{},other=guards)
        results[label]=dict(frames=len(unwind.index(elf)),entries=entries)
        if guards.keys() & composed.GRID.keys():
            results[label]["grid_instructions"]=grid_edges(source)
    # All metadata differences must be due solely to the separately
    # checked ordered parent. No change is admitted at an original call.
    old,new=(ELFFile(BytesIO(d)) for d in (parent,image))
    require(old.header==new.header and [s.header for s in old.iter_segments()]==[s.header for s in new.iter_segments()]
            and [s.header for s in old.iter_sections()]==[s.header for s in new.iter_sections()]
            and unwind.index(old)==unwind.index(new),"unaccounted layout change")
    extra=38 if "ordered" in composed.VERSIONS[version] else 0
    require(results["stock"]["frames"]==147531 and results["final"]["frames"]==147531+extra,
            "frame count")
    results["closure"]=inplace_closure.verify(raw,image,local)
    return results


def verify(source, directory, version):
    raw=source.read_bytes()
    path=directory/"stellaris"
    image=path.read_bytes()
    manifest=json.loads((directory/"manifest.json").read_bytes())
    parent,inventory=recover(raw,image,manifest,version)
    groups=composed.VERSIONS[version]
    expected=digest(image)
    parts=dict(build=27144646,version=version,original=ORIGINAL,candidate=expected,
               inventory=inventory,layout=layout(raw,image,parent,version))
    if "linear" in groups:
        parts["linear"]=linear_roots.verify(raw,image)
    if "insert" in groups:
        parts["insert"]=insert_exact.verify(raw,image)
    if "context" in groups:
        parts["context"]=trigger_refinement.verify(raw,image)
    if "words" in groups:
        from . import register_paths,word_update
        scope=register_paths.GROUPS if "linear" in groups else register_paths.KERNEL
        require(composed.WORDS[1]==word_update.SITES and composed.sites(version)==scope,
                "register proof scope")
        parts["words"]=word_update.verify(raw,image,"R",combined=True)
        parts["registers"]=register_paths.verify(raw,image,roots="linear" in groups)
    if "steps" in groups:
        from . import word_steps,word_update
        require(groups==("steps",) and composed.sites(version)==word_update.SITES,
                "unexpected instruction-matched composition")
        parts["words"]=word_update.verify(raw,image,"T",combined=False)
        parts["steps"]=word_steps.states(raw,image,"T")
    if "grid" in groups:
        grid=distance.verify(raw,{"S":raw,"Z":image},combined=True)
        require(grid["variants"]["Z"]["image"]==expected,"grid image")
        parts["grid"]=grid|dict(keys=distance.classification(),negative=distance.controls(raw,image))
    if "names" in groups:
        parts["names"]=name_walk.verify(raw,image)
    if "ordered" in groups:
        parts["scans"]=scan_refinement.verify(raw,image,require_arbitrary=True)
        parts["release"]=mutation_refinement_release.verify(raw,image)
        parts["dispatch"]=dispatch_refinement.verify(raw,image)
        frame_test=Path(__file__).with_name("native_frames.py")
        result=subprocess.run([sys.executable,"-I","-B",frame_test,source,path],
                              text=True,check=True,capture_output=True)
        parts["unwind"]=result.stdout.splitlines()
        reported=inventory["parent_layout"]["frames"]
        scans=parts["scans"]["arbitrary_cursor"]
        require(set(reported)==set(scans)|{"release_hint","visibility"} and
                set(scans)==set(parts["scans"]["sites"])==set(refined.GROUPS["scans"]) and
                len(scans)==36 and len(reported)==38 and
                all(row["arbitrary_cursor"] for row in parts["scans"]["sites"].values()),
                "missing ordered site")
        require(all(reported[k]["start"]==row["body"] for k,row in parts["scans"]["sites"].items()),
                "wrong scan binding")
    for key in ("context","insert","names","scans","dispatch","registers"):
        if key in parts:
            require(parts[key]["candidate"]==expected,"different image",key)
    require(path.read_bytes()==image,"image changed while verifying")
    return parts


def checked_build(source, folder, variant):
    composed.make(folder,source.read_bytes(),variant)
    report=verify(source,folder,variant)
    return report,(json.dumps(report,indent=1,sort_keys=True)+"\n").encode()


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    cli.add_argument("version",choices=composed.VERSIONS)
    cli.add_argument("report",type=Path)
    cli.add_argument("--candidate-directory",type=Path)
    a=cli.parse_args()
    if a.candidate_directory:
        result=verify(a.original,a.candidate_directory,a.version)
        data=(json.dumps(result,indent=1,sort_keys=True)+"\n").encode()
    else:
        with tempfile.TemporaryDirectory(prefix="aya-compose-") as tmp:
            result,data=checked_build(a.original,Path(tmp),a.version)
    with a.report.open("xb") as f:
        f.write(data)
    print("Verified",result["version"],result["candidate"],"receipt",digest(data))
