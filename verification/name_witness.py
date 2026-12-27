"""Run the recorded and proposed row loops on real guarded pages.

A readable first key does not certify the key at the next iteration.
The code under test lives in independent Linux executables, never in a game.
"""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile
from benchmarks import name_witness as w, name_chain as chain
from .root_flow import require


EXTRA = w.INC.parent.parent / "benchmarks/name_witness_fault.cpp"


def fixture(folder, key, info, out):
    old = w.native.first
    out.mkdir()
    results = {}
    code = (folder/key/"parent").read_bytes()
    require(w.build.digest(code) == info["executable"], "wrong fixture")
    elf = ELFFile(BytesIO(code))
    pieces = []
    for name in old.SITES:
        data = elf.get_section_by_name("."+name).data()
        (out/(name+".bin")).write_bytes(data)
        attr = "aw" if name == "binding" else "ax"
        pieces.append(f'.section .{name},"{attr}",@progbits\n.incbin "{name}.bin"')
    start = w.entry.SITE
    lo = w.parent.NATIVE["lookup"][0]
    loop = elf.get_section_by_name(".data_lookup").data()[start-lo:w.entry.END-lo]
    stock = ELFFile(BytesIO((folder/"A/parent").read_bytes()))
    before = stock.get_section_by_name(".data_lookup").data()[start-lo:w.entry.END-lo]
    require(before[0x10761f7-start:0x1076226-start] == loop[0x10761f7-start:0x1076226-start],
            "pristine load, minimum, indirect call and continuation")
    (out/"loop.bin").write_bytes(loop)
    pieces.append('.section .loop,"ax",@progbits\n.incbin "loop.bin"\nud2\n'
                  '.fill 14,1,0xcc\nud2\n.section .note.GNU-stack,"",@progbits')
    (out/"observe.S").write_text("\n".join(pieces))
    pos = info["parts"]["symbols"]
    first = [old.HOST+i for i in (20,26,51,55)] + [0x1076200,0x1076205,0x1076218]
    second = [pos[k] for k in chain.SLOTS]
    sites = "constexpr uintptr_t starts[]={0x1076200,"+str(w.entry.START)+"};\n"
    sites += "constexpr uintptr_t positions[][7]={\n"
    sites += "".join("{"+",".join(map(str, seq))+"},\n" for seq in (first,second))+"};\n"
    (out/"positions.h").write_text(sites)
    body = old.CPP.read_text()
    body = old.replace(body,"variant<5","variant<2",5)
    body = old.replace(body,"sums[5]","sums[2]")
    body = old.replace(body,"in_row && variant==4","in_row && false")
    body = old.replace(body,"values[12]==W(expect)","values[12]==W(expect)+16")
    body = old.replace(body,"    xor %r12d,%r12d\n    jmp first_item", """    add $16,%rbx
    sub $128,%r13
    mov $16,%r12d
    cmpq $0x1076200,selected(%rip)
    jne .Lroute
    cmp %r12,%rbx
    jmp *selected(%rip)
.Lroute:
    sub $1,%r12
    jmp *selected(%rip)""")
    body = old.replace(body, "int main() {", "int control_cases() {")
    body = body.rstrip()[:-1]+"\n    return 0;\n}\n"
    flags = ["g++", "-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror", "-no-pie", "-fno-pie",
             "-Wl,--build-id=none", *old.flags(), f"-Wl,--section-start=.loop={start:#x}"]
    (out/"observe.cpp").write_text(body + EXTRA.read_text())
    subprocess.run(flags+["observe.cpp","observe.S","-o","observe"],check=True,cwd=out)
    binary = (out/"observe").read_bytes()
    actual = ELFFile(BytesIO(binary))
    old.verify(actual, {n:(out/(n+".bin")).read_bytes() for n in old.SITES})
    require(actual.get_section_by_name(".loop").data()[:len(loop)] == loop,"changed suffix")
    rows = subprocess.check_output([out/"observe"],text=True).splitlines()
    results["controls"] = [dict(zip(("equal_prefix","arm","status","faults","first","next","rax"),
                                    map(int,line.split()),strict=True)) for line in rows]
    results["binary"] = w.build.digest(binary)
    (out/"chain.cpp").write_text(body + "\nint main(){return control_cases();}\n")
    subprocess.run(flags+["chain.cpp","observe.S","-o","chain"],check=True,cwd=out)
    run = subprocess.run([out/"chain"],capture_output=True,text=True)
    results["chain"] = dict(status=run.returncode, stdout=run.stdout, stderr=run.stderr)
    return results


def verify(folder, out):
    manifest = json.loads((folder/"identity.json").read_bytes())
    out.mkdir()
    report = dict(source=w.parent.digest(EXTRA), parent=w.parent.digest(folder/"identity.json"))
    for key in "DP":
        report[key] = fixture(folder,key,manifest["programs"][key],out/key)
    (out/"verification.json").write_bytes(w.parent.blob(report))
    counterexamples(report)
    return report


def counterexamples(report):
    """The two rejection cases must still distinguish the proposed implementations."""
    for key in "DP":
        rows = report[key]["controls"]
        require([(x["equal_prefix"],x["arm"]) for x in rows] == [(0,0),(0,1),(1,0),(1,1)],
                "different cases")
        require(all(x["faults"] == x["status"] == 2 and x["first"] == 0x1076205 and
                    x["next"] == w.native.first.HOST+20 for x in rows[::2]), "stock fault chain")
        require(rows[0]["rax"] == 108 and rows[2]["rax"] == 0x7fffffff, "stock clamp")
    d = report["D"]
    expected = "18080 2112 2112 1056 96 0 0\n" * 2
    require(d["chain"] == dict(status=0, stderr="", stdout=expected), "lost D controls")
    require(all(x["faults"] == x["status"] == 2 for x in d["controls"]) and
            d["controls"][3]["rax"] == 0, "lost D register counterexample")
    p = report["P"]["controls"]
    require(p[1]["faults"] == p[1]["status"] == 1 and p[1]["next"] == 0 and
            p[3]["faults"] == p[3]["status"] == 2, "lost P fault counterexample")
    return {"D": "different RAX at a subsequent synchronous fault", "P": "omitted key fault"}


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.folder.resolve(),args.out.resolve()),indent=1))
