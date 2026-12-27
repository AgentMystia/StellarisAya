"""Isolate A's H=3 estimate, retaining the full Ra loop for the other upper words."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from patcher import piecewise, signed_all, split_roots
from verification.root_flow import require


EXPECTED = "e341ea400e6d3d4982f8097876e2e339259575abc9bcb1100a442f4f62230310"


def source():
    original = signed_all.source()
    begin = original.index(r"    cmp esi,8")
    end = original.index(r".Ltangent_\site:", begin)
    old = original[begin:end]
    gate = r""".ifc \site,root_a
    cmp esi,8
    jb .Lthree_gate
    cmp eax,1518500242
    jae .Lcap_root_a
    lea edx,[rsi+1073741824]
    jmp .Lwide_root_a
    .fill 3,1,0x90
.Lthree_gate:
    cmp esi,3
    je .Lexact3
.Llinear_root_a:
    shr rdx,18
    add edx,65536
    jmp .Lmiddle_root_a
.else
""" + old + ".endif\n"
    tail = """    .balign 32,0x90
.Lexact3:
    shr rdx,12
    sub rdx,3670016
    imul rax,rdx,181
    mov rsi,rdx
    imul rsi,rdx
    add rax,-1320227367
    imul rdx,rdx,1147870123
    shr rsi,7
    imul rax,rsi
    sar rax,17
    add rax,rdx
    sar rax,22
    add eax,2008799291
    shr eax,14
    mov esi,eax
    imul rax,rax
    mov rdx,rdi
    sub rdx,rax
    lea ebx,[rdx+rsi*2-1]
    cmovb edx,ebx
    sbb esi,0
    lea ebx,[rsi+rsi]
    mov eax,ebx
    cmp edx,esi
    sbb eax,-1
    cmp edx,ebx
    sbb eax,-1
    mov edx,eax
    shr edx,1
    cmp rdx,rsi
    mov ebx,0xb504f333
    jmp root_a_hit
.Lcap_root_a:
    mov eax,3037000500
    mul rdx
    add edx,1518500250
    jmp .Lwide_root_a
"""
    anchor = "    .long .Lcold_root_c-.-4\n"
    require(original.count(old) == 2 and original.count(anchor) == 1, "changed Ra source")
    return original.replace(old, gate, 1).replace(anchor, anchor+tail)


def build_from_stock(raw, folder):
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        path = Path(tmp).resolve() / "exact3.S"
        path.write_text(source())
        return split_roots.build_from_stock(raw, folder, sites=signed_all.SITES, source_name=path,
                                            expected=EXPECTED)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--stock", type=Path, default=piecewise.STOCK)
    args = cli.parse_args()
    build_from_stock(args.stock.read_bytes(), args.folder.resolve())
