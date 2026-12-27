"""Specialize Ra's H=2 first division without touching the cold power paths."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from patcher import piecewise, signed_all, split_roots
from verification.root_flow import LOOPS, require


EXPECTED = "1aaa278690d1d1c2c1d25b24a5558d42ad7e52a33054e44dbfab83140c34986c"


def source():
    original = signed_all.source()
    first = original.index(r".Llinear_\site:")
    stop = original.index(r".Llow_\site:", first)
    before = original[first:stop]
    current = r""".Llinear_\site:
    shr rdx,18
    .byte 0xe9
    .long .Lmiddle_\site-.-4
    .fill 3,1,0x90
.Ltangent_\site:
    imul rsi,rdx,175921861
    shr rsi,45
    add esi,50000
    mov edx,2
    mov eax,\low
    div esi
    add rax,rsi
    mov rdx,rax
    shr rdx,1
    cmp rdx,rsi
    .byte 0x0f,0x8c
    .long .Lagain_\site-.-4
.ifnc \site,root_a
    mov r10d,0xb504f333
.endif
    jmp \site\()_hit
.ifc \site,root_a
    .fill 3,1,0x90
.endif
"""
    additions = []
    for name in LOOPS:
        low, high = ("edi", "ebx") if name == "root_a" else ("ecx", "r10d")
        restore = "" if name == "root_a" else "    mov r10d,0xb504f333\n"
        additions.append(f"""    .balign 32,0x90
.Lmiddle_{name}:
    add edx,65536
    mov {high},esi
.Lcached_{name}:
    mov rsi,rdx
    mov edx,{high}
    mov eax,{low}
    div esi
    finish {name}, .Lcached_{name}, 1
.Lagain_{name}:
    mov rsi,rdx
    mov edx,2
    mov eax,{low}
    div esi
    add rax,rsi
    mov rdx,rax
    shr rdx,1
    cmp rdx,rsi
    jl .Lagain_{name}
{restore}    jmp {name}_hit
""")
    anchor = "    .long .Lcold_root_c-.-4\n"
    require(original.count(before) == 2 and original.count(anchor) == 1, "changed Ra source")
    return original.replace(before, current).replace(anchor, anchor + "".join(additions))


def build_from_stock(raw, folder):
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        path = Path(tmp).resolve() / "first.S"
        path.write_text(source())
        return split_roots.build_from_stock(raw, folder, sites=signed_all.SITES, source_name=path,
                                            expected=EXPECTED)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--stock", type=Path, default=piecewise.STOCK)
    args = cli.parse_args()
    build_from_stock(args.stock.read_bytes(), args.folder.resolve())
