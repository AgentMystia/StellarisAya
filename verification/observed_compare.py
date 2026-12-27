"""Replay the bounded bcmp tests for a directly observed Linux comparison entry."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
from . import name_exact as prior
from .root_flow import require


def check(path: Path, entry: int):
    raw = path.read_bytes()
    elf = ELFFile(BytesIO(raw))
    library_id = prior.identify(elf)
    body = raw[entry:entry+prior.SIZE]
    known = json.loads(prior.PROOF.read_bytes())
    require(sha256(body).hexdigest() == known["bodies"]["local_copy"]["body"]
            and prior.offset(elf, entry, entry+prior.SIZE, 5) == entry,
            "unexpected short comparison")
    loads = prior.decode(raw, entry, False)
    source = prior.CPP.read_text()
    require(source.count("==0x1721c0") == source.count("    verify(system_copy,true);") == 1,
            "fixture source changed")
    source = source.replace("==0x1721c0", f"=={entry:#x}").replace("    verify(system_copy,true);", "")
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d/"test.cpp").write_text(source)
        (d/"comparison.bin").write_bytes(body)
        (d/"test.S").write_text('.text\n.p2align 6\n.globl local_copy\nlocal_copy:\n'
                                 '.incbin "comparison.bin"\nud2\n.section .note.GNU-stack,"",@progbits\n')
        subprocess.run(["g++", "-std=c++20", "-Wall", "-Wextra", "-Werror", "-O2", "-fno-builtin",
                        "-Wl,--build-id=none", "test.cpp", "test.S", "-ldl", "-o", "check"],
                       check=True, cwd=d)
        binary = (d/"check").read_bytes()
        native = ELFFile(BytesIO(binary))
        label, = native.get_section_by_name(".symtab").get_symbol_by_name("local_copy")
        pc = label["st_value"]
        slot = prior.offset(native, pc, pc + len(body), 5)
        require(binary[slot:slot+len(body)] == body, "fixture body")
        rows = subprocess.check_output([d/"check"], cwd=d, text=True).splitlines()
        require(rows == ["8976 1056 528"] * 2, "normal or exceptional controls failed")
    return dict(file=sha256(raw).hexdigest(), build_id=library_id, entry=hex(entry), loads=loads,
                body=sha256(body).hexdigest(), binary=sha256(binary).hexdigest(),
                source=sha256(source.encode()).hexdigest(), masks=prior.masks(),
                native=dict(controls=["dynamic", "copy"], normal_each=8976, initial_faults_each=1056,
                            interleaved_reread_each=528))


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("entry", type=lambda s: int(s, 0))
    args = parser.parse_args()
    print(json.dumps(check(args.library, args.entry), indent=1, sort_keys=True))
