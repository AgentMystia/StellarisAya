"""Print a local, RVA-labelled instruction diff for the two verified Linux images."""
from argparse import ArgumentParser
from difflib import unified_diff
from pathlib import Path
import sys

from benchmarks.trig_wave import ENTRY as WAVE
from patcher.release import PRODUCT
from .motion_local import DIS, SITES, digest, shape
from .root_flow import START as MOTION, require


def intervals():
    for name, (_, start, stop, *_) in sorted(SITES.items(), key=lambda item: item[1][1]):
        yield name, WAVE if name == "wave" else MOTION, start, stop


def disassemble(data, start, stop):
    """Reject an unknown opcode or a range ending inside an instruction."""
    lines = []
    cursor = start
    for op in DIS.disasm(data[start:stop], start):
        require(op.address == cursor, "gap in disassembly", hex(cursor))
        lines.append(f"{op.address:#x}  {op.mnemonic} {op.op_str}".rstrip() + "\n")
        cursor += op.size
    require(start < stop == cursor, "incomplete disassembly", hex(cursor), hex(stop))
    return lines


def compare(stock, trial, *, site=None, summary=False):
    require(site is None or site in SITES, "unknown interval", site)
    require(digest(trial) == PRODUCT, "expected the verified v30d image")
    # Validate both files and every byte outside the edits even for a single site.
    changes = shape(stock, trial)
    rows = []
    for name, entry, start, stop in intervals():
        if site is not None and site != name:
            continue
        label = f"region_{entry:x}/{name}"
        if summary:
            rows.append(f"{label}  [{start:#x}, {stop:#x})  {changes[name]}/{stop-start} bytes changed\n")
        else:
            rows.extend(unified_diff(disassemble(stock, start, stop),
                                     disassemble(trial, start, stop),
                                     fromfile="stock/"+label, tofile="v30d/"+label))
    return "".join(rows)


def main():
    parser = ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("stock", type=Path, help="original Linux 27144646 executable")
    parser.add_argument("v30d", type=Path, help="output of aya.py build")
    parser.add_argument("--site", choices=sorted(SITES), help="show just one edited interval")
    parser.add_argument("--summary", action="store_true", help="show changed byte counts only")
    args = parser.parse_args()
    try:
        sys.stdout.write(compare(args.stock.read_bytes(), args.v30d.read_bytes(),
                                 site=args.site, summary=args.summary))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
