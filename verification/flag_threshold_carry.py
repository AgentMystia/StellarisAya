"""Test the full-width increment, unsigned borrow and direct fallthrough to POP."""
from argparse import ArgumentParser
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from unittest.mock import patch

import unicorn as uc

from patcher import ORIGINAL, build
from . import blocks, flag_threshold as first
from .flag_threshold import HEAD, SHORT, POP, HIT, MISS, RESTORE, HELPER, END, rem, signed
from .root_flow import require


CERT = first.CERT.with_name("flag-threshold-carry.json")
WIDTH = signed.SIZE


def fixture(lc, wrong=False):
    require(lc[SHORT:POP] == bytes.fromhex("ffc0 38c1 7ff4 29c8 7513 90"), "LC layout")
    body = bytes.fromhex("48ffc0 38c1 7ff3 29c8")+bytes([0x77 if wrong else 0x72, 0x12])
    require(len(body) == POP-SHORT, "CB extent")
    return lc[:SHORT]+body+lc[POP:]


def trace(image, guest, n, offset, match):
    vm = guest.uc
    base = signed.cases.BASE+offset
    desc = signed.cases.BASE+0x20000
    vm.mem_write(desc+0x10, blocks.q(base)+bytes(4)+n.to_bytes(4, "little"))
    vm.mem_write(base, (signed.cases.EQUAL if match else signed.cases.OTHER)+signed.cases.OTHER*(n-1))
    start = blocks.registers(Random(27144646)) | dict(rax=desc, rbx=signed.cases.NEEDLE)
    for reg, value in start.items():
        vm.reg_write(blocks.REG[reg], value)
    pcs, reads = [], []
    def op(vm, pc, size, _):
        pc -= blocks.B
        pcs.append((pc, image[pc:pc+size]))
    def read(vm, kind, addr, size, value, _):
        reads.append((vm.reg_read(blocks.REG["rip"])-blocks.B, addr, size))
    events = vm.hook_add(uc.UC_HOOK_CODE, op), vm.hook_add(uc.UC_HOOK_MEM_READ, read)
    try:
        vm.emu_start(blocks.B+HEAD-16, 0, count=5000)
    finally:
        for hook in events:
            vm.hook_del(hook)
    final = {k:vm.reg_read(v) for k,v in blocks.REG.items()}
    require(final["rip"] == blocks.B+(HIT if match else POP), "different exit")
    require([(a, w) for _, a, w in reads] == [(desc+0x1c, 4), (desc+0x10, 8)]+
            [(base+2*i, 2) for i in range(1 if match else n)], "different sequence")
    return pcs, reads, final


def observations(stock, lc, cb):
    machines = [(b, rem.guest(b)) for b in (stock, lc, cb)]
    rows = {}
    for n, off, first_hit in ((7, 0, True), (337, 4094, True), (7, 0, False),
                              *((n, 3680, False) for n in (296, 297, 298))):
        seq = [trace(blob, g, n, off, first_hit) for blob, g in machines]
        old, prior, new = seq
        require(prior[1:] == new[1:] and old[2] == new[2], "different observation")
        changed = []
        if first_hit:
            require(prior[0] == new[0], "first hit ran new code")
            changed = [hex(pc) for (pc, a), (other, b) in zip(old[0], new[0], strict=True)
                       if (pc, a) != (other, b)]
            require(changed == [hex(first.EMPTY)], "unexpected first hit change")
        else:
            require(len(new[0])+1 == len(prior[0]), "removed NOP")
        direct = [i for i, (pc, _, _) in enumerate(new[1][2:]) if pc == HEAD]
        rows[f"{off}/{n}/{'first' if first_hit else 'miss'}"] = dict(
            instructions=[len(v[0]) for v in seq], direct=len(direct),
            before_group=next((i for i, (pc, _, _) in enumerate(new[1][2:]) if pc != HEAD), len(direct)),
            first_changes=changed, cb_trace=build.digest(repr(new).encode()))
    return rows


def verify(stock, z8):
    require(__debug__ and build.digest(stock) == ORIGINAL and build.digest(z8) == rem.PARENT, "sources")
    prior = json.loads(first.CERT.read_bytes())
    lc = first.fixture(z8, "LC")
    cb, wrong = fixture(lc), fixture(lc, True)
    require(build.digest(lc[rem.START:END]) == prior["variants"]["LC"]["predicate"] and
            build.digest(cb[HELPER:HELPER+WIDTH]) == prior["variants"]["LC"]["helper"], "LC origin")
    result = dict(stock=ORIGINAL, parent=rem.PARENT, previous=build.digest(first.CERT.read_bytes()),
                  predicate=build.digest(cb[rem.START:END]), helper=build.digest(cb[HELPER:HELPER+WIDTH]),
                  proof=first.prefix(cb, "LC"), link=first.inherit(stock, z8, cb, "LC"),
                  observations=observations(stock, lc, cb))
    a, b, c = (rem.probe(x, 257, 1) for x in (stock, cb, wrong))
    require(a == b and a[0] is None and c[0] == POP and c[2]["rax"] == 0xffffff00, "missing wrong borrow")
    result["wrong"] = dict(length=257, readable=1, original_fault=hex(a[2]["rip"]-blocks.B),
                           altered=hex(c[0]), eax=hex(c[2]["rax"]),
                           query=first.prefix(wrong, "LC", True)["queries"]["visible"])
    with TemporaryDirectory() as tmp, patch.object(rem.native, "SOURCE", signed.SOURCE):
        folder = Path(tmp)
        original, _ = rem.native.process(folder/"O", stock, 0)
        with patch.object(rem.native, "HEAD", RESTORE):
            signals, data = rem.native.process(folder/"CB", cb, WIDTH)
        require(original == signals and len(signals) == 10720, "signal")
        result.update(signals=data, exits=rem.exits(folder/"pop", cb, WIDTH), events=rem.events(stock, cb))
    return result


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("out", type=Path)
    cli.add_argument("--set", choices=(1, 2), type=int, default=1)
    opts = cli.parse_args()
    raw = Path("../../bootstrap/stellaris").read_bytes()
    image = Path(f"../build/aya-equivalence/flag-set{opts.set}/Z8/stellaris").read_bytes()
    result = verify(raw, image)
    with opts.out.open("x") as stream:
        print(json.dumps(result, sort_keys=True, indent=1), file=stream)
    print(result["observations"], result["wrong"])
