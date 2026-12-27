"""Bind the local, conditional proofs to the instruction bytes actually in J."""
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

from benchmarks import trig_proof, trig_wave as wave, trig_compatibility as angle
from patcher import (ORIGINAL, V25RA, build, flag_page, fourth_root, packed_roots,
                     page_roots, composed)
from . import (register_paths as kernel, signed_all as signed, fourth_paths as fourth,
               fourth_cost_paths as cost, flag_threshold as threshold,
               band_math, mutation_refinement_roots as recurrence)
from .root_flow import require
from .stock_layout import sha, ROOT, FLAGS, FLAG, CORE, ROOT_ALIGNMENT


HERE = Path(__file__).resolve().parents[1]
EVIDENCE = HERE/"evidence"


def read(name):
    return json.loads((EVIDENCE/(name+".json")).read_bytes())


def canonical(x):
    return json.loads(json.dumps(x))


def queries(value):
    counts = Counter()
    def walk(v):
        if isinstance(v,dict):
            if "query" in v and v.get("status") in ("sat","unsat"):
                counts[v["status"]] += 1
            for part in v.values():
                walk(part)
        elif isinstance(v,list):
            for part in v:
                walk(part)
    walk(value)
    return dict(counts)


def compare(observed, reference, label):
    row = canonical(observed)
    require(row == reference,"different local proof",label)
    return dict(checks=queries(row),
                digest=sha(json.dumps(row,sort_keys=True,separators=(",",":")).encode()))


def register_kernel(stock, image):
    # Compare the whole certificate except its old *carrier* identity, which we
    # check separately. All instructions, operands, targets and controls matter.
    reference = read("proof-v24k")["registers"]
    require(reference["candidate"] == composed.IMAGES["v24k"], "K certificate")
    report = kernel.verify(stock, image, roots=False)
    require(report["candidate"] == sha(image), "local proof on wrong final image")
    return compare(report,reference|{"candidate":report["candidate"]},"K")


def roots(stock, image, folder):
    saved = read("proof-v25ra")
    old = read("proof-v27dc")
    plan, assembler = packed_roots.PAIRS["v25ra"]
    bridge, manifest = assembler.build_from_stock(stock, folder/"bridge")
    require(manifest["size"] == plan.width and manifest["sha256"] == plan.parent, "root source")
    ra = page_roots.write(stock, bridge, folder/"ra", plan)
    require(sha(ra) == V25RA == saved["candidate"] and saved["original"]==ORIGINAL,
            "three-site reference")
    # All parent bytes, including the arithmetic which constructs each
    # operand, must agree. Only the fourth cut is covered by the D proof.
    lo,hi = CORE["root_d"]
    require(ra[signed.START:lo] == image[signed.START:lo] and
            ra[hi:signed.END] == image[hi:signed.END], "altered three-root function")
    limit = ROOT[0]+plan.width
    require(ra[ROOT[0]:limit] == image[ROOT[0]:limit], "altered three-root helper")
    require((limit,cost.BASE) == ROOT_ALIGNMENT and
            image[limit:cost.BASE] == bytes.fromhex("90 0f1f4000") and
            cost.LAST==ROOT[1],"fourth alignment")
    details = saved["paths"]
    checks = dict(
        arithmetic=compare(signed.Arithmetic.proof(),details["proof"],"root recurrence"),
        registers=compare(signed.split_paths.verify(stock,image,details["roots"],guarded=True,
                          full_inputs=signed.base.WHOLE,exact_small=True), details["registers"],
                          "three final root paths"),
        interval=compare(band_math.certificate(),old["interval"],"fourth band"),
        induction=compare(recurrence.induction(),old["induction"],"integer root induction"))
    original_d = fourth_root.compact(stock,folder/"d")
    require(sha(original_d)==fourth_root.PRODUCT,"fourth reference")
    checks["fourth_reference"] = compare(fourth.prove(stock,original_d),old["arithmetic"],"fourth base")
    checks["fourth_linked"] = compare(cost.proof(stock,image,original_d),old["changed"],"fourth final")
    return checks, ra


def motion(stock,image):
    prior = read("proof-v28m")["angle"]
    block = image[wave.START:wave.STOP]
    require(sha(block)==trig_proof.BLOCK and
            image[wave.ENTRY:wave.START]==stock[wave.ENTRY:wave.START] and
            image[wave.STOP:wave.END]==stock[wave.STOP:wave.END] and
            sha(image[wave.ENTRY:wave.END])==prior["helper"], "different Wave boundaries")
    live = {hex(k):trig_proof.dead_values(image,k) for k in (wave.SECOND,wave.FOURTH,wave.EXIT)}
    return dict(arithmetic=compare(trig_proof.arithmetic(),prior["arithmetic"],"angle proof"),
                paths=compare(trig_proof.symbolic(block),prior["symbolic"],"angle paths"),
                live=compare(live,prior["live"],"angle dependencies"),
                callers=compare(angle.callers(image,ELFFile(BytesIO(image))),prior["callers"],"angle callers"))


def country(stock,image,ra,folder):
    prior = read("flag-threshold-carry")
    z8dir = folder/"z8"
    info = flag_page.construct(ra,z8dir,"Z8")
    z8 = (z8dir/"stellaris").read_bytes()
    require(sha(z8)==info["image"]==prior["parent"] and prior["stock"]==ORIGINAL,
            "unbound original scan")
    require(sha(image[FLAG:CORE["flag_tail"][1]])==prior["predicate"] and
            sha(image[slice(*FLAGS)])==prior["helper"],"changed predicate or helper")
    result = dict(
        initial=compare(threshold.prefix(image,"LC"),prior["proof"],"CB main"),
        handoff=compare(threshold.inherit(stock,z8,image,"LC"),prior["link"],"CB page handoff"),
        same_page=compare(threshold.signed.previous.prove(z8,threshold.rem.WIDTH,8)["queries"],
                          read("flag-threshold")["inherited"],"Z8 invariant"))
    # This bad condition has a genuine SAT witness on the final instruction
    # stream; it cannot be rejected only because its binary hash changed.
    at = threshold.POP-2
    require(image[at]==0x72,"no borrow gate")
    wrong = image[:at]+b"\x77"+image[at+1:]
    test = threshold.prefix(wrong,"LC",True)["queries"]["visible"]
    require(test==prior["wrong"]["query"] and test["status"]=="sat", "lost CB counterexample")
    result["mutant"] = test
    return result


def proof(stock, image):
    require(sha(stock)==ORIGINAL and __debug__,"wrong stock or disabled assertions")
    with TemporaryDirectory() as name:
        folder = Path(name).resolve()
        k = register_kernel(stock,image)
        r,ra = roots(stock,image,folder)
        m = motion(stock,image)
        f = country(stock,image,ra,folder)
    return dict(kernel=k,roots=r,wave=m,country=f)
