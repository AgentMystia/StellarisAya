"""Build, verify or switch the supported Stellaris Linux executable."""

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import patcher
from patcher import AUDIT, ORIGINAL, PREVIOUS, ORDERED, V11, V11S, V12, V12U, V13, V17, install
from patcher.release import PRODUCT as RELEASE, VERSION, V9

ROOT = Path(__file__).resolve().parent
PREVIOUS_OUTPUT = ROOT / "build" / "stellaris"
OUTPUT = ROOT / "build" / VERSION / "stellaris"
V9_OUTPUT = ROOT / "build" / "v9" / "stellaris"
ORDERED_OUTPUT = ROOT / "build" / "v10" / "stellaris"
V11_OUTPUT = ROOT / "build" / "v11" / "stellaris"
STACK_OUTPUT = ROOT / "build" / "v11s" / "stellaris"
V12_OUTPUT = ROOT / "build" / "v12" / "stellaris"
V12U_OUTPUT = ROOT / "build" / "v12u" / "stellaris"
V13_OUTPUT = ROOT / "build" / "v13" / "stellaris"
V17_OUTPUT = ROOT / "build" / "v17" / "stellaris"
V18_OUTPUT = ROOT / "build" / "v18" / "stellaris"
V19_OUTPUT = ROOT / "build" / "v19" / "stellaris"
V20_OUTPUT = ROOT / "build" / "v20" / "stellaris"
BACKUP = Path.home() / ".local" / "state" / "StellarisAya" / ORIGINAL / "stellaris"


def _variant(v10, v11):
    if v10 and v11:
        raise ValueError("Choose at most one version.")
    variants = {"v11s": (STACK_OUTPUT, V11S), "v12": (V12_OUTPUT, V12),
                "v12u": (V12U_OUTPUT, V12U), "v13": (V13_OUTPUT, V13),
                "v17": (V17_OUTPUT, V17), "v18": (V18_OUTPUT, patcher.V18),
                "v19": (V19_OUTPUT, patcher.V19), "v20": (V20_OUTPUT, patcher.V20)}
    if v11 in variants:
        return *variants[v11], v11, False
    if v11 is True:
        return V11_OUTPUT, V11, True, False
    if v10:
        return ORDERED_OUTPUT, ORDERED, False, True
    if v11 == "v9":
        return V9_OUTPUT, V9, False, False
    if v11 in (False, VERSION):
        return OUTPUT, RELEASE, VERSION, False
    raise ValueError(f"Unknown version {v11!r}.")


def installed_versions():
    return {ORIGINAL: "original", PREVIOUS: "previous patch (v8)", V9: "v9 patch",
            RELEASE: f"{VERSION} patch", ORDERED: "ordered patch (v10)", V11: "v11 patch",
            V13: "v13 patch", V17: "v17 patch"}


def publish(candidate, *, v10=False, v11=False):
    """Never overwrite another file or publish unverified bytes."""
    output, expected, _, _ = _variant(v10, v11)
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.path.lexists(output):
        install.checked(output, expected)
        print("Already built", output)
        return
    with install.stage(output.parent, candidate, expected, 0o500) as tmp:
        os.link(tmp, output)
    print("Verified build", output)


def original_source(source):
    digest = install.identity(source)[0]
    if digest != ORIGINAL and digest in installed_versions():
        install.verify_backup(source, BACKUP, ORIGINAL)
        return BACKUP
    install.checked(source, ORIGINAL)
    return source


def checked_release(source, folder):
    """Share the complete native and integer checks across build, verify and research."""
    from verification import motion_local

    report, proof = motion_local.checked_build(source, folder)
    install.checked(folder / "stellaris", RELEASE)
    if report["stock"] != ORIGINAL or report["product"] != RELEASE:
        raise ValueError("Unexpected image in release verification.")
    print(f"Verified {VERSION} against stock, {report['period']['total']:,} native movement pairs,"
          f" {report['period']['callers']['inputs']:,} angles, including native unwind checks.")
    return report, proof


def compile_and_check(source, verify, count, seed, native_unwind=False, *, v10=False, v11=False):
    _, expected, is_v11, is_v10 = _variant(v10, v11)
    source = original_source(source)
    if is_v11 == VERSION:
        with tempfile.TemporaryDirectory(prefix="aya-") as scratch:
            folder = Path(scratch) / VERSION
            report, _ = checked_release(source, folder)
            candidate = folder / "stellaris"
            if verify and count:
                from verification.motion_local import random_roots
                checked = random_roots(source.read_bytes(), candidate.read_bytes(), count, seed)
                print(f"Matched {checked:,} extra root cases with seed {seed}.")
            if not verify:
                publish(candidate, v10=v10, v11=v11)
            return report

    from patcher import build
    from verification import layout

    raw = source.read_bytes()
    with tempfile.TemporaryDirectory(prefix="aya-") as scratch:
        folder = Path(scratch)
        build.make(folder, raw, ordered=is_v10, v11=is_v11)
        candidate = folder / "stellaris"
        if install.identity(candidate)[0] != expected:
            raise ValueError(
                "Output differs from the tested build. Check GCC and binutils versions."
            )
        layout.verify(folder, raw, ordered=is_v10, v11=is_v11)
        if not verify:
            # The legacy compiler uses two false flags for v9. Preserve the
            # explicit CLI version when selecting the destination and hash.
            publish(candidate, v10=v10, v11=v11)
            return
        from verification import blocks, negative, shadow

        if native_unwind:
            subprocess.run(
                [sys.executable, "-I", "-B", ROOT / "verification" / "native_frames.py",
                 source, candidate], check=True
            )

        subprocess.run(
            [sys.executable, "-I", "-B", ROOT / "verification" / "proofs.py"], check=True
        )
        blocks.compare(folder, raw, seed, count)
        if is_v11:
            # Rebuild both historical controls in separate temporary trees.
            # Neither control nor candidate enters the installation.
            from verification import v11_suite
            v9dir = folder / "v9"
            v10dir = folder / "v10"
            v9dir.mkdir()
            v10dir.mkdir()
            build.make(v9dir, raw)
            build.make(v10dir, raw, ordered=True)
            install.checked(v9dir / "stellaris", V9)
            install.checked(v10dir / "stellaris", ORDERED)
            previous = None
            current = is_v11 in patcher.CURRENT_BUILDS
            if is_v11 == "v11s" or current:
                control = folder / "v11"
                control.mkdir()
                build.make(control, raw, v11=True)
                previous = (control / "stellaris").read_bytes()
            data = candidate.read_bytes()
            v9 = (v9dir / "stellaris").read_bytes()
            ordered = (v10dir / "stellaris").read_bytes()
            if current:
                stack = folder / "v11s"
                stack.mkdir()
                build.make(stack,raw,v11="v11s")
                stack_data = (stack / "stellaris").read_bytes()
            if is_v11 in patcher.PRECISE_BUILDS:
                from verification import v13
                prior = folder / "v12u"
                prior.mkdir()
                build.make(prior,raw,v11="v12u")
                result = v13.verify(raw, v9, ordered, previous, stack_data,
                                    (prior / "stellaris").read_bytes(), data, version=is_v11)
                if is_v11 in patcher.V17_BUILDS and is_v11 != "v17":
                    from verification import scan_interference
                    control = folder / "v17"
                    control.mkdir()
                    build.make(control, raw, v11="v17")
                    result["interference"] = scan_interference.compare(
                        raw, (control / "stellaris").read_bytes(), data)
                print("Offline", is_v11, "verification passed.")
                return result
            v11_suite.verify(raw, v9, ordered, data, previous=previous,
                             current=current, serial=is_v11=="v12u")
            if current:
                from verification import future_rows
                future_rows.verify(raw,stack_data,data)
            if is_v11 == "v12u":
                from verification import serial_vectors
                serial_vectors.verify(raw,data)
            print("Offline", is_v11 if previous else "v11", "verification passed.")
            return
        if is_v10:
            # Build the historical control in a separate temporary tree.
            # Neither the control nor the candidate enters the installation.
            from verification import ordered_suite
            baseline = folder / "baseline"
            baseline.mkdir()
            build.make(baseline, raw)
            install.checked(baseline / "stellaris", V9)
            ordered_suite.verify(raw, (baseline / "stellaris").read_bytes(), candidate.read_bytes())
            print("Offline v10 verification passed.")
            return
        audit = folder / "audit"
        shadow.make(folder, audit, raw)
        # The live comparison totals only apply to the exact tested image.
        install.checked(audit / "stellaris", AUDIT)
        negative.verify(folder, audit, raw)
        blocks.compare(folder, raw, 27144646, min(count, 2048), audit)
        print("Offline verification passed.")


def switch(action, target, *, v10=False, v11=False):
    if action not in ("status", "install", "restore"):
        raise ValueError("Unknown switch operation.")
    if v11 in ("v11s", "v12", "v12u", "v18", "v19", "v20", "v21b", "v22p", "v22q",
               "v23l", "v23d", "v23w", "v23s", "v24k", "v24e", "v24t",
               *patcher.ROOT_RESEARCH):
        raise ValueError(f"{v11} is for isolated trials only.")
    output, expected, _, _ = _variant(v10, v11)
    digest, st = install.identity(target)
    known = installed_versions()
    if action == "status":
        kind = known.get(digest, "unknown")
        print(kind, digest, oct(st.st_mode & 0o777), target)
        print("Default build", VERSION)
        if os.path.lexists(BACKUP):
            install.verify_backup(target, BACKUP, ORIGINAL)
            print("Verified backup", BACKUP)
        elif digest != ORIGINAL and digest in known:
            print("Original backup missing. Restore and upgrade require", BACKUP)
        return
    if digest not in known:
        raise ValueError("Unrecognized installed file. No changes made.")
    if target.resolve() in (BACKUP.resolve(), OUTPUT.resolve(), V9_OUTPUT.resolve(), ORDERED_OUTPUT.resolve(),
                            V11_OUTPUT.resolve(), V13_OUTPUT.resolve(), V17_OUTPUT.resolve(),
                            PREVIOUS_OUTPUT.resolve()):
        raise ValueError("Specify the installed game executable.")
    if action == "install":
        install.checked(output, expected)
        install.backup(target, BACKUP, ORIGINAL)
        print("Verified backup", BACKUP)
        changed = install.replace(target, BACKUP, output, ORIGINAL, digest, expected)
    elif digest == ORIGINAL:
        changed = False
    else:
        changed = install.replace(target, BACKUP, BACKUP, ORIGINAL, digest, ORIGINAL)
    print("Replaced" if changed else "Already in requested state", target)


def research(source, variant, output):
    """Rebuild and check an isolated image. Do not touch installation paths."""
    from patcher import composed, inplace, motion_local
    from verification import inplace_evidence

    if variant == motion_local.VERSION:
        expected = motion_local.PRODUCT
    elif variant in patcher.ROOT_RESEARCH:
        expected = patcher.ROOT_RESEARCH[variant]
    elif variant in composed.IMAGES:
        expected = composed.IMAGES[variant]
    else:
        expected, _ = inplace.VARIANTS[variant]
    if os.path.lexists(output):
        raise ValueError("Choose a new directory for the research result.")
    install.checked(source, ORIGINAL)
    with tempfile.TemporaryDirectory(prefix="aya-research-") as tmp:
        folder = Path(tmp)
        if variant == motion_local.VERSION:
            folder = folder / "checked"
            report, proof = checked_release(source, folder)
            count = len(report["changed"])
        elif variant in patcher.ROOT_RESEARCH:
            folder = folder / "checked"
            if variant in ("v25h","v25i"):
                from verification import bridge_roots, page_roots
                audit = {"v25h":bridge_roots, "v25i":page_roots}[variant]
                report, proof = audit.checked_build(source,folder)
            elif variant == "v26b":
                from verification import band_compact
                report, proof = band_compact.checked_build(source,folder)
            else:
                from verification import packed_roots
                report, proof = packed_roots.checked_build(source,folder,variant)
            if report["candidate"] != expected:
                raise ValueError("Wrong arithmetic product.")
            count = len(composed.sites("v24e"))
        elif variant in composed.IMAGES:
            from verification import composed_evidence
            report, proof = composed_evidence.checked_build(source, folder, variant)
            parts = report["inventory"]
            count = len(parts["fixed_intervals"]) + parts.get("parent_layout", {}).get("edits", 0)
        else:
            report, proof = inplace_evidence.checked_build(source.read_bytes(), folder, variant)
            count = len(report["layout"]["intervals"])
        print("Verified", count, "intervals for", variant)
        output.mkdir(parents=True, mode=0o700)
        for name, data in (("manifest.json", (folder/"manifest.json").read_bytes()),
                           (f"proof-{variant}.json", proof)):
            with (output/name).open("xb") as f:
                f.write(data)
        with install.stage(output, folder/"stellaris", expected, 0o500) as staged:
            os.link(staged, output/"stellaris")
    print("Isolated research image", output/"stellaris")


def main():
    if not __debug__:
        raise RuntimeError("Do not use Python optimization flags. Assertions are required.")
    parser = argparse.ArgumentParser(description=f"{__doc__} Default patch is {VERSION}.", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    lab = commands.add_parser("research", help="Rebuild and verify an experiment outside the installation")
    lab.add_argument("executable", type=Path, help="Unmodified Linux 27144646 executable")
    lab.add_argument("variant", choices=("v22p", "v22q", "v23l", "v23d", "v23w", "v23s",
                                         "v24k", "v24e", "v24t", *patcher.ROOT_RESEARCH, "v30d"))
    lab.add_argument("output", type=Path, help="New directory for the image, edit map and proof")
    for action, help_text in (
        ("build", "Build the selected patch without changing the input"),
        ("verify", "Rebuild in temporary storage and test against the original"),
        ("status", "Check the installed executable and existing backup"),
        ("install", "Back up and atomically replace an original installation"),
        ("restore", "Restore the exact original from the verified backup"),
    ):
        sub = commands.add_parser(action, help=help_text, allow_abbrev=False)
        sub.add_argument("executable", type=Path, help="Path to the Linux stellaris executable")
        if action in ("build", "verify", "install"):
            choice = sub.add_mutually_exclusive_group()
            choice.add_argument("--v30d", dest="v11", action="store_const", const=VERSION, default=False,
                                help="Select v30d (default).")
            choice.add_argument("--v9", dest="v11", action="store_const", const="v9",
                                help="Select the previous v9 build in build/v9/.")
            choice.add_argument("--v10", action="store_true", help="Select v10 in build/v10/.")
            choice.add_argument("--v11", action="store_true", help="Select v11 in build/v11/.")
            choice.add_argument("--v13", dest="v11", action="store_const", const="v13",
                                help="Select the function-verified v13 in build/v13/.")
            choice.add_argument("--v17", dest="v11", action="store_const", const="v17",
                                help="Select the serial SIMD v17 in build/v17/.")
            if action != "install":
                choice.add_argument("--v20", dest="v11", action="store_const", const="v20",
                                    help="Check the fully ordered four/eight-way search experiment.")
                choice.add_argument("--v19", dest="v11", action="store_const", const="v19",
                                    help="Check the experiment with ordered global-flag reads.")
                choice.add_argument("--v18", dest="v11", action="store_const", const="v18",
                                    help="Build or check the single-pass SIMD experiment.")
                choice.add_argument("--v11s", dest="v11", action="store_const", const="v11s",
                                    help="Select the experimental stack guards in build/v11s/.")
                choice.add_argument("--v12", dest="v11", action="store_const", const="v12",
                                    help="Use only current rows in build/v12/.")
                choice.add_argument("--v12u", dest="v11", action="store_const", const="v12u",
                                    help="Use unrolled serial searches in build/v12u/.")
        if action == "verify":
            sub.add_argument(
                "--native-unwind", action="store_true",
                help="Test the system unwinder with native fixtures (always on for v30d).",
            )
            sub.add_argument("--seed", type=int, default=462202612)
            sub.add_argument(
                "--count", type=int, default=8192, help="Additional randomized cases per group"
            )
    args = parser.parse_args()
    target = args.executable.expanduser().absolute()
    if args.command == "research":
        research(target, args.variant, args.output.expanduser().absolute())
    elif args.command in ("build", "verify"):
        if getattr(args, "count", 0) < 0:
            parser.error("--count must be nonnegative")
        compile_and_check(
            target, args.command == "verify", getattr(args, "count", 0), getattr(args, "seed", 0),
            native_unwind=getattr(args, "native_unwind", False),
            v10=args.v10, v11=args.v11,
        )
    else:
        switch(args.command, target, v10=getattr(args, "v10", False),
               v11=getattr(args, "v11", False))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"StellarisAya: {error}") from error
