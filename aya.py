"""Build, verify or switch the supported Stellaris Linux executable."""

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from patcher import ORIGINAL, RELEASE, install

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "build" / "stellaris"
BACKUP = Path.home() / ".local" / "state" / "StellarisAya" / ORIGINAL / "stellaris"


def publish(candidate):
    """Never overwrite another file or publish unverified bytes."""
    OUTPUT.parent.mkdir(mode=0o700, exist_ok=True)
    if os.path.lexists(OUTPUT):
        install.checked(OUTPUT, RELEASE)
        print("Already built", OUTPUT)
        return
    with install.stage(OUTPUT.parent, candidate, RELEASE, 0o500) as tmp:
        os.link(tmp, OUTPUT)
    print("Verified build", OUTPUT)


def compile_and_check(source, verify, count, seed):
    from patcher import build
    from verification import layout

    install.checked(source, ORIGINAL)
    raw = source.read_bytes()
    with tempfile.TemporaryDirectory(prefix="aya-") as scratch:
        folder = Path(scratch)
        build.make(folder, raw)
        candidate = folder / "stellaris"
        if install.identity(candidate)[0] != RELEASE:
            raise ValueError(
                "Output differs from the tested build. Check GCC and binutils versions."
            )
        layout.verify(folder, raw)
        if not verify:
            publish(candidate)
            return
        from verification import blocks, negative, shadow

        subprocess.run(
            [sys.executable, "-I", "-B", ROOT / "verification" / "proofs.py"], check=True
        )
        blocks.compare(folder, raw, seed, count)
        audit = folder / "audit"
        shadow.make(folder, audit, raw)
        negative.verify(folder, audit)
        blocks.compare(folder, raw, 27144646, min(count, 2048), audit)
        print("Offline verification passed.")


def switch(action, target):
    digest, st = install.identity(target)
    if action == "status":
        kind = {ORIGINAL: "original", RELEASE: "patched"}.get(digest, "unknown")
        print(kind, digest, oct(st.st_mode & 0o777), target)
        if os.path.lexists(BACKUP):
            install.verify_backup(target, BACKUP, ORIGINAL)
            print("Verified backup", BACKUP)
        return
    if digest not in (ORIGINAL, RELEASE):
        raise ValueError("Unrecognized installed file. No changes made.")
    if target.resolve() in (BACKUP.resolve(), OUTPUT.resolve()):
        raise ValueError("Specify the installed game executable.")
    if action == "install":
        install.checked(OUTPUT, RELEASE)
        install.backup(target, BACKUP, ORIGINAL)
        print("Verified backup", BACKUP)
        changed = install.replace(target, BACKUP, OUTPUT, ORIGINAL, ORIGINAL, RELEASE)
    elif digest == ORIGINAL:
        changed = False
    else:
        changed = install.replace(target, BACKUP, BACKUP, ORIGINAL, RELEASE, ORIGINAL)
    print("Replaced" if changed else "Already in requested state", target)


def main():
    if not __debug__:
        raise RuntimeError("Do not use Python optimization flags. Assertions are required.")
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for action, help_text in (
        ("build", "Build the exact release in build/ without changing the input"),
        ("verify", "Rebuild in temporary storage and test against the original"),
        ("status", "Check the installed executable and existing backup"),
        ("install", "Back up and atomically replace an original installation"),
        ("restore", "Restore the exact original from the verified backup"),
    ):
        sub = commands.add_parser(action, help=help_text)
        sub.add_argument("executable", type=Path, help="Path to the Linux stellaris executable")
        if action == "verify":
            sub.add_argument("--seed", type=int, default=462202612)
            sub.add_argument(
                "--count", type=int, default=8192, help="Additional randomized cases per group"
            )
    args = parser.parse_args()
    target = args.executable.expanduser().absolute()
    if args.command in ("build", "verify"):
        if getattr(args, "count", 0) < 0:
            parser.error("--count must be nonnegative")
        compile_and_check(
            target, args.command == "verify", getattr(args, "count", 0), getattr(args, "seed", 0)
        )
    else:
        switch(args.command, target)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"StellarisAya: {error}") from error
