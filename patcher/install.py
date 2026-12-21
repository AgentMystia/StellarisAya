"""Opt in to one validated local ELF. No platform client or remote operations."""

import contextlib
import fcntl
import hashlib
import os
import shutil
import stat
import tempfile
from pathlib import Path


def require(test, message):
    if not test:
        raise ValueError(message)


def identity(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode), f"Not a regular file: {path}")
        return hashlib.file_digest(f, "sha256").hexdigest(), st


def checked(path, expected):
    digest, st = identity(path)
    require(digest == expected, f"Unexpected SHA-256 {digest} for {path}")
    return st


def ensure_closed(target):
    for item in Path("/proc").glob("[0-9]*"):
        try:
            if item.stat().st_uid != os.getuid():
                continue
            if (item / "comm").read_bytes().strip() == b"stellaris" or (item / "exe").samefile(
                target
            ):
                raise RuntimeError("Close Stellaris before changing the installed executable.")
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue


@contextlib.contextmanager
def locked(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def stage(folder, source, expected, mode):
    fd, filename = tempfile.mkstemp(dir=folder, prefix=".stellaris-aya-")
    tmp = Path(filename)
    try:
        with os.fdopen(fd, "wb") as f, source.open("rb") as src:
            shutil.copyfileobj(src, f, 1024 * 1024)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        checked(tmp, expected)
        yield tmp
    finally:
        tmp.unlink(missing_ok=True)


def backup(target, saved, original):
    if not os.path.lexists(saved):
        checked(target, original)
        saved.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with locked(saved.parent) as fd, stage(saved.parent, target, original, 0o500) as tmp:
            # Exclusive creation, even if another writer raced the first check.
            os.link(tmp, saved)
            os.fsync(fd)
    verify_backup(target, saved, original)


def verify_backup(target, saved, original):
    st = checked(saved, original)
    require(
        st.st_uid == os.getuid()
        and not st.st_mode & 0o222
        and st.st_nlink == 1
        and not target.samefile(saved),
        "Need a separate, read-only original backup.",
    )


def replace(target, saved, source, original, current, expected):
    """Only replace the known counterpart. Failure before rename leaves it intact."""
    with locked(target.parent) as fd:
        verify_backup(target, saved, original)
        got, st = identity(target)
        if got == expected:
            return False
        require(got == current, f"Unrecognized installed ELF {got}. No changes made.")
        require(
            st.st_uid == os.getuid()
            and st.st_nlink == 1
            and st.st_mode & stat.S_IXUSR
            and not st.st_mode & 0o7000,
            "Unsupported installed file permissions or links.",
        )
        require(not os.listxattr(target), "Refusing to lose file attributes.")
        ensure_closed(target)
        checked(source, expected)
        with stage(target.parent, source, expected, stat.S_IMODE(st.st_mode)) as tmp:
            require(tmp.stat().st_gid == st.st_gid, "Target group differs from staged group.")
            verify_backup(target, saved, original)
            again = checked(target, current)
            require(
                (again.st_dev, again.st_ino, again.st_ctime_ns)
                == (st.st_dev, st.st_ino, st.st_ctime_ns),
                "Installed file changed during staging.",
            )
            ensure_closed(target)
            os.replace(tmp, target)
            os.fsync(fd)
        checked(target, expected)
        return True
