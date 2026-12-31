"""Descriptor-relative macOS volume, directory and file checks for protected staging."""

from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import stat
import struct


class Refused(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Refused(reason)


@dataclass(frozen=True)
class Volume:
    uuid: bytes
    device: int
    flags: int

    def check(self, pinned):
        # Darwin MNT_LOCAL, MNT_IGNORE_OWNERSHIP, MNT_RDONLY and MNT_NOEXEC.
        require(len(self.uuid) == 16 and any(self.uuid), "volume id unavailable")
        require(self.flags & 0x1000 and not self.flags & 0x200005, "mount policy")
        require(self == pinned, "volume changed")


def volume(fd):
    # Darwin sys/attr.h. Read flags and UUID together from the opened directory.
    attrs = struct.pack("=HH5I", 5, 0, 0, 0x80000000 | 0x4000 | 0x40000, 0, 0, 0)
    result = ctypes.create_string_buffer(24)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.fgetattrlist(fd, attrs, result, len(result), 0):
        raise OSError(ctypes.get_errno(), "cannot establish volume identity")
    length, flags, uuid = struct.unpack("=II16s", result.raw)
    require(length == len(result), "incomplete volume attributes")
    return Volume(uuid, os.fstat(fd).st_dev, flags)


@contextmanager
def directory(path, parent=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW_ANY, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def identity(fd):
    st = os.fstat(fd)
    require(st.st_uid == os.geteuid() and not st.st_mode & 0o077, "fixture owner or mode")
    return st.st_dev, st.st_ino, st.st_uid, st.st_mode


def fingerprint(parent, name, device, *, check=identity):
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "file type or alias")
        require(before.st_dev == device and before.st_size <= 32 * 1024 * 1024, "file bounds")
        mark = check(fd)
        data = stream.read(before.st_size + 1)
        after = os.fstat(fd)
        require(len(data) == before.st_size and before.st_ctime_ns == after.st_ctime_ns
                and after.st_nlink == 1 and check(fd) == mark, "unstable input")
        return mark, sha256(data).digest()


def inventory(parent, device, *, check=identity):
    result = {}
    for name in os.listdir(parent):
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            with directory(name, parent) as sub:
                require(os.fstat(sub).st_dev == device, "nested device")
                result[name] = check(sub), inventory(sub, device, check=check)
        else:
            require(stat.S_ISREG(info.st_mode), "unexpected file type")
            result[name] = fingerprint(parent, name, device, check=check)
    return result


def release_files(tree, prefix=Path()):
    for name, (mark, item) in tree.items():
        if stat.S_ISDIR(mark[3]):
            require(item, "unexpected empty directory")
            yield from release_files(item, prefix / name)
        else:
            require(not mark[3] & 0o222, "writable installed file")
            yield prefix / name, (stat.S_IMODE(mark[3]), item)


def create(parent, name, data, mode=0o600):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=parent)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(fd)
    os.fsync(parent)
