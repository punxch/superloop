"""Test-only #7 fixture. No listener, service registration, account lookup or dispatch."""

from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import stat
import struct
import threading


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


def fingerprint(parent, name, device):
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "file type or alias")
        require(before.st_dev == device and before.st_size <= 32 * 1024 * 1024, "file bounds")
        mark = identity(fd)
        data = stream.read(before.st_size + 1)
        after = os.fstat(fd)
        require(len(data) == before.st_size and before.st_ctime_ns == after.st_ctime_ns
                and after.st_nlink == 1 and identity(fd) == mark, "unstable input")
        return mark, sha256(data).digest()


def inventory(parent, device):
    result = {}
    for name in os.listdir(parent):
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            with directory(name, parent) as sub:
                require(os.fstat(sub).st_dev == device, "nested device")
                result[name] = identity(sub), inventory(sub, device)
        else:
            require(stat.S_ISREG(info.st_mode), "unexpected file type")
            result[name] = fingerprint(parent, name, device)
    return result


def release_files(tree, prefix=Path()):
    for name, (mark, item) in tree.items():
        if stat.S_ISDIR(mark[3]):
            require(item, "unexpected empty directory")
            yield from release_files(item, prefix / name)
        else:
            require(not mark[3] & 0o222, "writable installed file")
            yield prefix / name, (stat.S_IMODE(mark[3]), item)


def create(parent, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(fd)
    os.fsync(parent)


class Store:
    """The test coordinator holds the pins, peer and completed slots outside the client tree.

    A single writer serializes one synthetic window. Losing the coordinator is
    outside this fixture: never rebuild a trusted checkpoint from an unknown inbox.
    """

    def __init__(self, root, approved_volume, expected):
        self.root = root
        self.lock = threading.Lock()
        self.peer = object()
        self.closed = False
        self.slots = {}
        with directory(root) as base:
            self.volume = approved_volume
            volume(base).check(self.volume)
            self.root_id = identity(base)
            self.dirs = {}
            for name in ("trusted", "private", "public"):
                with directory(name, base) as fd:
                    volume(fd).check(self.volume)
                    self.dirs[name] = identity(fd)
            with directory("trusted", base) as fd:
                self.install = inventory(fd, self.volume.device)
                require(dict(release_files(self.install)) == expected, "untrusted initial installation")
            with directory("private", base) as fd:
                require(not os.listdir(fd), "initial state not empty")

    @contextmanager
    def checked_installation(self):
        """Verify fixed program and directory pins before consulting mutable state."""
        with directory(self.root) as base:
            volume(base).check(self.volume)
            require(identity(base) == self.root_id and set(os.listdir(base)) == self.dirs.keys(),
                    "installation root changed")
            for name, pin in self.dirs.items():
                with directory(name, base) as fd:
                    volume(fd).check(self.volume)
                    require(identity(fd) == pin, "directory changed")
                    if name == "trusted":
                        require(inventory(fd, self.volume.device) == self.install, "program or config changed")
            with directory("private", base) as state:
                require(identity(state) == self.dirs["private"], "state replaced")
                yield state

    @contextmanager
    def checked(self):
        with self.checked_installation() as state:
            require(set(os.listdir(state)) == self.slots.keys(), "unknown or altered state")
            require(inventory(state, self.volume.device) == self.slots, "unknown or altered state")
            yield state

    def receive(self, peer, slot, message, *, interrupt=False):
        # A trusted test harness supplies the peer independently of the untrusted bytes.
        require(peer is self.peer and type(slot) is str and slot in ("r1", "r2"), "unregistered peer or slot")
        require(type(message) in (bytes, bytearray) and 0 < len(message) <= 1024, "message bounds")
        pinned = bytes(message)
        require(pinned in (b"fixture new pure A\n", b"fixture new pure B\n"), "invalid request")
        digest = sha256(pinned).digest()
        with self.lock:
            require(not self.closed, "closed")
            try:
                with self.checked() as state:
                    if slot in self.slots:
                        return "replay" if self.slots[slot][1] == digest else "conflict"
                    if any(previous == digest for _, previous in self.slots.values()):
                        return "conflict"
                    create(state, slot, pinned)
                    if interrupt:
                        raise InterruptedError("after sync, before confirmation")
                    mark = fingerprint(state, slot, self.volume.device)
                    require(mark[1] == digest, "snapshot differs")
                    self.slots[slot] = mark
                with self.checked():
                    return "captured"
            except (OSError, Refused):
                self.closed = True
                raise
