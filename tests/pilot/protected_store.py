"""Test-only #7 fixture. No listener, service registration, account lookup or dispatch."""

from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import sys
import threading

# Source imports use the packaging module. A staged probe has its own adjacent
# copy and must never search for a checkout outside the protected directory.
HERE = Path(__file__).resolve().parent
if HERE.parts[-2:] == ("tests", "pilot"):
    sys.path.insert(0, str(HERE.parents[1] / "packaging"))

from protected_fs import (Refused, Volume, create, directory, fingerprint, identity, inventory,
                          release_files, require, volume)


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
