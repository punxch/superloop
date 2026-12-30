"""Inert, private login fixture. No service definition, user settings or executable command."""
from contextlib import contextmanager
import json
import os
import stat
import tempfile

from history_v2 import digest, inventory, raw, read
from offline_migration import AREA, save
from offline_recovery import NEW, package


class Denied(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Denied(reason)


def directory(path):
    require(path.is_dir() and path.resolve() == path, "directory")
    info = path.stat()
    require(info.st_uid == os.geteuid() and not info.st_mode & 0o022, "ownership")
    return info.st_dev, info.st_ino


def checked(path, expected, reason):
    require(path.is_file() and path.resolve() == path, reason)
    info = path.stat()
    require(info.st_uid == os.geteuid() and not info.st_mode & 0o022 and info.st_nlink == 1, reason)
    require(digest(raw(path)) == expected, reason)


class Profile:
    """The in-memory reference is outside the replaceable simulated mount."""
    def __init__(self, work):
        self.work = work
        self.prefs = work / "preferences"
        self.prefs.mkdir(mode=0o700)
        save(self.prefs / "unrelated.json", b"{}")
        self.before = inventory(self.prefs)
        self.entry = self.prefs / "simulation.json"
        self.mount = work / "stand-in"
        self.root = self.mount / "isolated"
        self.paths = (self.mount, self.root, self.root / AREA)
        self.dirs = tuple(directory(p) for p in self.paths)
        self.binary = self.root / package.BIN
        self.manifest = self.root / package.REL / "manifest.json"
        self.control = self.root / AREA / "control.json"
        self.expected = [(p, digest(raw(p)), reason) for p, reason in (
            (self.binary, "binary"), (self.manifest, "manifest"), (self.control, "control"))]
        self.data = json.dumps(dict(simulation_only=True, version=NEW, uid=os.geteuid(),
                                    paths=self.dirs, hashes=[sha for _, sha, _ in self.expected]),
                               sort_keys=True).encode()
        self.attempted = set()
        self.revoked = False

    def register(self):
        require(not self.revoked, "revoked")
        save(self.entry, self.data)
        assert inventory(self.prefs) == self.before | {self.entry.name: digest(self.data)}

    def revoke(self):
        if not self.revoked:
            checked(self.entry, digest(self.data), "settings")
            self.entry.rename(self.work / "withdrawn.json")
            self.revoked = True
        assert inventory(self.prefs) == self.before

    def evaluate(self, session, uid):
        require(not self.revoked, "revoked")
        require(session not in self.attempted, "already checked")
        self.attempted.add(session)
        require(uid == os.geteuid() != 0, "user")
        require(stat.S_IMODE(self.prefs.stat().st_mode) == 0o700, "private directory")
        directory(self.prefs)
        checked(self.entry, digest(self.data), "settings")
        require(stat.S_IMODE(self.entry.stat().st_mode) == 0o600, "private settings")
        require(tuple(directory(p) for p in self.paths) == self.dirs, "identity")
        for path, sha, reason in self.expected:
            checked(path, sha, reason)
        require(os.access(self.binary, os.X_OK), "not executable")
        state = read(self.control)
        require(state["version"] == NEW and state["phase"] == "ready" and not state["window"]
                and not state["owner"] and not any((self.root / AREA / "windows").iterdir()), "not idle")
        # Check actual file creation, not just access bits. Never write a request.
        probe = self.root / AREA
        with tempfile.TemporaryFile(dir=probe) as stream:
            stream.write(b"fixture")
            stream.seek(0)
            require(stream.read() == b"fixture", "unwritable")


@contextmanager
def changed_mode(path, bits):
    prior = stat.S_IMODE(path.stat().st_mode)
    path.chmod(bits)
    try:
        yield
    finally:
        path.chmod(prior)


@contextmanager
def substitute(path, content, evidence):
    """Keep the original file intact and put the test input back into evidence after the check."""
    original = path.with_suffix(path.suffix + ".original")
    path.rename(original)
    try:
        save(path, content)
        yield
    finally:
        path.rename(evidence / (path.name + ".rejected"))
        original.rename(path)
