"""Offline macOS installation on the internal Data volume. No system install or service."""

from contextlib import ExitStack, contextmanager
import ctypes
from dataclasses import dataclass
import errno
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile

from protected_fs import (Volume, create, directory, fingerprint, identity, inventory,
                          release_files, require, volume)


# These paths are relative to an exclusively created test root, never to /.
PROGRAM_DIR = Path("Library/Application Support/Superloop")
STATE_DIR = Path("private/var/db/Superloop")
STATE_NAMES = ("queue", "ledger", "evidence")
TEMP = Path("/private/tmp")
PREFIX = "superloop-internal-"
BOOT = b'{"action":"version","desktop":false,"service":false,"dispatch":false}\n'
READY = "installation.json"
ENV = {"PATH": "/usr/bin:/bin", "HOME": "/var/empty", "LANG": "en_US.UTF-8"}


def _encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=bytes.hex).encode()


def _digest(data):
    return sha256(data).hexdigest()


def _no_acl(acl_found, error):
    require(not acl_found and error == errno.ENOENT, "extended ACL or missing evidence")


def require_no_acl(fd):
    # Darwin ACL_TYPE_EXTENDED. Even an ACL with deny entries requires separate review.
    libc = ctypes.CDLL(None, use_errno=True)
    libc.acl_get_fd_np.restype = ctypes.c_void_p
    ctypes.set_errno(0)
    acl = libc.acl_get_fd_np(fd, 0x100)
    error = ctypes.get_errno()
    if acl:
        libc.acl_free(ctypes.c_void_p(acl))
    _no_acl(bool(acl), error)


def _check(fd):
    mark = identity(fd)
    require_no_acl(fd)
    return mark


def data_volume():
    require(sys.platform == "darwin" and os.getuid() == os.geteuid() != 0, "test identity")
    with directory("/System/Volumes/Data") as fd:
        approved = volume(fd)
        approved.check(approved)
        return approved


@dataclass(frozen=True)
class ReleasePins:
    version: str
    archive: str
    manifest: str

    @property
    def executable(self):
        return Path("releases") / self.version / "superloop"

    def unpack(self, blob):
        """Consume only the exact, externally pinned archive. No tar extraction to disk."""
        require(type(blob) is bytes and _digest(blob) == self.archive, "archive digest")
        files = {}
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
            for item in archive:
                path = Path(item.name)
                require(item.isfile() and not path.is_absolute() and ".." not in path.parts
                        and path.parts and str(path) == item.name and path not in files
                        and 0 <= item.size <= 32 * 1024 * 1024, "archive member")
                with archive.extractfile(item) as stream:
                    files[path] = stream.read()
        manifest = self.executable.with_name("manifest.json")
        require(manifest in files and _digest(files[manifest]) == self.manifest, "manifest digest")
        meta = json.loads(files[manifest])
        require(meta["schema"] == 1 and meta["version"] == self.version
                and meta["target"] == "aarch64-apple-darwin" and self.executable in files
                and Path("boot.json") not in files, "release identity")
        require({str(p): _digest(b) for p, b in files.items() if p != manifest} == meta["files"],
                "release file set")
        files[Path("boot.json")] = BOOT
        return files


def _new_dir(fd, name):
    os.mkdir(name, 0o700, dir_fd=fd)
    os.fsync(fd)


def _write_program(parent, files, executable):
    # Build bottom up so each finished directory can be sealed immediately.
    groups = {}
    for path, data in files.items():
        if len(path.parts) == 1:
            create(parent, path.name, data, 0o500 if path == executable else 0o400)
        else:
            groups.setdefault(path.parts[0], {})[Path(*path.parts[1:])] = data
    for name, children in groups.items():
        _new_dir(parent, name)
        with directory(name, parent) as child:
            _check(child)
            subprogram = executable.relative_to(name) if executable.is_relative_to(name) else Path()
            _write_program(child, children, subprogram)
    os.fchmod(parent, 0o500)
    os.fsync(parent)


def _program_object(fd):
    mark = _check(fd)
    if stat.S_ISDIR(mark[-1]):
        require(stat.S_IMODE(mark[-1]) == 0o500, "writable program directory")
    return mark


@dataclass(frozen=True)
class Staging:
    root: Path
    root_id: tuple
    disk: Volume

    @classmethod
    def fresh(cls):
        disk = data_volume()
        with directory(TEMP) as parent:
            volume(parent).check(disk)
        root = Path(tempfile.mkdtemp(prefix=PREFIX, dir=TEMP))
        with directory(root) as fd:
            volume(fd).check(disk)
            return cls(root, _check(fd), disk)

    @contextmanager
    def _base(self):
        require(self.root.parent == TEMP and self.root.name.startswith(PREFIX), "offline root")
        data_volume().check(self.disk)
        with directory(self.root) as fd:
            volume(fd).check(self.disk)
            require(_check(fd) == self.root_id, "installation root changed")
            yield fd

    @contextmanager
    def _branch(self, base, relative, *, new=False):
        marks = []
        with ExitStack() as stack:
            fd = base
            for name in relative.parts:
                if new:
                    _new_dir(fd, name)
                elif fd != base:
                    require(os.listdir(fd) == [name], "unexpected sibling")
                fd = stack.enter_context(directory(name, fd))
                volume(fd).check(self.disk)
                marks.append(_check(fd))
            yield fd, marks

    def _record(self, base, *, expected=None):
        names = {"Library", "private"}
        if expected is None:
            names.add(READY)
        require(set(os.listdir(base)) == names, "incomplete or unexpected installation")
        with self._branch(base, PROGRAM_DIR) as (program, code):
            require(stat.S_IMODE(code[-1][-1]) == 0o500, "unsealed program")
            tree = inventory(program, self.disk.device, check=_program_object)
            if expected is not None:
                require(dict(release_files(tree)) == expected, "installed bytes or modes")
        with self._branch(base, STATE_DIR) as (state, data):
            require(set(os.listdir(state)) == set(STATE_NAMES), "private layout")
            for name in STATE_NAMES:
                with directory(name, state) as sub:
                    volume(sub).check(self.disk)
                    mark = _check(sub)
                    require(stat.S_IMODE(mark[-1]) == 0o700, "private directory mode")
                    data.append(mark)
                    require(not os.listdir(sub), "private state already in use")
        return _encode(dict(schema=1, root=self.root_id, uuid=self.disk.uuid, flags=self.disk.flags,
                            program=code, inventory=_digest(_encode(tree)), state=data))

    def install(self, pins, blob):
        """Return the launcher pin only after the two independent trees are durable."""
        files = pins.unpack(blob)
        expected = {p: (0o500 if p == pins.executable else 0o400, sha256(b).digest())
                    for p, b in files.items()}
        with self._base() as base:
            require(not os.listdir(base), "installation root not empty")
            with self._branch(base, PROGRAM_DIR, new=True) as (program, _):
                _write_program(program, files, pins.executable)
            with self._branch(base, STATE_DIR, new=True) as (state, _):
                for name in STATE_NAMES:
                    _new_dir(state, name)
            record = self._record(base, expected=expected)
            create(base, READY, record, 0o400)
            mark, digest = fingerprint(base, READY, self.disk.device, check=_check)
            require(digest == sha256(record).digest(), "registration changed")
            pin = _digest(_encode((mark, digest)))
        self.verify(pin)
        return pin

    def verify(self, launcher_pin):
        """An inert installation can be inspected. This never grants permission to dispatch."""
        require(type(launcher_pin) is str and len(launcher_pin) == 64, "missing launcher pin")
        with self._base() as base:
            mark, digest = fingerprint(base, READY, self.disk.device, check=_check)
            require(_digest(_encode((mark, digest))) == launcher_pin, "untrusted registration")
            require(sha256(self._record(base)).digest() == digest, "installation drift")
            require(fingerprint(base, READY, self.disk.device, check=_check) == (mark, digest),
                    "registration changed during check")
