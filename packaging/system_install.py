"""First-install transaction for an inert release. No service or account management."""

from contextlib import contextmanager
import ctypes
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import stat

from install_target import Order, PROGRAM, RELEASE, STATE, exists
from internal_install import STATE_NAMES, _digest, _encode
from protected_fs import directory, fingerprint, inventory, release_files, require


# Separate, root-controlled siblings. Any existing artifact blocks a new installation.
INTENT = ".Superloop.intent"
PREPARED = ".Superloop.prepared"
ACCEPTED = ".Superloop.accepted"
STAGED = ".Superloop.staged"


def _move(fd, src, dst):
    # Darwin sys/stdio.h, RENAME_EXCL. Never replace even an empty directory.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameatx_np(fd, os.fsencode(src), fd, os.fsencode(dst), 0x00000004):
        raise OSError(ctypes.get_errno(), "exclusive rename failed")
    os.fsync(fd)


def _mkdir(parent, name):
    os.mkdir(name, 0o700, dir_fd=parent)
    os.fsync(parent)


def _file(system, parent, name, data, kind="resource"):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(name, flags, 0o600, dir_fd=parent), "wb") as f:
        f.write(data)
        f.flush()
        system.seal(f.fileno(), kind)
    os.fsync(parent)


def _populate(system, fd, files, prefix=Path()):
    children = set()
    for path, data in files.items():
        if path.parent == prefix:
            kind = "executable" if path == RELEASE.executable else "resource"
            _file(system, fd, path.name, data, kind)
        elif path.is_relative_to(prefix):
            children.add(path.relative_to(prefix).parts[0])
    for name in sorted(children):
        _mkdir(fd, name)
        with directory(name, fd) as child:
            _populate(system, child, files, prefix / name)
    system.seal(fd, "program_directory")


def _stage(system, parents, files):
    _mkdir(parents.program, STAGED)
    with directory(STAGED, parents.program) as program:
        _populate(system, program, files)
    _mkdir(parents.state, STAGED)
    with directory(STAGED, parents.state) as state:
        for name in STATE_NAMES:
            _mkdir(state, name)
            with directory(name, state) as child:
                system.seal(child, "state_directory")
        system.seal(state, "state_parent")


def _position(parent, final):
    staged, published = exists(parent, STAGED), exists(parent, final)
    require(staged != published, "missing or conflicting installation")
    return STAGED if staged else final


def _snapshot(system, parents, locations, expected=None):
    def program_mark(fd):
        mode = os.fstat(fd).st_mode
        if stat.S_ISDIR(mode):
            return system.mark(fd, "program_directory")
        return system.mark(fd, "executable" if mode & 0o111 else "resource")

    with directory(locations[0], parents.program) as program:
        root = program_mark(program)
        require(root[0] == parents.device, "program device")
        tree = inventory(program, parents.device, check=program_mark)
        if expected is not None:
            require(dict(release_files(tree)) == expected, "installed payload")
    with directory(locations[1], parents.state) as state:
        data = [system.mark(state, "state_parent")]
        require(set(os.listdir(state)) == set(STATE_NAMES), "private layout")
        for name in STATE_NAMES:
            with directory(name, state) as sub:
                data.append(system.mark(sub, "state_directory"))
                require(not os.listdir(sub), "private state in use")
        require(all(mark[0] == parents.device for mark in data), "state device")
    return _digest(_encode([root, tree, data]))


def _evidence(system, parents, name, data):
    mark, digest = fingerprint(parents.program, name, parents.device,
                               check=lambda fd: system.mark(fd, "resource"))
    require(digest == sha256(data).digest(), "installation evidence mismatch")
    return _digest(_encode([mark, digest]))


@contextmanager
def _reopen(system, order, intent):
    """Recheck the live paths and credentials while the original intent is locked."""
    with system.parents("installer", order) as parents:
        current = _evidence(system, parents, INTENT, _encode(vars(order)))
        require(current == intent, "installation intent changed")
        yield parents


@contextmanager
def locked(system, parents, order, *, reader=False):
    """Serialize withdrawal and publication, including after installer process death."""
    require(type(order) is Order, "missing external order")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(INTENT, flags, dir_fd=parents.program)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "intent alias")
        fcntl.flock(fd, (fcntl.LOCK_SH if reader else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        intent = _evidence(system, parents, INTENT, _encode(vars(order)))
        current = os.stat(INTENT, dir_fd=parents.program, follow_symlinks=False)
        require(os.path.samestat(st, current), "intent lock changed")
        yield intent
    finally:
        os.close(fd)


def _verify(system, parents, intent, name, *, published=False):
    locations = (_position(parents.program, PROGRAM.name), _position(parents.state, STATE.name))
    if published:
        require(locations == (PROGRAM.name, STATE.name), "unpublished installation")
    snapshot = _snapshot(system, parents, locations)
    proof = _evidence(system, parents, name, _encode([intent, snapshot]))
    return locations, proof


def check_accepted(system, parents, intent, pin):
    require(not exists(parents.program, PREPARED), "ambiguous commit")
    _, proof = _verify(system, parents, intent, ACCEPTED, published=True)
    require(proof == pin, "untrusted installation")


def _withdraw(system, parents, intent):
    # Prove BOTH sides before moving either. Never delete data or rewrite evidence.
    require(not exists(parents.program, ACCEPTED), "committed or ambiguous installation")
    locations, proof = _verify(system, parents, intent, PREPARED)
    for fd, name in zip((parents.state, parents.program), reversed(locations)):
        if name != STAGED:
            _move(fd, name, STAGED)
    after, saved = _verify(system, parents, intent, PREPARED)
    require(after == (STAGED, STAGED) and saved == proof, "withdrawal incomplete")


def withdraw(system, order):
    """Resume an interrupted, uncommitted publication from the original trusted order."""
    with system.parents("installer", order) as parents, locked(system, parents, order) as intent:
        _withdraw(system, parents, intent)


def install(system, order, blob):
    """Keep the returned pin with the trusted launcher, outside both installed trees."""
    require(type(order) is Order, "missing external order")
    files = RELEASE.unpack(blob)
    expected = {path: (system.ids.rights("executable" if path == RELEASE.executable
                                        else "resource")[2], sha256(data).digest())
                for path, data in files.items()}
    with system.parents("installer", order) as parents:
        for fd, names in ((parents.program, (PROGRAM.name, STAGED, INTENT, PREPARED, ACCEPTED)),
                          (parents.state, (STATE.name, STAGED))):
            require(not any(exists(fd, name) for name in names), "occupied installation")
        _file(system, parents.program, INTENT, _encode(vars(order)))
        with locked(system, parents, order) as intent:
            _stage(system, parents, files)
            snapshot = _snapshot(system, parents, (STAGED, STAGED), expected)
            _file(system, parents.program, PREPARED, _encode([intent, snapshot]))
            try:
                with _reopen(system, order, intent) as current:
                    _, proof = _verify(system, current, intent, PREPARED)
                    _move(current.program, STAGED, PROGRAM.name)
                    _move(current.state, STAGED, STATE.name)
                with _reopen(system, order, intent) as current:
                    _, latest = _verify(system, current, intent, PREPARED, published=True)
                    require(latest == proof, "registration drift")
                    # Consume the sole withdrawal proof. A lost receipt must not re-enable it.
                    _move(current.program, PREPARED, ACCEPTED)
            except Exception:
                with _reopen(system, order, intent) as current:
                    if not exists(current.program, ACCEPTED):
                        _withdraw(system, current, intent)
                raise
            with _reopen(system, order, intent) as current:
                check_accepted(system, current, intent, proof)
            return proof
