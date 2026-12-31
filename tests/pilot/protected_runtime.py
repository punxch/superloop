"""Offline #7: staged package, independent witness and one serialized writer."""

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
from hashlib import sha256
import os
from pathlib import Path

from offline_arbiter_log import DurableArbiter
from peer_probe import encode as wire
from protected_store import Refused, Store, create, directory, identity, inventory, require, volume
from restart_fixture import encode


def digest(record):
    return sha256(encode(record)).hexdigest()


def source_binding(root):
    """Only the registered source may supply bytes. It never hosts private state."""
    name = os.environ.get("SUPERLOOP_VOLUME", "")
    require(name not in ("", ".", "..") and Path(name).name == name, "source name")
    mount = Path("/Volumes") / name
    require(root.is_relative_to(mount) and ".." not in root.parts, "source path")
    with directory("/Volumes") as top, directory(mount) as src, directory(root) as base:
        v = volume(src)
        require(v.device != os.fstat(top).st_dev and volume(base) == v
                and len(v.uuid) == 16 and any(v.uuid), "source mount")
        return (v.uuid, v.device, v.flags, os.fstat(src).st_ino, os.fstat(base).st_ino)


class Location:
    """The trusted installer supplies both pins independently of the copied files."""

    def __init__(self, source, source_pin, root, approved, expected):
        self.source, self.source_pin = source, source_pin
        require(source_binding(source) == source_pin, "source changed")
        require(approved.uuid != source_pin[0] and approved.device != source_pin[1],
                "source cannot host runtime")
        with directory(root.parent) as parent:
            volume(parent).check(approved)
            self.parent = identity(parent)
        self.store = Store(root, approved, expected)
        self.private = root / "private"
        self.registration = digest((source_pin, self.parent, root.name, approved.uuid,
                                    approved.flags, self.store.root_id, self.store.dirs,
                                    self.store.install))

    def measure(self):
        require(source_binding(self.source) == self.source_pin, "source changed")
        with directory(self.store.root.parent) as parent:
            volume(parent).check(self.store.volume)
            require(identity(parent) == self.parent, "parent changed")
            with self.store.checked_installation() as state:
                # Include the journal, node, client, handovers and isolation markers.
                return digest((self.registration, inventory(state, self.store.volume.device)))


@dataclass(frozen=True)
class Head:
    serial: int
    state: str
    evidence: str


class Witness:
    """Model a separately retained authority. No recovery from the presented copies.

    One trusted test driver keeps the latest small pin across arbiter restarts.
    The create-only records are outside the installation restore set. Losing the
    pin disables use, even if the witness directory itself looks consistent.
    """

    def __init__(self, path, location):
        self.path = path
        self.failure = None
        require(path.is_absolute() and path.resolve() == path
                and not path.is_relative_to(location.store.root), "witness inside backup")
        with location.store.checked() as private:
            require(not os.listdir(private), "cannot enroll a restored installation")
        path.mkdir(mode=0o700)
        with directory(path) as fd:
            self.owner = identity(fd)
            self.disk = volume(fd)
            self.disk.check(self.disk)
            state = location.measure()
            create(fd, "0.commit", encode([0, state]))
            self.head = Head(0, state, self._pin(fd, 0, state))

    def _pin(self, fd, serial, state):
        with directory(self.path) as current:
            volume(current).check(self.disk)
            require(identity(fd) == identity(current) == self.owner, "witness replaced")
        files = inventory(fd, self.disk.device)
        require("hold" not in files, "isolated")
        return digest((serial, state, files))

    @contextmanager
    def _exclusive(self):
        # Competing processes must check the latest pin *after* obtaining the lock.
        with directory(self.path) as fd:
            volume(fd).check(self.disk)
            require(identity(fd) == self.owner, "witness replaced")
            gate = os.open("0.commit", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            try:
                fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    marker = os.stat("0.commit", dir_fd=fd, follow_symlinks=False)
                    require(os.path.samestat(os.fstat(gate), marker), "gate changed")
                    yield fd
                except BaseException:
                    # Leave the stop in place before another process can acquire the lock.
                    try:
                        create(fd, "hold", b"isolated\n")
                    except OSError:
                        pass
                    raise
            finally:
                os.close(gate)

    @contextmanager
    def access(self, location, *, write):
        require(self.failure is None, "isolated")
        try:
            with self._exclusive() as fd:
                head = self.head
                require(self.failure is None and head is not None
                        and self._pin(fd, head.serial, head.state) == head.evidence,
                        "independent progress unavailable")
                require(location.measure() == head.state, "progress mismatch")
                if write:
                    # A crash leaves an unmatched intent, never a reusable old head.
                    seq = head.serial + 1
                    create(fd, f"{seq}.intent", encode([seq, head.evidence, head.state]))
                    pending = self._pin(fd, seq, head.state)
                yield
                measured = location.measure()
                if write:
                    require(self._pin(fd, seq, head.state) == pending, "witness changed during write")
                    create(fd, f"{seq}.commit", encode([seq, pending, measured]))
                    self.head = Head(seq, measured, self._pin(fd, seq, measured))
                else:
                    require(self._pin(fd, head.serial, head.state) == head.evidence and measured == head.state,
                            "reader changed state")
        except BaseException as error:
            # Losing access to the witness itself must also latch the stop.
            self.failure = str(error) if isinstance(error, Refused) else type(error).__name__
            raise


class ProtectedArbiter:
    """Validate before loading paths from a journal and before any site mutation."""

    def __init__(self, harness, location, witness):
        require(harness.work == harness.sites == location.private, "unbound storage")
        self.harness, self.location, self.witness = harness, location, witness

    def _run(self, action, *, write, initial=False):
        with self.witness.access(self.location, write=write):
            require((self.witness.head.serial == 0) == initial, "registration required exactly once")
            arbiter = DurableArbiter(self.harness, "protected")
            require(not arbiter.broken, "invalid arbiter journal")
            return action(arbiter)

    def enroll(self, label):
        def first(arbiter):
            require(not arbiter.states and not arbiter._version, "already enrolled")
            return arbiter.enroll(label)
        return self._run(first, write=True, initial=True)

    def prepare_handover(self, installation, label):
        def prepare(arbiter):
            require(not arbiter.is_held(installation), "held")
            return arbiter.prepare_handover(installation, label)
        return self._run(prepare, write=True)

    def _guard(self, action, failure, *, write=False):
        try:
            return self._run(action, write=write)
        except (Refused, OSError):
            return failure

    @property
    def states(self):
        return self._guard(lambda a: a.states, {})

    def is_held(self, installation, target_digest=None):
        return self._guard(lambda a: a.is_held(installation, target_digest), True)

    def reply(self, challenge, installation):
        unknown = wire(dict(nonce=challenge["nonce"], installation=installation, head=None))
        return self._guard(lambda a: a.reply(challenge, installation), unknown)

    def handle_proposal(self, proposal, *, deliver=True):
        return self._guard(lambda a: a.handle_proposal(proposal, deliver=deliver), "held", write=True)

    def isolate(self, installation, *, active=False, key=None):
        self._guard(lambda a: a.isolate(installation, active=active, key=key), None, write=True)
