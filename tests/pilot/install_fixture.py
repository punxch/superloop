"""Test-only ownership adapter and one-shot, sandboxed diagnostic probes."""

import errno
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from install_target import Identities, JOB, Order, PROGRAM, RELEASE, STATE, System
from internal_install import PROGRAM_DIR, STATE_DIR, STATE_NAMES, Staging
from protected_fs import Refused, Volume, require
from system_install import ACCEPTED, INTENT
from trusted_launcher import launch_version


IDS = Identities(service=8102, group=8003, desktop=8101)
INSTALLER = (0, 0, 0, 0, ())
SERVICE = (IDS.service, IDS.service, IDS.group, IDS.group, (IDS.group,))
CLIENT = (IDS.desktop, IDS.desktop, 8002, 8002, (8002,))


class Fixture(System):
    """Use real files and modes. Only UID/GID assignment and account lookup are simulated."""
    def __init__(self, stage, owners, actor):
        super().__init__(IDS, stage.disk.uuid)
        self.stage, self.root = stage, stage.root
        self.owners, self.actor = owners, actor
        with stage._base() as fd:
            self.caller = os.fstat(fd).st_uid, os.fstat(fd).st_gid

    @classmethod
    def fresh(cls, stage):
        machine = cls(stage, {}, INSTALLER)
        for path in (PROGRAM, STATE, JOB):
            parent = machine.root
            for name in path.parent.parts[1:]:
                parent = parent / name
                if parent.exists() and parent.stat().st_ino in machine.owners:
                    continue
                parent.mkdir()
                parent.chmod(0o755)
                machine.owners[parent.stat().st_ino] = (0, 0)
        (machine.root / "card").write_bytes(b"offline\n")
        return machine

    def authorize(self, role):
        with self.stage._base():
            self.ids.check_process(role, *self.actor)

    def owner(self, info):
        require((info.st_uid, info.st_gid) == self.caller, "fixture owner")
        require(info.st_ino in self.owners, "unregistered fixture object")
        return self.owners[info.st_ino]

    def assign(self, fd, uid, gid):
        self.owners[os.fstat(fd).st_ino] = (uid, gid)

    def request(self, order, pin, actor=SERVICE):
        disk = self.stage.disk
        return json.dumps(dict(owners=self.owners, root=self.stage.root_id, actor=actor,
                               disk=[disk.uuid.hex(), disk.device, disk.flags],
                               order=vars(order), pin=pin)).encode()


def probe_launch():
    request = json.load(sys.stdin)
    uuid, device, flags = request["disk"]
    stage = Staging(Path.cwd(), tuple(request["root"]), Volume(bytes.fromhex(uuid), device, flags))
    owners = {int(k): tuple(v) for k, v in request["owners"].items()}
    machine = Fixture(stage, owners, request["actor"])
    children = []

    def audit(event, args):
        if event == "subprocess.Popen":
            children.append(args[0])

    sys.addaudithook(audit)
    try:
        result = launch_version(machine, Order(**request["order"]), request["pin"])
    except (Refused, OSError) as exc:
        assert not children, "refused after executing"
        if isinstance(exc, Refused):
            print(str(exc))
        elif isinstance(exc, FileNotFoundError):
            print("missing file")
        elif exc.errno in (errno.ELOOP, errno.ENOTDIR):
            print("unsafe directory")
        else:
            raise
        return 2
    assert len(children) == 1
    print(result)
    return 0


def denied(fn, *args):
    try:
        fn(*args)
    except PermissionError:
        return 1
    raise AssertionError("unexpected access")


def access(path, flags):
    os.close(os.open(path, flags | os.O_NOFOLLOW))


def management_paths(root):
    from authority_preflight import MANAGEMENT
    directories = {slot: root / path.relative_to("/") for slot, path in MANAGEMENT.items()}
    files = {slot + "_" + name: directories[slot] / name
             for slot in ("manager", "launcher") for name in ("program", "dependency")}
    files.update({name: directories["vault"] / name for name in ("order", "pin")})
    return directories, files


def probe_management(role):
    directories, files = management_paths(Path.cwd())
    assert Path("card").read_bytes() == b"offline\n"
    if role == "control":
        for path in files.values():
            assert path.read_bytes() == b"offline only\n"
        return 0
    count = 0
    for slot, path in directories.items():
        if role != "service" or slot != "launcher":
            count += denied(os.listdir, path)
        count += denied(os.rename, path, path.with_name("moved"))
        count += denied(access, path / "injected", os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    for path in files.values():
        count += denied(access, path, os.O_WRONLY)
        if role == "service" and path.parent == directories["launcher"]:
            assert path.read_bytes() == b"offline only\n"
        else:
            count += denied(access, path, os.O_RDONLY)
    return count


def probe_files(role):
    program = Path.cwd() / PROGRAM_DIR
    state = Path.cwd() / STATE_DIR
    protected = [program / RELEASE.executable, program / "boot.json",
                 program / "extensions/phase3-24c/verifier.py",
                 program / RELEASE.executable.with_name("manifest.json"),
                 *(program.parent / name for name in (INTENT, ACCEPTED))]
    assert Path("card").read_bytes() == b"offline\n"
    count = sum(denied(access, path, os.O_WRONLY) for path in protected)
    for path in (program, state):
        count += denied(os.rename, path, path.with_name("moved"))
        count += denied(access, path / "injected", os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    if role == "service":
        for path in protected:
            access(path, os.O_RDONLY)
        os.umask(0o077)
        for name in STATE_NAMES:
            path = state / name / "probe"
            with path.open("xb") as f:
                f.write(b"offline")
            assert path.read_bytes() == b"offline" and path.stat().st_mode & 0o777 == 0o600
    else:
        for path in protected:
            count += denied(access, path, os.O_RDONLY)
        for name in STATE_NAMES:
            path = state / name / "probe"
            count += denied(access, path, os.O_RDONLY)
            count += denied(access, path, os.O_WRONLY)
            count += denied(os.listdir, path.parent)
    return count


def probe_tree(role, options):
    count = probe_management(role) if options == ["authority"] else probe_files(role)
    rows = [dict(role=role, denied=count, parent=os.getppid(), pid=os.getpid(), group=os.getpgrp())]
    if role in ("main", "helper"):
        child = "helper" if role == "main" else "child"
        rows.extend(json.loads(subprocess.check_output(
            [sys.executable, "-IBS", __file__, child, *options], timeout=6)))
    return rows


if __name__ == "__main__":
    from internal_install import PREFIX, TEMP
    if (not __debug__ or Path.cwd().parent != TEMP or not Path.cwd().name.startswith(PREFIX)
            or os.getuid() != os.geteuid() or not os.getuid()):
        sys.exit("invalid test fixture")
    if sys.argv[1] == "launch":
        sys.exit(probe_launch())
    print(json.dumps(probe_tree(sys.argv[1], sys.argv[2:])))
