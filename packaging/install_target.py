"""Trust inputs for a fresh macOS installation. No account creation or elevation."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import grp
import os
from pathlib import Path
import pwd
import secrets
import stat
import sys

from deployment_preflight import ACCOUNT, JOB, PERMISSIONS, PROGRAM, STATE
from internal_install import ReleasePins, _digest, _encode, require_no_acl
from protected_fs import directory, require, volume


RELEASE = ReleasePins(
    "0.3.27+4.3",
    "4532917ae1023725574e3b70a95b8ed288130ececef8c4133d4b5de18b3fc5c0",
    "0b7e286ace7a92958bf7c4b6297063d8f55e3c39419ba5117a7e6f8896e876f4",
)


@dataclass(frozen=True)
class Identities:
    service: int
    group: int
    desktop: int

    def check(self):
        require(all(type(n) is int and 0 < n < 2**31 for n in vars(self).values())
                and self.service != self.desktop and self.group != 80, "identity collision")

    def check_accounts(self):
        self.check()
        account = pwd.getpwnam(ACCOUNT)
        group = grp.getgrnam(ACCOUNT)
        require((account.pw_uid, account.pw_gid, group.gr_gid) ==
                (self.service, self.group, self.group)
                and pwd.getpwuid(self.service).pw_name == grp.getgrgid(self.group).gr_name == ACCOUNT,
                "account binding")
        require(account.pw_shell in ("/usr/bin/false", "/usr/sbin/nologin")
                and account.pw_dir == "/var/empty", "interactive service")
        desktop = pwd.getpwuid(self.desktop)
        require(set(group.gr_mem) <= {ACCOUNT}
                and set(os.getgrouplist(ACCOUNT, self.group)) == {self.group}
                and self.group not in os.getgrouplist(desktop.pw_name, desktop.pw_gid)
                and all(p.pw_name == ACCOUNT or
                        (p.pw_uid != self.service and p.pw_gid != self.group)
                        for p in pwd.getpwall()), "shared or privileged service identity")

    def check_process(self, role, uid, euid, gid, egid, groups):
        self.check()
        if role == "installer":
            require(uid == euid == 0, "installer identity")
        else:
            require(role == "launcher" and uid == euid == self.service
                    and gid == egid == self.group and set(groups) <= {self.group},
                    "launcher identity")

    def rights(self, kind):
        user, group, mode = PERMISSIONS[kind]
        require(group == ACCOUNT and user in ("root", ACCOUNT), "unknown assignment")
        return (0 if user == "root" else self.service), self.group, mode


def exists(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


@dataclass(frozen=True)
class Order:
    """Kept by the trusted caller before the first write. Never recovered from the target."""
    nonce: str
    binding: str


@dataclass(frozen=True)
class Parents:
    program: int
    state: int
    device: int
    binding: str


class System:
    """Only pre-approved numeric IDs and a Data volume UUID come from provisioning."""
    root = Path("/")

    def __init__(self, identities, uuid):
        self.ids, self.uuid = identities, uuid

    def authorize(self, role):
        require(sys.platform == "darwin", "unsupported host")
        self.ids.check_process(role, os.getuid(), os.geteuid(), os.getgid(),
                               os.getegid(), os.getgroups())
        self.ids.check_accounts()

    def owner(self, info):
        return info.st_uid, info.st_gid

    def assign(self, fd, uid, gid):
        os.fchown(fd, uid, gid)

    def mark(self, fd, kind):
        require_no_acl(fd)
        info = os.fstat(fd)
        uid, gid = self.owner(info)
        require((uid, gid, stat.S_IMODE(info.st_mode)) == self.ids.rights(kind),
                "incorrect ownership or mode")
        return info.st_dev, info.st_ino, uid, info.st_mode, gid

    def seal(self, fd, kind):
        require_no_acl(fd)
        uid, gid, mode = self.ids.rights(kind)
        self.assign(fd, uid, gid)
        os.fchmod(fd, mode)
        self.mark(fd, kind)
        os.fsync(fd)

    @contextmanager
    def parents(self, role, order=None):
        self.authorize(role)
        with ExitStack() as stack:
            base = stack.enter_context(directory(self.root))
            disk = volume(stack.enter_context(directory("/System/Volumes/Data")))
            disk.check(disk)
            require(disk.uuid == self.uuid, "unapproved internal volume")
            chains = []
            opened = []
            for path in (PROGRAM, STATE, JOB):
                fd = base
                chain = []
                for name in path.parent.parts[1:]:
                    fd = stack.enter_context(directory(name, fd))
                    volume(fd).check(disk)
                    require_no_acl(fd)
                    st = os.fstat(fd)
                    uid, gid = self.owner(st)
                    require(uid == 0 and not st.st_mode & 0o022 and st.st_mode & 1,
                            "unprotected parent")
                    chain.append((st.st_dev, st.st_ino, uid, gid, st.st_mode))
                chains.append(chain)
                opened.append(fd)
            require(not exists(opened[2], JOB.name), "service job present")
            binding = _digest(_encode([vars(disk), vars(self.ids), vars(RELEASE), chains]))
            if order is not None:
                require(type(order) is Order and order.binding == binding
                        and type(order.nonce) is str and len(order.nonce) == 32
                        and all(c in "0123456789abcdef" for c in order.nonce), "order mismatch")
            yield Parents(*opened[:2], disk.device, binding)

    def plan(self):
        with self.parents("installer") as parents:
            return Order(secrets.token_hex(16), parents.binding)
