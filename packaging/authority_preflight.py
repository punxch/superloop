"""Read-only #7 checks before system installation. No grants or enrollment by discovery."""

from contextlib import ExitStack
from dataclasses import dataclass
import os
from pathlib import Path
import plistlib
import pwd
import stat
import sys
from uuid import UUID
from xml.parsers.expat import ExpatError

from deployment_preflight import ACCOUNT, PROGRAM, STATE, Observation, _command, inspect_target
from install_target import Identities
from internal_install import _digest, _encode, require_no_acl
from protected_fs import Refused, directory, require
from system_install import ACCEPTED, INTENT, PREPARED, STAGED


# Proposed siblings. Neither the service nor the installed product owns the authority.
MANAGEMENT = {
    "manager": PROGRAM.with_name("SuperloopManagement"),
    "launcher": PROGRAM.with_name("SuperloopLauncher"),
    "vault": STATE.with_name("SuperloopManagement"),
}
RESERVED = (PROGRAM.with_name(INTENT), PROGRAM.with_name(PREPARED), PROGRAM.with_name(ACCEPTED),
            PROGRAM.with_name(STAGED), STATE.with_name(STAGED))
# Root owns all entries, including the service-readable bootstrap.
MODES = {
    "manager_directory": ("wheel", 0o700),
    "manager_program": ("wheel", 0o500),
    "manager_dependency": ("wheel", 0o400),
    "vault_directory": ("wheel", 0o700),
    "order": ("wheel", 0o600),
    "pin": ("wheel", 0o600),
    "launcher_directory": (ACCOUNT, 0o550),
    "launcher_program": (ACCOUNT, 0o550),
    "launcher_dependency": (ACCOUNT, 0o440),
}


def _record(kind, name, *keys):
    require(name not in ("", ".", "..") and "/" not in name, "invalid local record name")
    result = _command("/usr/bin/dscl", "-plist", ".", "-read", f"/{kind}/{name}", *keys)
    require(result.returncode == 0 and not result.stderr, "local directory query incomplete")
    try:
        record = plistlib.loads(result.stdout)
    except (ValueError, plistlib.InvalidFileException, ExpatError) as error:
        raise Refused("invalid local record") from error
    prefix = "dsAttrTypeStandard:"
    # An omitted membership attribute is not proof of an empty group.
    require(type(record) is dict and record.keys() == {prefix + k for k in keys},
            "incomplete or unexpected directory fields")
    fields = {k: record[prefix + k] for k in keys}
    require(all(type(v) is list and all(type(s) is str and s for s in v)
                for v in fields.values()), "invalid directory values")
    return fields


def _guid(record):
    values = record["GeneratedUID"]
    require(len(values) == 1, "missing or ambiguous directory identity")
    try:
        guid = UUID(values[0])
    except ValueError as error:
        raise Refused("invalid directory identity") from error
    require(guid.int != 0, "empty directory identity")
    return guid


@dataclass(frozen=True)
class Desktop:
    uid: int
    gid: int
    guid: UUID
    groups: frozenset
    directory_groups: frozenset

    @classmethod
    def read(cls):
        uid, gid = os.getuid(), os.getgid()
        require(uid == os.geteuid() != 0 and gid == os.getegid(), "caller identity mismatch")
        user = pwd.getpwuid(uid)
        record = _record("Users", user.pw_name, "RecordName", "GeneratedUID",
                         "UniqueID", "PrimaryGroupID")
        require(user.pw_name in record["RecordName"] and user.pw_uid == uid and user.pw_gid == gid
                and record["UniqueID"] == [str(uid)] and record["PrimaryGroupID"] == [str(gid)],
                "local caller mismatch")
        directory_groups = frozenset(os.getgrouplist(user.pw_name, gid))
        require(gid in directory_groups, "missing primary group")
        return cls(uid, gid, _guid(record), frozenset([gid, *os.getgroups()]), directory_groups)


@dataclass(frozen=True)
class Enrollment:
    """Only for an independently approved, provisioned account. No discovery fallback."""
    ids: Identities
    volume_uuid: bytes
    service_guid: UUID
    group_guid: UUID
    desktop_guid: UUID

    def check(self, desktop, disk):
        self.ids.check()
        guids = {self.service_guid, self.group_guid, self.desktop_guid}
        require(len(guids) == 3 and all(type(g) is UUID and g.int for g in guids)
                and self.volume_uuid == disk.uuid and self.desktop_guid == desktop.guid
                and self.ids.desktop == desktop.uid, "approved identity or volume mismatch")
        require(self.ids.group not in desktop.groups | desktop.directory_groups,
                "caller has service group")
        user = _record("Users", ACCOUNT, "RecordName", "GeneratedUID", "UniqueID",
                       "PrimaryGroupID", "NFSHomeDirectory", "UserShell")
        group = _record("Groups", ACCOUNT, "RecordName", "GeneratedUID", "PrimaryGroupID",
                        "GroupMembership", "GroupMembers", "NestedGroups")
        require(user["RecordName"] == group["RecordName"] == [ACCOUNT]
                and _guid(user) == self.service_guid and _guid(group) == self.group_guid
                and user["UniqueID"] == [str(self.ids.service)]
                and user["PrimaryGroupID"] == group["PrimaryGroupID"] == [str(self.ids.group)],
                "local account replaced or aliased")
        require(user["NFSHomeDirectory"] == ["/var/empty"]
                and user["UserShell"] in (["/usr/bin/false"], ["/usr/sbin/nologin"]),
                "local service login policy")
        require(not group["NestedGroups"] and set(group["GroupMembership"]) <= {ACCOUNT}
                and all(v.lower() == str(self.service_guid) for v in group["GroupMembers"]),
                "unapproved direct or nested membership")
        # Also require system resolution, reverse mappings and effective memberships.
        self.ids.check_accounts()
        return _digest(_encode([user, group]))


@dataclass(frozen=True)
class Source:
    chain: tuple
    findings: tuple

    @classmethod
    def inspect(cls, path, device):
        """Negative evidence only. Never execute a candidate or use it to issue a pin."""
        require(path.is_absolute() and ".." not in path.parts, "unexpected source path")
        marks, issues = [], set()
        with ExitStack() as stack:
            parent = stack.enter_context(directory("/"))
            for index, name in enumerate(path.parts[1:], 1):
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                last = index == len(path.parts) - 1
                marks.append((info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
                              info.st_ctime_ns if last else None))
                if stat.S_ISLNK(info.st_mode):
                    issues.add("link")
                    break
                if last:
                    require(stat.S_ISREG(info.st_mode), "unexpected code object")
                    if info.st_nlink != 1:
                        issues.add("alias")
                    if info.st_dev != device:
                        issues.add("outside_data_volume")
                    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
                    stack.callback(os.close, fd)
                else:
                    fd = stack.enter_context(directory(name, parent))
                require(os.path.samestat(info, os.fstat(fd)), "source object changed")
                if info.st_uid != 0:
                    issues.add("non_root_owner")
                if info.st_mode & 0o022:
                    issues.add("group_or_world_write")
                if os.access(name, os.W_OK, dir_fd=parent):
                    issues.add("caller_write")
                try:
                    require_no_acl(fd)
                except Refused:
                    issues.add("acl_or_unverified")
                parent = fd
        return cls(tuple(marks), tuple(sorted(issues)))


def sources(disk):
    here = Path(__file__).parent
    paths = {"interpreter_entry": Path(sys.executable),
             "interpreter": Path(sys.executable).resolve(strict=True),
             "stdlib_sample": Path(os.__file__)}
    for module in ("trusted_launcher", "system_install", "install_target", "internal_install",
                   "deployment_preflight", "protected_fs", "authority_preflight"):
        paths[module] = here / (module + ".py")
    return {label: Source.inspect(path, disk.device) for label, path in paths.items()}


@dataclass(frozen=True)
class Review:
    targets: Observation
    desktop: Desktop
    code: dict
    account_digest: str | None

    @classmethod
    def read(cls, enrollment=None):
        targets = Observation.read()
        disk, chains = targets.targets
        desktop = Desktop.read()
        digest = None
        if enrollment is None:
            targets.require_fresh()
        else:
            targets.require_parents()
            require(type(enrollment) is Enrollment and targets.names ==
                    {"user": "occupied", "group": "occupied", "system_job": "absent"},
                    "incomplete account or existing job")
            digest = enrollment.check(desktop, disk)
        for path in (*MANAGEMENT.values(), *RESERVED):
            branch = "program" if path.parent == PROGRAM.parent else "state"
            require(inspect_target(path, disk) == chains[branch], "management parent drift")
        return cls(targets, desktop, sources(disk), digest)

    def report(self, after):
        require(self == after, "authority inputs changed")
        # Only coarse findings leave the process. A successful inspection grants no rights.
        return dict(account="not_provisioned" if self.account_digest is None else "records_matched",
                    admin_process_group=80 in self.desktop.groups,
                    admin_directory_group=80 in self.desktop.directory_groups,
                    management_slots=sorted(MANAGEMENT), reserved_names_clear=len(RESERVED),
                    source_findings={k: list(s.findings) for k, s in self.code.items()},
                    trusted_manager="unverified", credential_custody="unverified",
                    service_process="untested", existing_elevation="untested",
                    management_interfaces="untested", desktop_process_tree="untested")
