"""macOS #7, read-only inspection of a proposed first installation. No load or install API."""

from contextlib import ExitStack
from dataclasses import dataclass
import os
from pathlib import Path
import plistlib
import stat
import subprocess

from internal_install import ENV, PROGRAM_DIR, STATE_DIR, data_volume, require_no_acl
from protected_fs import Refused, directory, require, volume


# Proposals, not ownership grants. A name collision always stops the fresh-install plan.
ACCOUNT = "_superloop"
LABEL = "local.superloop.supervisor"
PROGRAM = Path("/") / PROGRAM_DIR
STATE = Path("/") / STATE_DIR
JOB = Path("/Library/LaunchDaemons") / (LABEL + ".plist")
TARGETS = {"program": PROGRAM, "state": STATE, "job": JOB}

# Proposed ownership after a privileged install. The temporary installer uses
# one UID and must not be copied verbatim. Nothing here changes file metadata.
PERMISSIONS = {
    "program_directory": ("root", ACCOUNT, 0o550),
    "executable": ("root", ACCOUNT, 0o550),
    "resource": ("root", ACCOUNT, 0o440),
    "state_parent": ("root", ACCOUNT, 0o550),
    "state_directory": (ACCOUNT, ACCOUNT, 0o700),
    "state_file": (ACCOUNT, ACCOUNT, 0o600),
    "job": ("root", "wheel", 0o600),
}


def diagnostic_job(pins):
    """Review-only, in memory. Even an enabled copy could only ask for the version."""
    require(pins.version == "0.3.27+4.3", "unreviewed diagnostic version")
    exe = str(PROGRAM / pins.executable)
    return dict(Label=LABEL, UserName=ACCOUNT, GroupName=ACCOUNT,
                ProgramArguments=[exe, "--version"], WorkingDirectory=str(PROGRAM),
                EnvironmentVariables=dict(ENV), Umask=0o077, Disabled=True,
                RunAtLoad=False, KeepAlive=False)


def checked_job(candidate, pins):
    # Strict typed equality rejects additional triggers and bool/integer substitutions.
    raw = plistlib.dumps(candidate)
    require(raw == plistlib.dumps(diagnostic_job(pins)), "job differs from diagnostic template")
    return raw


def inspect_parent(info, caller_can_write):
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0, "parent owner or type")
    require(not info.st_mode & 0o022 and not caller_can_write, "replaceable parent")
    require(info.st_mode & 0o001, "service cannot traverse parent")


def inspect_target(path, approved):
    """Walk existing parents without following links. Do not read even one target file."""
    chain = []
    with ExitStack() as stack:
        fd = stack.enter_context(directory("/"))
        for name in path.parent.parts[1:]:
            fd = stack.enter_context(directory(name, fd))
            volume(fd).check(approved)
            require_no_acl(fd)
            info = os.fstat(fd)
            inspect_parent(info, os.access(".", os.W_OK | os.X_OK, dir_fd=fd))
            chain.append((info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode))
        try:
            os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return tuple(chain)
        raise Refused("target already present")


def target_snapshot():
    disk = data_volume()
    return disk, {key: inspect_target(path, disk) for key, path in TARGETS.items()}


def _command(*args, data=b""):
    return subprocess.run(args, input=data, capture_output=True, timeout=10,
                          env={**ENV, "LC_ALL": "C"})


def lookup_result(result, *, job=False):
    if result.returncode == 0:
        return "occupied"
    # Neither an inaccessible directory service nor a sandbox denial is evidence of absence.
    text = result.stdout + result.stderr
    if job:
        absent = (result.returncode == 113 and
                  f'Could not find service "{LABEL}" in domain for system'.encode() in text)
    else:
        absent = result.returncode == 56 and b"eDSRecordNotFound" in text
    return "absent" if absent else "unknown"


def local_names():
    result = {role: lookup_result(_command("/usr/bin/dscl", ".", "-read",
                                           f"/{kind}/{ACCOUNT}", "RecordName"))
              for role, kind in (("user", "Users"), ("group", "Groups"))}
    result["system_job"] = lookup_result(_command("/bin/launchctl", "print", "system/" + LABEL),
                                         job=True)
    return result


def check_payload(binary, pins):
    raw = checked_job(diagnostic_job(pins), pins)
    require(_command("/usr/bin/plutil", "-lint", "-", data=raw).returncode == 0, "plist syntax")
    require(_command("/usr/bin/codesign", "--verify", "--strict", str(binary)).returncode == 0,
            "code signature verification")
    display = _command("/usr/bin/codesign", "-dv", str(binary))
    require(display.returncode == 0, "signature details unavailable")
    signature = "ad-hoc" if b"Signature=adhoc" in display.stderr.splitlines() else "review"
    deps = _command("/usr/bin/otool", "-L", str(binary))
    require(deps.returncode == 0, "library inspection failed")
    libraries = [line.strip().split(b" (", 1)[0] for line in deps.stdout.splitlines()[1:]]
    require(sorted(libraries) == [b"/usr/lib/libSystem.B.dylib", b"/usr/lib/libiconv.2.dylib"],
            "unexpected direct libraries for pinned release")
    return dict(signature=signature, direct_system_libraries=len(libraries), diagnostic_plist="linted")


@dataclass(frozen=True)
class Observation:
    targets: tuple
    names: dict

    @classmethod
    def read(cls):
        return cls(target_snapshot(), local_names())

    def require_parents(self):
        require(self.targets[1].keys() == TARGETS.keys() and all(self.targets[1].values()),
                "missing parent chain")

    def require_fresh(self):
        self.require_parents()
        require(set(self.names) == {"user", "group", "system_job"}
                and all(status == "absent" for status in self.names.values()),
                "candidate identity or label occupied or unknown")

    def check(self, after):
        require(self == after, "deployment inputs changed")
        self.require_fresh()
