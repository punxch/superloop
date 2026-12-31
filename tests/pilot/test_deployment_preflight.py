"""Offline checks for #7. No directory service calls, service registration or system writes."""

from dataclasses import replace
from pathlib import Path
import plistlib
import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "packaging")]
import deployment_preflight as plan
from internal_install import ReleasePins
from protected_fs import Refused
from test_service_identity import ADMIN, DESKTOP, EXEC, Node, PRIVATE, READ, SERVICE, WRITE


PINS = ReleasePins("0.3.27+4.3", "unused", "unused")


def result(code, message=b""):
    return subprocess.CompletedProcess([], code, stdout=b"", stderr=message)


class PreflightTests(unittest.TestCase):
    def test_diagnostic_only(self):
        job = plistlib.loads(plan.checked_job(plan.diagnostic_job(PINS), PINS))
        self.assertEqual(job["ProgramArguments"], [str(plan.PROGRAM / PINS.executable), "--version"])
        self.assertIs(job["Disabled"], True)
        self.assertIs(job["RunAtLoad"], False)
        self.assertIs(job["KeepAlive"], False)
        self.assertEqual(job["UserName"], "_superloop")
        self.assertEqual(job["GroupName"], "_superloop")
        self.assertEqual(job["Umask"], 0o077)
        with self.assertRaises(Refused):
            plan.diagnostic_job(replace(PINS, version="../unreviewed"))

    def test_reject_extra_commands_scheduling_and_control_endpoints(self):
        job = plan.diagnostic_job(PINS)
        for key, value in (
            ("ProgramArguments", [job["ProgramArguments"][0], "pilot", "start"]),
            ("Program", "/bin/sh"), ("UserName", "root"), ("GroupName", "admin"),
            ("EnvironmentVariables", {"HOME": "."}), ("WorkingDirectory", "."),
            ("KeepAlive", True), ("RunAtLoad", True), ("Disabled", 1), ("Umask", 0),
            ("MachServices", {"example": True}), ("Sockets", {}), ("WatchPaths", ["."]),
        ):
            with self.subTest(key=key), self.assertRaises(Refused):
                plan.checked_job({**job, key: value}, PINS)

    def test_unknown_is_not_absent(self):
        self.assertEqual(plan.lookup_result(result(56, b"eDSRecordNotFound")), "absent")
        msg = f'Could not find service "{plan.LABEL}" in domain for system'.encode()
        self.assertEqual(plan.lookup_result(result(113, msg), job=True), "absent")
        for missing in (result(56), result(113, b"other label"), result(1, b"denied")):
            for job in (True, False):
                self.assertEqual(plan.lookup_result(missing, job=job), "unknown")
                self.assertEqual(plan.lookup_result(result(0), job=job), "occupied")

    def test_name_conflict_or_changed_snapshot_stops(self):
        names = dict.fromkeys(("user", "group", "system_job"), "absent")
        paths = dict.fromkeys(plan.TARGETS, ((1, 2),))
        base = plan.Observation((1, paths), names)
        base.check(base)
        for role in names:
            for state in ("unknown", "occupied"):
                bad = replace(base, names={**names, role: state})
                with self.assertRaises(Refused):
                    bad.check(bad)
        for bad in (replace(base, targets=(2, paths)), replace(base, names={}),
                    replace(base, targets=(1, {}))):
            with self.assertRaises(Refused):
                base.check(bad)
        absent = replace(base, targets=(1, {}))
        with self.assertRaises(Refused):
            absent.check(absent)

    def test_replaceable_or_inaccessible_parents(self):
        parent = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        plan.inspect_parent(parent, False)
        with self.assertRaises(Refused):
            plan.inspect_parent(parent, True)
        for uid, mode in ((1, 0o755), (0, 0o775), (0, 0o757), (0, 0o700)):
            with self.assertRaises(Refused):
                plan.inspect_parent(SimpleNamespace(st_uid=uid, st_mode=stat.S_IFDIR | mode), False)

    def test_preexisting_link_or_object_is_never_followed_or_reused(self):
        # Stub the traversal to check the final lookup without touching a host directory.
        with patch.object(plan, "directory") as opened, patch.object(plan, "volume"), \
                patch.object(plan, "require_no_acl"), patch.object(plan, "inspect_parent"), \
                patch.object(plan.os, "fstat"), patch.object(plan.os, "access"), \
                patch.object(plan.os, "stat") as lookup:
            opened.return_value.__enter__.return_value = 7
            for target in plan.TARGETS.values():
                with self.assertRaisesRegex(Refused, "target already present"):
                    plan.inspect_target(target, object())
                lookup.assert_called_with(target.name, dir_fd=7, follow_symlinks=False)
            lookup.side_effect = PermissionError
            with self.assertRaises(PermissionError):
                plan.inspect_target(plan.JOB, object())

    def test_proposed_role_separation(self):
        ids = {"root": 0, "wheel": 0, plan.ACCOUNT: PRIVATE}
        desktop = replace(DESKTOP, groups=DESKTOP.groups | {ADMIN})
        service_rights = dict(program_directory=READ | EXEC, executable=READ | EXEC,
                              resource=READ, state_parent=READ | EXEC,
                              state_directory=7, state_file=READ | WRITE, job=0)
        self.assertEqual(plan.PERMISSIONS.keys(), service_rights.keys())
        for role, (owner, group, mode) in plan.PERMISSIONS.items():
            node = Node(SERVICE.uid if owner == plan.ACCOUNT else ids[owner], ids[group], mode)
            with self.subTest(role=role):
                self.assertEqual(node.rights(desktop), 0)
                self.assertFalse(node.mutable(desktop))
                self.assertEqual(node.rights(SERVICE), service_rights[role])
                self.assertEqual(node.mutable(SERVICE), role in ("state_directory", "state_file"))

    def test_payload_only_accepts_reviewed_direct_dependencies(self):
        ok = result(0)
        display = result(0, b"Signature=adhoc")
        deps = subprocess.CompletedProcess([], 0, b"exe:\n /usr/lib/libiconv.2.dylib (v)\n"
                                                b" /usr/lib/libSystem.B.dylib (v)\n", b"")
        with patch.object(plan, "_command", side_effect=[ok, ok, display, deps]):
            self.assertEqual(plan.check_payload("exe", PINS)["signature"], "ad-hoc")
        deps.stdout += b" @rpath/extra.dylib (v)\n"
        with patch.object(plan, "_command", side_effect=[ok, ok, display, deps]):
            with self.assertRaises(Refused):
                plan.check_payload("exe", PINS)


if __name__ == "__main__":
    unittest.main()
