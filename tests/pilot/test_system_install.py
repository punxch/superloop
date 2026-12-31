"""Unit checks for the privileged boundary. All OS account and ownership changes are mocked."""

from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "packaging")]
from install_fixture import CLIENT, IDS, INSTALLER, SERVICE
import install_target as target
from internal_install import ENV
from protected_fs import Refused
import trusted_launcher as launcher


class Identities(unittest.TestCase):
    def setUp(self):
        self.service = SimpleNamespace(pw_name=target.ACCOUNT, pw_uid=IDS.service,
                                       pw_gid=IDS.group, pw_shell="/usr/bin/false", pw_dir="/var/empty")
        self.group = SimpleNamespace(gr_name=target.ACCOUNT, gr_gid=IDS.group, gr_mem=[])
        self.desktop = SimpleNamespace(pw_name="desktop", pw_uid=IDS.desktop, pw_gid=8002)
        self.pwd = self.enterContext(patch.object(target, "pwd"))
        self.pwd.getpwnam.return_value = self.service
        self.pwd.getpwuid.side_effect = {IDS.service: self.service, IDS.desktop: self.desktop}.__getitem__
        self.pwd.getpwall.return_value = [self.service, self.desktop]
        grp = self.enterContext(patch.object(target, "grp"))
        grp.getgrnam.return_value = grp.getgrgid.return_value = self.group
        self.groups = self.enterContext(patch.object(target.os, "getgrouplist",
                                                     side_effect=lambda name, gid: [gid]))

    def test_numeric_pins_are_distinct_non_root_and_non_admin(self):
        IDS.check_accounts()
        for field, value in (("service", 0), ("service", IDS.desktop), ("group", 80),
                             ("group", 0), ("desktop", False), ("service", -1)):
            with self.subTest(field=field, value=value), self.assertRaises(Refused):
                replace(IDS, **{field: value}).check_accounts()

    def test_drift_and_interactive_login_refused(self):
        for obj, field, value in ((self.service, "pw_uid", 100), (self.service, "pw_gid", 100),
                                  (self.group, "gr_gid", 8002), (self.group, "gr_name", "other"),
                                  (self.service, "pw_shell", "/bin/sh"),
                                  (self.service, "pw_dir", "/"), (self.group, "gr_mem", ["other"]),
                                  (self.desktop, "pw_gid", IDS.group)):
            with self.subTest(field=field), patch.object(obj, field, value), self.assertRaises(Refused):
                IDS.check_accounts()

    def test_supplementary_memberships_and_duplicate_uids(self):
        for groups in (([IDS.group, 80], [8002]), ([IDS.group], [8002, IDS.group])):
            self.groups.side_effect = groups
            with self.assertRaises(Refused):
                IDS.check_accounts()
        self.groups.side_effect = lambda name, gid: [gid]
        self.pwd.getpwall.return_value.append(SimpleNamespace(pw_name="alias", pw_uid=IDS.service))
        with self.assertRaises(Refused):
            IDS.check_accounts()

    def test_real_effective_and_supplementary_process_ids(self):
        IDS.check_process("installer", *INSTALLER)
        IDS.check_process("launcher", *SERVICE)
        for actor in (CLIENT, INSTALLER, (IDS.desktop, *SERVICE[1:]),
                      (IDS.service, 0, *SERVICE[2:]), (*SERVICE[:2], 0, *SERVICE[3:]),
                      (*SERVICE[:3], 80, ()), (*SERVICE[:4], (IDS.group, 80))):
            with self.subTest(actor=actor), self.assertRaises(Refused):
                IDS.check_process("launcher", *actor)
        for actor in (SERVICE, CLIENT, (IDS.desktop, 0, *INSTALLER[2:])):
            with self.assertRaises(Refused):
                IDS.check_process("installer", *actor)

    def test_no_directory_open_for_an_unprivileged_installer(self):
        with patch.object(target, "directory") as opened, patch.object(target.os, "getuid", return_value=1):
            with self.assertRaises(Refused):
                target.System(IDS, bytes(16)).plan()
            opened.assert_not_called()


class Sealing(unittest.TestCase):
    def test_apply_and_read_back_the_actual_descriptor(self):
        machine = target.System(IDS, bytes(16))
        for kind, owner, mode in (("resource", 0, 0o440), ("executable", 0, 0o550),
                                  ("state_parent", 0, 0o550), ("state_directory", IDS.service, 0o700)):
            info = SimpleNamespace(st_dev=1, st_ino=2, st_uid=owner, st_gid=IDS.group,
                                   st_mode=stat.S_IFREG | mode)
            with self.subTest(kind=kind), patch.object(target, "os") as ops, \
                    patch.object(target, "require_no_acl") as acl:
                ops.fstat.return_value = info
                machine.seal(11, kind)
                ops.fchown.assert_called_once_with(11, owner, IDS.group)
                ops.fchmod.assert_called_once_with(11, mode)
                ops.fsync.assert_called_once_with(11)
                self.assertEqual(acl.call_count, 2)
                info.st_gid = 80
                with self.assertRaises(Refused):
                    machine.seal(11, kind)

    def test_acl_before_or_after_ownership_change(self):
        for failures in ([Refused("acl")], [None, Refused("acl")]):
            with patch.object(target, "os") as ops, \
                    patch.object(target, "require_no_acl", side_effect=failures):
                with self.assertRaises(Refused):
                    target.System(IDS, bytes(16)).seal(11, "resource")
                self.assertEqual(ops.fchown.call_count, len(failures) - 1)
                ops.fsync.assert_not_called()


class Launcher(unittest.TestCase):
    def setUp(self):
        self.order = target.Order("1" * 32, "a" * 64)
        self.machine = MagicMock(root=Path("/"))
        self.machine.parents.side_effect = lambda *args: nullcontext("parents")
        self.runtime = self.enterContext(patch.object(launcher, "sys"))
        self.runtime.flags = SimpleNamespace(isolated=1, no_site=1)
        self.runtime.dont_write_bytecode = True
        self.enterContext(patch.dict(launcher.os.environ, ENV, clear=True))
        self.enterContext(patch.object(launcher, "locked", side_effect=lambda *a, **k: nullcontext("i")))
        self.check = self.enterContext(patch.object(launcher, "check_accepted"))
        self.run_child = self.enterContext(patch.object(launcher.subprocess, "run"))
        self.run_child.return_value = subprocess.CompletedProcess(
            [], 0, f"superloop {target.RELEASE.version}\n".encode(), b"")

    def launch(self):
        return launcher.launch_version(self.machine, self.order, "a" * 64)

    def test_fixed_version_only_with_a_second_full_check(self):
        self.assertEqual(self.launch(), target.RELEASE.version)
        self.assertEqual(self.machine.parents.call_count, 2)
        self.assertEqual(self.check.call_count, 2)
        self.run_child.assert_called_once_with(
            [target.PROGRAM / target.RELEASE.executable, "--version"], cwd=target.PROGRAM,
            input=b"", capture_output=True, env=ENV, umask=0o077, close_fds=True, timeout=10, check=True)

    def test_refuse_before_spawn_and_recheck_at_exit(self):
        self.check.side_effect = [Refused("before"), None, Refused("after")]
        with self.assertRaisesRegex(Refused, "before"):
            self.launch()
        self.run_child.assert_not_called()
        with self.assertRaisesRegex(Refused, "after"):
            self.launch()
        self.run_child.assert_called_once()

    def test_refuse_unisolated_bootstrap_before_opening_any_target(self):
        self.runtime.flags.isolated = 0
        with self.assertRaisesRegex(Refused, "interpreter"):
            self.launch()
        self.machine.parents.assert_not_called()
        self.run_child.assert_not_called()

    def test_recheck_even_if_program_fails(self):
        self.run_child.side_effect = subprocess.TimeoutExpired("diagnostic", 10)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.launch()
        self.assertEqual(self.check.call_count, 2)


if __name__ == "__main__":
    unittest.main()
