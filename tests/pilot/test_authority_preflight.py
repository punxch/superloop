"""Synthetic directory replies, paths and principals. No account or credential access."""

from dataclasses import replace
import json
from pathlib import Path
import plistlib
import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "packaging")]
import authority_preflight as audit
from deployment_preflight import TARGETS
from install_target import Identities
from protected_fs import Refused, Volume
from test_service_identity import ADMIN, DESKTOP, EXEC, Node, PRIVATE, READ, SERVICE


IDS = Identities(SERVICE.uid, PRIVATE, DESKTOP.uid)
DISK = Volume(b"x" * 16, 61, 0x1000)
PINS = audit.Enrollment(IDS, DISK.uuid, UUID(int=101), UUID(int=102), UUID(int=103))
# Model the macOS directory GID here. ADMIN belongs to the synthetic mode-bit model.
CALLER = audit.Desktop(IDS.desktop, 8002, PINS.desktop_guid, frozenset({8002, 80}),
                       frozenset({8002, 80}))


def response(fields):
    blob = plistlib.dumps({"dsAttrTypeStandard:" + k: v for k, v in fields.items()})
    return subprocess.CompletedProcess([], 0, blob, b"")


class DirectoryChecks(unittest.TestCase):
    def setUp(self):
        self.user = dict(RecordName=[audit.ACCOUNT], GeneratedUID=[str(PINS.service_guid)],
                         UniqueID=[str(IDS.service)], PrimaryGroupID=[str(PRIVATE)],
                         UserShell=["/usr/bin/false"], NFSHomeDirectory=["/var/empty"])
        self.group = dict(RecordName=[audit.ACCOUNT], GeneratedUID=[str(PINS.group_guid)],
                          PrimaryGroupID=[str(PRIVATE)], GroupMembership=[audit.ACCOUNT],
                          GroupMembers=[str(PINS.service_guid)], NestedGroups=[])
        self.command = self.enterContext(patch.object(audit, "_command", side_effect=self.reply))
        self.resolve = self.enterContext(patch.object(Identities, "check_accounts"))

    def reply(self, *args):
        self.assertEqual(args[:4], ("/usr/bin/dscl", "-plist", ".", "-read"))
        record = {"/Users/" + audit.ACCOUNT: self.user, "/Groups/" + audit.ACCOUNT: self.group}[args[4]]
        self.assertEqual(set(args[5:]), record.keys())
        return response(record)

    def test_independently_bound_records_and_reverse_resolution(self):
        digest = PINS.check(CALLER, DISK)
        self.resolve.assert_called_once()
        self.user["UserShell"] = ["/usr/sbin/nologin"]
        self.assertNotEqual(PINS.check(CALLER, DISK), digest)
        self.resolve.side_effect = Refused("system mismatch")
        with self.assertRaisesRegex(Refused, "system mismatch"):
            PINS.check(CALLER, DISK)

    def test_numeric_reuse_alias_login_and_group_expansion(self):
        changes = ((self.user, "GeneratedUID", [str(UUID(int=201))]),
                   (self.group, "GeneratedUID", [str(UUID(int=202))]),
                   (self.group, "GeneratedUID", ["bad"]),
                   (self.user, "RecordName", [audit.ACCOUNT, "alias"]),
                   (self.user, "UniqueID", ["0"]),
                   (self.group, "PrimaryGroupID", ["80"]),
                   (self.user, "NFSHomeDirectory", ["/"]),
                   (self.user, "UserShell", ["/bin/sh"]),
                   (self.group, "GroupMembers", [str(PINS.desktop_guid)]),
                   (self.group, "GroupMembership", ["desktop"]),
                   (self.group, "NestedGroups", [str(UUID(int=203))]))
        for record, key, value in changes:
            with self.subTest(key=key), patch.dict(record, {key: value}), self.assertRaises(Refused):
                PINS.check(CALLER, DISK)
        self.resolve.assert_not_called()

    def test_wrong_caller_volume_extra_groups_and_duplicate_guids(self):
        for desktop in (replace(CALLER, uid=1), replace(CALLER, guid=UUID(int=777)),
                        replace(CALLER, groups=frozenset({PRIVATE})),
                        replace(CALLER, directory_groups=frozenset({PRIVATE}))):
            with self.assertRaises(Refused):
                PINS.check(desktop, DISK)
        for pins in (replace(PINS, service_guid=PINS.group_guid),
                     replace(PINS, volume_uuid=b"y" * 16)):
            with self.assertRaises(Refused):
                pins.check(CALLER, DISK)
        self.command.assert_not_called()

    def test_omitted_membership_fields_do_not_prove_exclusion(self):
        for key in ("GroupMembership", "GroupMembers", "NestedGroups"):
            partial = {k: v for k, v in self.group.items() if k != key}
            with self.subTest(key=key), patch.object(audit, "_command", side_effect=[
                    response(self.user), response(partial)]), self.assertRaises(Refused):
                PINS.check(CALLER, DISK)
        self.resolve.assert_not_called()

    def test_unavailable_or_malformed_directory_information(self):
        for reply in (subprocess.CompletedProcess([], 1, b"", b"denied"),
                      subprocess.CompletedProcess([], 0, b"<?xml version='1.0'?><plist>", b""),
                      response({"password": ["do not print"]}),
                      response({**self.user, "GeneratedUID": []}),
                      response({**self.user, "UniqueID": 1})):
            with patch.object(audit, "_command", return_value=reply), self.assertRaises(Refused):
                PINS.check(CALLER, DISK)
        self.resolve.assert_not_called()

    def test_caller_aliases_do_not_replace_numeric_or_process_checks(self):
        entry = SimpleNamespace(pw_uid=CALLER.uid, pw_gid=CALLER.gid, pw_name="desktop")
        reply = response(dict(RecordName=["desktop", "display name"],
                              UniqueID=[str(CALLER.uid)], PrimaryGroupID=[str(CALLER.gid)],
                              GeneratedUID=[str(CALLER.guid)]))
        with patch.object(audit, "_command", return_value=reply), \
                patch.object(audit.pwd, "getpwuid", return_value=entry), patch.object(audit, "os") as os:
            os.getuid.return_value = os.geteuid.return_value = CALLER.uid
            os.getgid.return_value = os.getegid.return_value = CALLER.gid
            os.getgroups.return_value = CALLER.groups
            os.getgrouplist.return_value = CALLER.directory_groups
            self.assertEqual(audit.Desktop.read(), CALLER)
            os.geteuid.return_value = 0
            with self.assertRaises(Refused):
                audit.Desktop.read()


class ReviewChecks(unittest.TestCase):
    def setUp(self):
        chains = {name: ((index,),) for index, name in enumerate(TARGETS)}
        self.obs = audit.Observation((DISK, chains), dict(user="absent", group="absent",
                                                         system_job="absent"))
        self.enterContext(patch.object(audit.Observation, "read", return_value=self.obs))
        self.enterContext(patch.object(audit.Desktop, "read", return_value=CALLER))
        self.inspect = self.enterContext(patch.object(
            audit, "inspect_target", side_effect=lambda path, disk:
            chains["state" if path.parent == audit.STATE.parent else "program"]))
        self.sources = self.enterContext(patch.object(
            audit, "sources", return_value={"manager": audit.Source((123456,), ("caller_write",))}))

    def test_new_names_and_existing_enrollment_are_separate(self):
        first = audit.Review.read()
        self.assertEqual({call.args[0] for call in self.inspect.call_args_list},
                         set(audit.MANAGEMENT.values()) | set(audit.RESERVED))
        with self.assertRaises(Refused):
            audit.Review.read(PINS)
        self.obs.names.update(user="occupied", group="occupied")
        with self.assertRaises(Refused):
            audit.Review.read()
        with patch.object(audit.Enrollment, "check", return_value="private-digest") as checked:
            bound = audit.Review.read(PINS)
            checked.assert_called_once_with(CALLER, DISK)
        self.assertEqual(bound.report(bound)["account"], "records_matched")
        with self.assertRaises(Refused):
            first.report(bound)
        with self.assertRaises(Refused):
            bound.report(replace(bound, account_digest="changed"))

    def test_unknown_occupied_job_mixed_or_incomplete_targets(self):
        for changes in (dict(user="unknown"), dict(group="occupied"),
                        dict(user="occupied", group="occupied", system_job="occupied")):
            with patch.dict(self.obs.names, changes):
                for pins in (None, PINS):
                    with self.assertRaises(Refused):
                        audit.Review.read(pins)
        self.inspect.side_effect = Refused("occupied")
        with self.assertRaisesRegex(Refused, "occupied"):
            audit.Review.read()
        self.inspect.side_effect = lambda *args: ((987,),)
        with self.assertRaisesRegex(Refused, "parent drift"):
            audit.Review.read()

    def test_reports_are_sanitized_and_never_grant_management(self):
        first = audit.Review.read()
        report = first.report(audit.Review.read())
        self.assertEqual(report["trusted_manager"], "unverified")
        self.assertEqual(report["existing_elevation"], "untested")
        self.assertTrue(report["admin_directory_group"] and report["admin_process_group"])
        for private in (str(CALLER.uid), str(CALLER.guid), "123456", str(audit.PROGRAM)):
            self.assertNotIn(private, json.dumps(report))
        for changed in (replace(first, desktop=replace(CALLER, groups=frozenset())),
                        replace(first, code={"manager": audit.Source((999,), ("caller_write",))})):
            with self.assertRaisesRegex(Refused, "inputs changed"):
                first.report(changed)

    def test_source_alias_writable_parent_and_acl(self):
        def meta(ino, mode, uid=0):
            return SimpleNamespace(st_dev=DISK.device, st_ino=ino, st_mode=mode, st_uid=uid,
                                   st_gid=0, st_ctime_ns=1, st_nlink=1)
        parent = meta(1, stat.S_IFDIR | 0o775, IDS.desktop)
        program = meta(2, stat.S_IFREG | 0o500)
        with patch.object(audit, "directory"), patch.object(audit, "os") as ops, \
                patch.object(audit, "require_no_acl", side_effect=Refused("acl")):
            ops.stat.side_effect = [parent, program]
            ops.fstat.side_effect = [parent, program]
            ops.path.samestat.return_value = True
            ops.access.return_value = True
            probe = audit.Source.inspect(Path("/candidate/program"), DISK.device)
            self.assertEqual(set(probe.findings), {"caller_write", "group_or_world_write",
                                                   "non_root_owner", "acl_or_unverified"})
            ops.stat.side_effect = [meta(3, stat.S_IFLNK | 0o777)]
            link = audit.Source.inspect(Path("/candidate/program"), DISK.device)
            self.assertEqual(link.findings, ("link",))
            self.assertEqual(ops.open.call_count, 1)

    def test_management_and_credential_custody_are_distinct_from_bootstrap(self):
        desktop = replace(DESKTOP, groups=DESKTOP.groups | {ADMIN})
        expected = {"launcher_program": READ | EXEC, "launcher_directory": READ | EXEC,
                    "launcher_dependency": READ}
        self.assertEqual(set(audit.MODES), set(expected) | {"manager_directory", "manager_program",
                         "manager_dependency", "vault_directory", "order", "pin"})
        for kind, (group, mode) in audit.MODES.items():
            node = Node(0, {"wheel": 0, audit.ACCOUNT: PRIVATE}[group], mode)
            self.assertEqual(node.rights(desktop), 0)
            self.assertFalse(node.mutable(desktop))
            self.assertEqual(node.rights(SERVICE), expected.get(kind, 0))
            self.assertFalse(node.mutable(SERVICE))


if __name__ == "__main__":
    unittest.main()
