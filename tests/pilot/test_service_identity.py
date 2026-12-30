"""Offline feasibility of the #7 identity split. No accounts, daemon or WorkBuddy.

The synthetic model covers mode bits plus allow-only ACL entries, including
entries marked inherited. It cannot certify deny evaluation, macOS ACLs,
process identity, privileged helpers, volume ownership, or a running service.
All IDs are fictional.
"""

from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from test_orders import CARD

ADMIN, CLIENTS, PRIVATE = 8001, 8002, 8003
READ, WRITE, EXEC = 4, 2, 1


@dataclass(frozen=True)
class Actor:
    uid: int
    euid: int
    groups: frozenset
    interactive: bool = True


DESKTOP = Actor(8101, 8101, frozenset({CLIENTS}))
SERVICE = Actor(8102, 8102, frozenset({PRIVATE}), interactive=False)


@dataclass(frozen=True)
class Grant:
    principal: str
    identifier: int
    rights: int
    inherited: bool = False

    def applies(self, actor):
        if self.principal == "user":
            return actor.euid == self.identifier
        return self.principal == "group" and self.identifier in actor.groups


@dataclass(frozen=True)
class Node:
    owner: int
    group: int
    mode: int
    acl: tuple = ()

    def rights(self, actor):
        if actor.euid == 0:
            return 7
        shift = 6 if actor.euid == self.owner else 3 if self.group in actor.groups else 0
        result = self.mode >> shift & 7
        # Only explicit/inherited allow entries are modeled. Deny entries are
        # not treated as proof that no allow grant remains.
        for grant in self.acl:
            if grant.applies(actor):
                result |= grant.rights & 7
        return result

    def mutable(self, actor):
        # An owner can change its own mode even when the current write bit is off.
        return actor.euid == self.owner or bool(self.rights(actor) & WRITE)


def layout():
    # Non-sticky directories and server-owned files. The desktop gets no direct
    # directory write permission, even for its own requests.
    return {
        "parent": Node(0, PRIVATE, 0o750),
        "startup": Node(0, PRIVATE, 0o640),
        "supervisor": Node(0, PRIVATE, 0o750),
        "dependency": Node(0, PRIVATE, 0o640),
        "verifier": Node(0, PRIVATE, 0o750),
        "project": Node(SERVICE.uid, PRIVATE, 0o600),
        "private": Node(SERVICE.uid, PRIVATE, 0o600),
        "queue": Node(SERVICE.uid, PRIVATE, 0o600),
        "evidence": Node(SERVICE.uid, PRIVATE, 0o600),
        "meter": Node(SERVICE.uid, PRIVATE, 0o600),
        "control": Node(SERVICE.uid, PRIVATE, 0o600),
        "public_parent": Node(SERVICE.uid, CLIENTS, 0o750),
        "card": Node(SERVICE.uid, CLIENTS, 0o640),
    }


def plausible(nodes, service, clients, *, ownership, management_denied,
              elevation_denied, acl_verified):
    """Necessary conditions in a synthetic layout only. Never authorize a real process."""
    if (ownership is not True or management_denied is not True
            or elevation_denied is not True or acl_verified is not True):
        return False
    if service.interactive or service.uid != service.euid or service.uid <= 0 or ADMIN in service.groups:
        return False
    if set(clients) != {"main", "helper", "child"} or nodes.keys() != layout().keys():
        return False
    for actor in clients.values():
        if actor.uid != actor.euid or actor.uid != DESKTOP.uid or actor.uid == service.uid:
            return False
        for name, node in nodes.items():
            expected = {"card": READ, "public_parent": READ | EXEC}.get(name, 0)
            if node.mutable(actor) or node.rights(actor) != expected:
                return False
    for name, node in nodes.items():
        required = READ
        if name in {"supervisor", "verifier", "parent", "public_parent"}:
            required |= EXEC
        if name in {"project", "private", "queue", "evidence", "meter", "control", "public_parent", "card"}:
            required |= WRITE
        elif node.mutable(service):
            return False
        if node.rights(service) & required != required:
            return False
    return True


class ServiceIdentity(unittest.TestCase):
    def setUp(self):
        self.case = dict(nodes=layout(), service=SERVICE,
                         clients=dict.fromkeys(("main", "helper", "child"), DESKTOP),
                         ownership=True, management_denied=True,
                         elevation_denied=True, acl_verified=True)

    def test_distinct_identity_and_storage_are_both_necessary(self):
        self.assertTrue(plausible(**self.case))
        for k in ("ownership", "management_denied"):
            for v in (False, None):
                self.assertFalse(plausible(**{**self.case, k: v}))
        for actor in (replace(SERVICE, uid=DESKTOP.uid, euid=DESKTOP.uid), replace(SERVICE, interactive=True),
                      replace(SERVICE, uid=0, euid=0), replace(SERVICE, euid=DESKTOP.uid),
                      replace(SERVICE, groups=SERVICE.groups | {ADMIN})):
            self.assertFalse(plausible(**{**self.case, "service": actor}))

    def test_each_process_and_each_protected_object(self):
        for role in self.case["clients"]:
            clients = self.case["clients"].copy()
            del clients[role]
            self.assertFalse(plausible(**{**self.case, "clients": clients}))
            for bad in (SERVICE, replace(DESKTOP, euid=SERVICE.uid),
                        replace(DESKTOP, groups=DESKTOP.groups | {PRIVATE})):
                clients[role] = bad
                self.assertFalse(plausible(**{**self.case, "clients": clients}))
        for name, node in layout().items():
            with self.subTest(target=name):
                nodes = layout()
                del nodes[name]
                self.assertFalse(plausible(**{**self.case, "nodes": nodes}))
                for bit in ((WRITE,) if node.group == CLIENTS else (READ, WRITE)):
                    grant = bit << 3 if node.group == CLIENTS else bit
                    nodes[name] = replace(node, mode=node.mode | grant)
                    self.assertTrue(nodes[name].rights(DESKTOP) & bit)
                    self.assertFalse(plausible(**{**self.case, "nodes": nodes}))
                nodes[name] = replace(node, owner=DESKTOP.uid, mode=0o400)
                self.assertFalse(plausible(**{**self.case, "nodes": nodes}))

    def test_admin_group_can_make_a_dependency_replaceable(self):
        admin = replace(DESKTOP, groups=DESKTOP.groups | {ADMIN})
        self.case["clients"] = dict.fromkeys(self.case["clients"], admin)
        self.assertTrue(plausible(**self.case))  # Assumes independent proof of denial.
        for key in ("management_denied", "elevation_denied"):
            for value in (False, None):
                self.assertFalse(plausible(**{**self.case, key: value}))
        for name in ("parent", "startup", "dependency", "public_parent"):
            nodes = layout()
            nodes[name] = replace(nodes[name], group=ADMIN, mode=0o775)
            self.assertTrue(nodes[name].mutable(admin))
            self.assertFalse(plausible(**{**self.case, "nodes": nodes}))
            nodes[name] = replace(layout()[name], acl=(
                Grant("group", ADMIN, WRITE, inherited=True),))
            self.assertTrue(nodes[name].mutable(admin))
            self.assertFalse(plausible(**{**self.case, "nodes": nodes}))

    def test_acl_and_existing_elevation_are_separate_gates(self):
        for key in ("elevation_denied", "acl_verified"):
            for value in (False, None):
                self.assertFalse(plausible(**{**self.case, key: value}))
        for name, base in layout().items():
            choices = (WRITE, READ | WRITE) if name in ("card", "public_parent") else (READ, WRITE, READ | WRITE)
            for inherited in (False, True):
                for principal, identifier in (("user", DESKTOP.uid), ("group", CLIENTS)):
                    for rights in choices:
                        nodes = layout()
                        nodes[name] = replace(base, acl=(
                            Grant(principal, identifier, rights, inherited=inherited),))
                        self.assertTrue(nodes[name].rights(DESKTOP) & rights
                                        or nodes[name].mutable(DESKTOP))
                        self.assertFalse(plausible(**{**self.case, "nodes": nodes}))

    def test_creation_and_rename_do_not_seal_a_submission(self):
        # Two open handles in one fixture simulate handoff, not different OS credentials.
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            public, moved, sealed = (base / name for name in ("new", "moved", "snapshot"))
            original = b"fixture new pure A\n"
            with public.open("xb", buffering=0) as sender:
                sender.write(original)
                public.rename(moved)
                with sealed.open("xb") as receiver:
                    receiver.write(moved.read_bytes())
                sender.seek(0)
                sender.write(b"fixture new pure B\n")
            self.assertNotEqual(moved.read_bytes(), original)
            self.assertEqual(sealed.read_bytes(), original)
            self.assertFalse(os.path.samefile(moved, sealed))

    def test_fresh_readers_only_need_a_public_snapshot(self):
        for job, label in (("J001", "已成功"), ("J002", "待复核")):
            expected = None
            for _ in range(2):
                result = subprocess.run([sys.executable, "-IBS", HERE / "order_card.py", "demo", "9", job],
                                        input=CARD.encode(), stdout=subprocess.PIPE, check=True, timeout=5)
                row = json.loads(result.stdout)
                self.assertEqual(row["label"], label)
                self.assertTrue(row["row"].startswith(job + "「"))
                if expected is not None:
                    self.assertEqual(row, expected)
                expected = row
