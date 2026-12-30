"""Policy-only checks. No filesystem changes, actual grants or Git actions."""
import unittest

from writeback_fixture import ACTIONS, approved


class IndependentReview(unittest.TestCase):
    def setUp(self):
        self.scope = dict(target=[[1, 2], [1, 3], [1, 4]], base="seed", project="multi", mode="A",
                          files=["returns.py", "units.py"], reviewer="fixture-reviewer",
                          rollback="reverse-exact-patch", isolated=True, checks=["public", "private", "field"],
                          proof={"diff": "reviewed", "candidate": "sealed"}, receipt="fixture")
        self.grant = self.scope | {"action": "writeback", "approved": True}

    def test_every_action_requires_its_own_decision(self):
        self.assertEqual(set(ACTIONS), {"writeback", "commit", "push", "merge", "deploy"})
        for action in ACTIONS:
            for requested in ACTIONS:
                decision = self.grant | {"action": action}
                self.assertEqual(approved(self.scope, decision, requested), requested == action)
        self.assertFalse(approved(self.scope, self.grant | {"action": "*"}, "*"))

    def test_missing_or_empty_constraints_do_not_match_each_other(self):
        for key in self.scope:
            for make in (lambda d: {k: v for k, v in d.items() if k != key},
                         lambda d: d | {key: None}):
                self.assertFalse(approved(make(self.scope), make(self.grant), "writeback"), key)

    def test_approval_is_explicit_and_exact(self):
        for decision in (None, {}, self.grant | {"approved": 1}, self.grant | {"approved": False},
                         self.grant | {"files": ["units.py"]}, self.grant | {"also_push": True},
                         self.grant | {"proof": {"diff": "other"}}, self.grant | {"reviewer": "unknown"}):
            self.assertFalse(approved(self.scope, decision, "writeback"))

    def test_no_real_repository_or_overwrite_fallback(self):
        for change in ({"isolated": False}, {"isolated": 1}, {"rollback": "reset"}):
            self.assertFalse(approved(self.scope | change, self.grant | change, "writeback"))
