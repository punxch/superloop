"""Deterministic, in-memory tests for the offline #11 simulation only."""
from dataclasses import replace
from pathlib import Path
import sqlite3
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from notice_simulation import Event, Limits, Simulation


LIMITS = Limits(frozenset({"failure", "complete", "confirmation"}), gap=2, count=4, units=5, timeout=3)
FIRST = Event("fixture", "one", 1, 10, "failure")
NEXT = replace(FIRST, seq=11, kind="confirmation")


class NoticeChecks(unittest.TestCase):
    def new(self, limits=LIMITS):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        return Simulation(db, limits)

    def accept(self, sim, event=FIRST, tick=10, units=1):
        self.assertEqual(sim.poll(event, tick, units=units), "simulated")
        self.assertEqual(sim.observe(event, tick + 1, "mock-arrival"), "mock-confirmed")

    def test_default_and_incomplete_policy_are_silent(self):
        for limits in (Limits(), replace(LIMITS, kinds=frozenset({"complete"})), replace(LIMITS, count=0),
                       replace(LIMITS, gap=0), replace(LIMITS, timeout=0), replace(LIMITS, units=0)):
            sim = self.new(limits)
            self.assertEqual(sim.poll(FIRST, 10), "quiet")
            self.assertEqual(sim.db.total_changes, 0)

    def test_closed_client_and_non_actionable_events(self):
        sim = self.new()
        for state in ("closed", "disabled", "unknown"):
            self.assertEqual(sim.poll(FIRST, 10, client=state), "quiet")
        for kind in ("progress", "queued", "cancelled", "blocked", "received", "unlisted"):
            self.assertEqual(sim.poll(replace(FIRST, kind=kind), 10), "quiet")
        self.assertEqual(sim.db.total_changes, 0)

    def test_early_question_and_frequency(self):
        sim = self.new()
        delayed = replace(NEXT, available=11)
        self.assertEqual(sim.poll(delayed, 9), "quiet")
        self.accept(sim)
        self.assertEqual(sim.poll(delayed, 11), "deferred")
        self.accept(sim, delayed, 12)

    def test_event_identity_and_repeats(self):
        for field, value in (("window", "another"), ("job", "two"), ("generation", 2), ("seq", 11)):
            sim = self.new()
            self.accept(sim)
            self.accept(sim, replace(FIRST, **{field: value}), 12)
            self.assertEqual(sim.poll(FIRST, 15), "repeat")
            self.assertEqual(sim.db.execute("SELECT count(*) FROM simulated").fetchone()[0], 2)

    def test_conflicting_event_stops(self):
        sim = self.new()
        self.accept(sim)
        self.assertEqual(sim.poll(replace(FIRST, kind="complete"), 12), "stopped")
        self.assertEqual(sim.poll(NEXT, 14), "stopped")

    def test_unmatched_arrival_never_clears_original(self):
        for field, value in (("job", "two"), ("window", "another"), ("generation", 2),
                             ("seq", 12), ("kind", "complete")):
            sim = self.new()
            self.assertEqual(sim.poll(FIRST, 10), "simulated")
            self.assertEqual(sim.observe(replace(FIRST, **{field: value}), 11, "mock-arrival"), "stopped")
            self.assertEqual(sim.pending(), 1)
            self.assertEqual(sim.poll(NEXT, 15), "stopped")

    def test_publication_read_and_duplicate_are_not_arrival(self):
        for outcome in ("published", "queried", "listener-read", "duplicate", "unknown"):
            sim = self.new()
            self.assertEqual(sim.poll(FIRST, 10), "simulated")
            self.assertEqual(sim.observe(FIRST, 11, outcome), "stopped")
            self.assertEqual(sim.pending(), 1)

    def test_stale_or_late_observation_and_absent_confirmation(self):
        for tick in (9, 13, 14):
            sim = self.new()
            self.assertEqual(sim.poll(FIRST, 10), "simulated")
            self.assertEqual(sim.observe(FIRST, tick, "mock-arrival"), "stopped")
            self.assertEqual(sim.pending(), 1)
        sim = self.new()
        self.assertEqual(sim.poll(FIRST, 10), "simulated")
        self.assertEqual(sim.poll(FIRST, 12), "repeat")
        self.assertEqual(sim.poll(None, 13), "stopped")

    def test_no_second_attempt_while_uncertain(self):
        sim = self.new()
        self.assertEqual(sim.poll(FIRST, 10), "simulated")
        self.assertEqual(sim.poll(NEXT, 12), "stopped")
        self.assertEqual(sim.pending(), 1)

    def test_reopen_preserves_only_the_original_stop_reason(self):
        for reason in ("timeout", "unconfirmed", "unmatched", "duplicate", "interrupted"):
            with self.subTest(reason=reason):
                sim = self.new()
                self.assertEqual(sim.poll(FIRST, 10), "simulated")
                if reason == "timeout":
                    sim.poll(None, 13)
                elif reason == "unconfirmed":
                    sim.observe(FIRST, 11, "unknown")
                elif reason == "unmatched":
                    sim.observe(NEXT, 11, "mock-arrival")
                elif reason == "duplicate":
                    sim.observe(FIRST, 11, "mock-arrival")
                    sim.observe(FIRST, 12, "mock-arrival")
                for _ in range(2):
                    sim = Simulation(sim.db, LIMITS)
                    self.assertEqual(sim.db.execute("SELECT reason FROM stopped").fetchall(), [(reason,)])
                    self.assertEqual(sim.poll(NEXT, 16), "stopped")

    def test_count_and_virtual_cost_limits(self):
        for limits, cost in ((replace(LIMITS, count=1), 1), (LIMITS, 5), (LIMITS, -1), (LIMITS, None)):
            sim = self.new(limits)
            self.accept(sim)
            self.assertEqual(sim.poll(NEXT, 12, units=cost), "stopped")
            self.assertEqual(sim.db.execute("SELECT sum(units) FROM simulated").fetchone()[0], 1)
        sim = self.new()
        self.accept(sim, units=5)
        self.assertEqual(sim.poll(FIRST, 15), "repeat")
        self.assertEqual(sim.poll(NEXT, 16), "stopped")
