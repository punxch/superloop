"""Test fixture only. Virtual ticks and local observations, no delivery or scheduling API."""
from dataclasses import dataclass
import sqlite3


@dataclass(frozen=True)
class Event:
    window: str
    job: str
    generation: int
    seq: int
    kind: str
    available: int = 0

    def identity(self):
        return self.window, self.job, self.generation, self.seq


@dataclass(frozen=True)
class Limits:
    # Only a simulation may supply non-zero limits. A tick and a unit have no real price or duration.
    kinds: frozenset[str] = frozenset()
    gap: int = 0
    count: int = 0
    units: int = 0
    timeout: int = 0


class Simulation:
    def __init__(self, db: sqlite3.Connection, limits=Limits()):
        self.db = db
        self.limits = limits
        # Only the drill's own database is writable. No task text, source paths or actual receipts.
        db.executescript("""
            CREATE TABLE IF NOT EXISTS simulated(
                win TEXT, job TEXT, generation INTEGER, seq INTEGER, kind TEXT,
                tick INTEGER, units INTEGER, confirmed INTEGER,
                PRIMARY KEY(win,job,generation,seq)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS stopped(reason TEXT PRIMARY KEY) STRICT;
        """)
        with db:
            if self.pending() and not self.stopped():
                self.stop("interrupted")

    def pending(self):
        return self.db.execute("SELECT count(*) FROM simulated WHERE confirmed IS NULL").fetchone()[0]

    def stop(self, reason):
        self.db.execute("INSERT OR IGNORE INTO stopped VALUES(?)", (reason,))
        return "stopped"

    def stopped(self):
        return bool(self.db.execute("SELECT 1 FROM stopped").fetchone())

    def expired(self, tick):
        return self.db.execute(
            "SELECT 1 FROM simulated WHERE confirmed IS NULL AND tick+?<=?", (self.limits.timeout, tick)
        ).fetchone() is not None

    def poll(self, event, tick, *, client="locked-background", units=1):
        if self.stopped():
            return "stopped"
        if self.expired(tick):
            with self.db:
                return self.stop("timeout")
        if event is None or tick < event.available:
            return "quiet"
        limits = self.limits
        if (client != "locked-background" or event.kind not in ("failure", "confirmation", "complete")
                or event.kind not in limits.kinds or min(limits.gap, limits.count, limits.units, limits.timeout) <= 0):
            return "quiet"
        key = event.identity()
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.stopped():
                return "stopped"
            old = self.db.execute(
                "SELECT kind FROM simulated WHERE win=? AND job=? AND generation=? AND seq=?", key
            ).fetchone()
            if old:
                return "repeat" if old == (event.kind,) else self.stop("event conflict")
            if self.pending():
                return self.stop("unconfirmed")
            count, last, used = self.db.execute(
                "SELECT count(*),max(tick),coalesce(sum(units),0) FROM simulated"
            ).fetchone()
            if type(units) is not int or units < 0 or count >= limits.count or used + units > limits.units:
                return self.stop("budget")
            if last is not None and tick - last < limits.gap:
                return "deferred"
            self.db.execute("INSERT INTO simulated VALUES(?,?,?,?,?,?,?,NULL)", (*key, event.kind, tick, units))
            return "simulated"

    def observe(self, event, tick, outcome):
        # Simulate a client observation separately from local publication, readback or task success.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if self.stopped():
                return "stopped"
            if self.expired(tick):
                return self.stop("timeout")
            if outcome != "mock-arrival":
                return self.stop("duplicate" if outcome == "duplicate" else "unconfirmed")
            changed = self.db.execute("""
                UPDATE simulated SET confirmed=? WHERE win=? AND job=? AND generation=? AND seq=?
                AND kind=? AND confirmed IS NULL AND tick<=?
            """, (tick, *event.identity(), event.kind, tick))
            if changed.rowcount != 1:
                prior = self.db.execute("""
                    SELECT confirmed FROM simulated WHERE win=? AND job=? AND generation=? AND seq=? AND kind=?
                """, (*event.identity(), event.kind)).fetchone()
                return self.stop("duplicate" if prior and prior[0] is not None else "unmatched")
            return "mock-confirmed"
