"""#7 offline durable arbiter journal, restart and corruption drills."""

from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from offline_baseline import CURRENT
from offline_history import Coordinator, Harness
from offline_partition import Arbiter, commit
from offline_peer import inventory, record
from offline_recovery import ROOT, check_release, selected
from peer_probe import append_file, encode


class DurableArbiter(Arbiter):
    """Arbiter authority persisted as chained full-state snapshots."""

    def __init__(self, harness, tag, store=None):
        super().__init__(harness, tag)
        self.store = Path(store) if store is not None else harness.work / "arbiters" / tag
        self.entries = self.store / "entries"
        self.entries.mkdir(parents=True, exist_ok=True)
        self.broken = False
        self._version = 0
        self._last_digest = "0" * 64
        self._load()

    def _snapshot(self):
        states = {}
        for installation, state in self.states.items():
            states[installation] = {
                "installation": state["installation"],
                "rows": state["rows"],
                "prefixes": state["prefixes"],
                "initial_binding": state["initial_binding"],
                "certs": [[seq, cert] for seq, cert in sorted(state["certs"].items())],
                "binding": state["binding"],
                "digest": state["digest"],
                "held": state["held"],
                "active_site": str(state["active_site"]),
                "pending": [[digest, str(site), binding]
                            for digest, (site, binding) in state["pending"].items()],
                "retired": sorted(state["retired"]),
            }
        node_held = [[key[0], key[1], bool(value)]
                     for key, value in sorted(self.node_held.items())]
        return {"states": states, "held": dict(self.held), "node_held": node_held}

    def _restore(self, snapshot):
        states = {}
        for installation, item in snapshot["states"].items():
            if installation != item["installation"]:
                raise ValueError("state key mismatch")
            states[installation] = {
                "installation": item["installation"],
                "rows": item["rows"],
                "prefixes": item["prefixes"],
                "initial_binding": item["initial_binding"],
                "certs": {int(seq): cert for seq, cert in item["certs"]},
                "binding": item["binding"],
                "digest": item["digest"],
                "held": item["held"],
                "active_site": Path(item["active_site"]),
                "pending": {digest: (Path(site), binding)
                            for digest, site, binding in item["pending"]},
                "retired": set(item["retired"]),
            }
        self.states = states
        held = dict(self.held)
        held.update({key: bool(value) for key, value in snapshot["held"].items()})
        self.held = held
        node_held = dict(self.node_held)
        for installation, key, value in snapshot["node_held"]:
            node_held[(installation, key)] = node_held.get((installation, key), False) or bool(value)
        self.node_held = node_held

    def _load(self):
        try:
            names = sorted(path.name for path in self.entries.iterdir())
            if not names:
                return
            if names != [f"{number:08d}" for number in range(1, len(names) + 1)]:
                raise ValueError("non-contiguous journal entries")
            previous = "0" * 64
            snapshot = None
            for name in names:
                path = self.entries / name
                if path.is_symlink() or not path.is_file():
                    raise ValueError("invalid journal entry")
                raw = path.read_bytes()
                payload = json.loads(raw)
                if (not isinstance(payload, dict)
                        or set(payload) != {"sequence", "previous", "digest", "snapshot"}
                        or encode(payload) != raw
                        or payload["sequence"] != int(name)
                        or payload["previous"] != previous):
                    raise ValueError("invalid journal frame")
                snapshot = payload["snapshot"]
                if (not isinstance(snapshot, dict)
                        or set(snapshot) != {"states", "held", "node_held"}
                        or payload["digest"] != sha256(encode(snapshot)).hexdigest()):
                    raise ValueError("invalid snapshot digest")
                previous = sha256(raw).hexdigest()
            self._restore(snapshot)
            self._version = len(names)
            self._last_digest = previous
        except (OSError, ValueError, KeyError, TypeError):
            self.broken = True
            self.states = {}
            self.held = {}
            self.node_held = {}

    def _frame(self):
        snapshot = self._snapshot()
        payload = {
            "sequence": self._version + 1,
            "previous": self._last_digest,
            "digest": sha256(encode(snapshot)).hexdigest(),
            "snapshot": snapshot,
        }
        return encode(payload)

    def _save(self):
        if self.broken:
            return
        frame = self._frame()
        append_file(self.entries / f"{self._version + 1:08d}", frame)
        self._version += 1
        self._last_digest = sha256(frame).hexdigest()

    def reply(self, challenge, installation):
        if self.broken:
            return encode(dict(nonce=challenge["nonce"], installation=installation, head=None))
        return super().reply(challenge, installation)

    def isolate(self, installation, *, active=False, key=None):
        super().isolate(installation, active=active, key=key)
        if not getattr(self, "broken", False):
            self._save()

    def is_held(self, installation, target_digest=None):
        if self.broken:
            return True
        return super().is_held(installation, target_digest)

    def enroll(self, label):
        if self.broken:
            raise RuntimeError("broken arbiter journal")
        result = super().enroll(label)
        self._save()
        return result

    def prepare_handover(self, installation, label):
        if self.broken:
            raise RuntimeError("broken arbiter journal")
        result = super().prepare_handover(installation, label)
        self._save()
        return result

    def handle_proposal(self, proposal, *, deliver=True):
        if self.broken:
            return "held"
        decision = super().handle_proposal(proposal, deliver=deliver)
        self._save()
        return decision


def clone_store(harness, source, label):
    target = harness.new_case(label)
    shutil.copytree(source, target, dirs_exist_ok=True)
    return target


def normal(harness, g):
    arb = DurableArbiter(harness, "log-normal")
    installation, site, row1, _ = arb.enroll("log-normal")
    old = harness.clone_site(site, "log-normal-old")
    row2 = commit(harness, arb, g, installation, "log-normal-2")
    restarted = DurableArbiter(harness, "log-normal-restart", arb.store)
    harness.check(restarted, installation, site, group=g, expect="current", expect_held=False)
    assert [row["sequence"] for row in restarted.states[installation]["rows"]] == [1, 2]
    row3 = commit(harness, restarted, g, installation, "log-normal-3")
    again = DurableArbiter(harness, "log-normal-again", restarted.store)
    harness.check(again, installation, site, group=g, expect="current", expect_held=False)
    harness.check(again, installation, old, group=g, expect="stale", expect_held=False)
    assert again.is_held(installation)
    harness.check(again, installation, site, group=g, expect="current", expect_held=True)
    assert harness.blocked(again, g, installation, site, row3, "restart-held") == "held"
    harness.count(g, "item/restart-continues-and-holds")

    arb = DurableArbiter(harness, "log-handover")
    installation, old_site, _, _ = arb.enroll("log-handover")
    row2 = commit(harness, arb, g, installation, "log-handover-2")
    new_site, new_binding = arb.prepare_handover(installation, "log-handover-b")
    restarted = DurableArbiter(harness, "log-handover-restart", arb.store)
    handover_row = record(installation, 3, "log-handover-h", generation=2)
    result, = harness.run_workers(restarted, g, [dict(
        site=old_site, old=row2, new=handover_row, next_binding=new_binding)])
    assert result["decision"] == "appended", result
    harness.check(restarted, installation, new_site, group=g, expect="current", expect_held=False)
    again = DurableArbiter(harness, "log-handover-again", restarted.store)
    harness.check(again, installation, new_site, group=g, expect="current", expect_held=False)
    assert (new_site / "handovers/3").is_file()
    harness.count(g, "item/pending-handover-survives-restart")


def dropped_reply(harness, g):
    arb = DurableArbiter(harness, "log-drop")
    installation, site, _, _ = arb.enroll("log-drop")
    row2 = commit(harness, arb, g, installation, "log-drop-2")
    row3 = record(installation, 3, "log-drop-3", generation=1)
    result, = harness.run_workers(arb, g, [dict(site=site, old=row2, new=row3)],
                                  deliver=False, reply_drop=True)
    assert result["decision"] == "appended" and result["code"] == 77, result
    assert (site / "node/history/3").is_file() and (site / "independent/history/3").is_file()
    assert not (site / "client/history/3").exists()
    restarted = DurableArbiter(harness, "log-drop-restart", arb.store)
    assert restarted.states[installation]["rows"][-1] == row3
    assert not restarted.is_held(installation)
    before = inventory(site)
    harness.check(restarted, installation, site, group=g, expect="stale", expect_held=False)
    assert restarted.is_held(installation)
    assert inventory(site) == before and not (site / "client/history/3").exists()
    assert harness.blocked(restarted, g, installation, site, row3, "drop-held") == "held"
    assert inventory(site) == before and not (site / "client/history/3").exists()
    again = DurableArbiter(harness, "log-drop-again", restarted.store)
    assert again.is_held(installation)
    harness.check(again, installation, site, group=g, expect="stale", expect_held=True)
    assert not (site / "client/history/3").exists()
    harness.count(g, "item/reply-drop-restart-remains-held")


def crash_before_save(harness, g):
    arb = DurableArbiter(harness, "log-cut")
    installation, site, _, _ = arb.enroll("log-cut")
    row2 = commit(harness, arb, g, installation, "log-cut-2")
    version = arb._version
    row3 = record(installation, 3, "log-cut-3", generation=1)
    binding = json.loads((site / "node/binding.json").read_bytes())
    proposal = dict(nonce=secrets.token_hex(24), installation=installation,
                    binding=binding, old=row2, new=row3,
                    prefix_digest=arb.states[installation]["prefixes"][-1])
    assert Arbiter.handle_proposal(arb, proposal, deliver=True) == "appended"
    assert arb._version == version and len(arb.states[installation]["rows"]) == 3
    assert (site / "node/history/3").is_file()
    restarted = DurableArbiter(harness, "log-cut-restart", arb.store)
    assert len(restarted.states[installation]["rows"]) == 2
    before = inventory(site)
    harness.check(restarted, installation, site, group=g, expect="conflict", expect_held=False)
    assert restarted.is_held(installation) and inventory(site) == before
    assert harness.blocked(restarted, g, installation, site, row3, "cut-held") == "held"
    assert inventory(site) == before
    again = DurableArbiter(harness, "log-cut-again", restarted.store)
    assert again.is_held(installation)
    harness.check(again, installation, site, group=g, expect="conflict", expect_held=True)
    harness.count(g, "item/site-ahead-of-journal-fails-closed")


def broken_journal(harness, g):
    base = DurableArbiter(harness, "log-broken")
    installation, site, _, _ = base.enroll("log-broken")
    commit(harness, base, g, installation, "log-broken-2")
    row3 = commit(harness, base, g, installation, "log-broken-3")
    names = sorted(path.name for path in base.entries.iterdir())
    assert names == ["00000001", "00000002", "00000003"], names

    def assert_refuses(store, label):
        arb = DurableArbiter(harness, label, store)
        assert arb.broken, label
        before = inventory(site)
        harness.check(arb, installation, site, group=g, expect="unknown", expect_held=True)
        assert inventory(site) == before
        assert harness.blocked(arb, g, installation, site, row3, label) == "held"
        assert inventory(site) == before
        harness.count(g, "item/" + label + "-fail-closed")

    store = clone_store(harness, base.store, "log-broken-torn")
    frame = base._frame()
    append_file(store / "entries/00000004", frame[:len(frame) // 2])
    assert_refuses(store, "torn-tail")

    store = clone_store(harness, base.store, "log-broken-missing")
    (store / "entries/00000002").unlink()
    assert_refuses(store, "missing-middle")

    store = clone_store(harness, base.store, "log-broken-tampered")
    entry = store / "entries/00000003"
    payload = json.loads(entry.read_bytes())
    payload["digest"] = "0" * 64
    entry.write_bytes(encode(payload))
    assert_refuses(store, "tampered-last")

    lost_store = harness.new_case("log-broken-empty")
    lost = DurableArbiter(harness, "log-empty", lost_store)
    assert not lost.broken and not lost.states
    before = inventory(site)
    harness.check(lost, installation, site, group=g, expect="unknown", expect_held=False)
    assert inventory(site) == before
    assert harness.blocked(lost, g, installation, site, row3, "empty-store") == "no-evidence"
    assert inventory(site) == before
    harness.count(g, "item/empty-store-no-evidence")


def backup_and_stale(harness, g):
    arb = DurableArbiter(harness, "log-backup")
    installation, site, _, _ = arb.enroll("log-backup")
    commit(harness, arb, g, installation, "log-backup-2")
    commit(harness, arb, g, installation, "log-backup-3")
    site_copy = harness.clone_site(site, "log-backup-site3")
    backup_store = clone_store(harness, arb.store, "log-backup-store3")
    row4 = commit(harness, arb, g, installation, "log-backup-4")

    restored_store = clone_store(harness, backup_store, "log-backup-restored")
    restored = DurableArbiter(harness, "log-backup-restored", restored_store)
    assert not restored.broken
    harness.check(restored, installation, site_copy, group=g, expect="current", expect_held=False)
    harness.count(g, "item/backup-store-restores-current-copy")

    stale_store = clone_store(harness, backup_store, "log-backup-stale")
    stale = DurableArbiter(harness, "log-backup-stale", stale_store)
    before = inventory(site)
    harness.check(stale, installation, site, group=g, expect="conflict", expect_held=False)
    assert stale.is_held(installation) and inventory(site) == before
    assert harness.blocked(stale, g, installation, site, row4, "stale-store") == "held"
    assert inventory(site) == before
    harness.count(g, "item/stale-store-current-node-conflict")


def multi_generation(harness, g):
    arb = DurableArbiter(harness, "log-multigen")
    installation, site1, _, _ = arb.enroll("log-multigen")
    row2 = commit(harness, arb, g, installation, "log-multigen-2")
    site2, binding2 = arb.prepare_handover(installation, "log-multigen-b")
    restarted = DurableArbiter(harness, "log-multigen-restart1", arb.store)
    row3 = record(installation, 3, "log-multigen-h1", generation=2)
    result, = harness.run_workers(restarted, g, [dict(
        site=site1, old=row2, new=row3, next_binding=binding2)])
    assert result["decision"] == "appended", result
    again = DurableArbiter(harness, "log-multigen-restart2", restarted.store)
    harness.check(again, installation, site2, group=g, expect="current", expect_held=False)
    harness.check(again, installation, site1, group=g, expect="stale", expect_held=False)
    assert not again.is_held(installation)
    assert harness.blocked(again, g, installation, site1, row3,
                           "multigen-old") == "revoked"
    row4 = commit(harness, again, g, installation, "log-multigen-4")
    site3, binding3 = again.prepare_handover(installation, "log-multigen-c")
    third = DurableArbiter(harness, "log-multigen-restart3", again.store)
    row5 = record(installation, 5, "log-multigen-h2", generation=3)
    result, = harness.run_workers(third, g, [dict(
        site=site2, old=row4, new=row5, next_binding=binding3)])
    assert result["decision"] == "appended", result
    fourth = DurableArbiter(harness, "log-multigen-restart4", third.store)
    harness.check(fourth, installation, site3, group=g, expect="current", expect_held=False)
    harness.check(fourth, installation, site2, group=g, expect="stale", expect_held=False)
    harness.check(fourth, installation, site1, group=g, expect="stale", expect_held=True)
    assert not fourth.is_held(installation)
    row6 = commit(harness, fourth, g, installation, "log-multigen-6")
    fifth = DurableArbiter(harness, "log-multigen-restart5", fourth.store)
    harness.check(fifth, installation, site3, group=g, expect="current", expect_held=False)
    state = fifth.states[installation]
    assert [row["sequence"] for row in state["rows"]] == [1, 2, 3, 4, 5, 6]
    assert state["binding"]["generation"] == 3 and len(state["certs"]) == 2
    assert state["rows"][-1] == row6
    assert harness.blocked(fifth, g, installation, site1, row3,
                           "multigen-replay") == "revoked"
    harness.check(fifth, installation, site3, group=g, expect="current", expect_held=False)
    harness.count(g, "item/two-generations-across-restarts")


def forked_backup(harness, g):
    base = DurableArbiter(harness, "log-fork")
    installation, site_a, _, _ = base.enroll("log-fork")
    commit(harness, base, g, installation, "log-fork-2")
    backup = clone_store(harness, base.store, "log-fork-backup")
    store_a = clone_store(harness, backup, "log-fork-a")
    store_b = clone_store(harness, backup, "log-fork-b")
    site_b = harness.clone_site(site_a, "log-fork-site-b")
    arb_a = DurableArbiter(harness, "log-fork-arb-a", store_a)
    arb_b = DurableArbiter(harness, "log-fork-arb-b", store_b)
    arb_b.states[installation]["active_site"] = site_b
    row3_a = commit(harness, arb_a, g, installation, "log-fork-a-3")
    row3_b = commit(harness, arb_b, g, installation, "log-fork-b-3")
    assert row3_a != row3_b
    harness.check(arb_a, installation, site_a, group=g, expect="current", expect_held=False)
    harness.check(arb_b, installation, site_b, group=g, expect="current", expect_held=False)
    harness.check(arb_b, installation, site_a, group=g, expect="conflict", expect_held=False)
    harness.check(arb_a, installation, site_b, group=g, expect="conflict", expect_held=False)
    assert arb_a.is_held(installation) and arb_b.is_held(installation)
    for coord, own, before_row, label in ((arb_a, site_a, row3_a, "a"),
                                          (arb_b, site_b, row3_b, "b")):
        assert coord.states[installation]["rows"][-1] == before_row
        before = inventory(own)
        harness.check(coord, installation, own, group=g, expect="current", expect_held=True)
        assert harness.blocked(coord, g, installation, own, before_row,
                               "fork-" + label) == "held"
        assert inventory(own) == before
        reopened = DurableArbiter(harness, "log-fork-" + label + "-reopen",
                                  store_a if label == "a" else store_b)
        assert reopened.is_held(installation)
        harness.check(reopened, installation, own, group=g,
                      expect="current", expect_held=True)
        assert reopened.states[installation]["rows"][-1] == before_row
    harness.count(g, "item/forked-backup-both-isolated")


def joint_rollback(harness, g):
    base = DurableArbiter(harness, "log-rollback")
    installation, site, _, _ = base.enroll("log-rollback")
    row2 = commit(harness, base, g, installation, "log-rollback-2")
    backup_store = clone_store(harness, base.store, "log-rollback-store2")
    backup_site = harness.clone_site(site, "log-rollback-site2")
    row3 = commit(harness, base, g, installation, "log-rollback-3")
    row4 = commit(harness, base, g, installation, "log-rollback-4")
    restored_store = clone_store(harness, backup_store, "log-rollback-restored")
    restored_site = harness.clone_site(backup_site, "log-rollback-restored-site")
    restored = DurableArbiter(harness, "log-rollback-restored", restored_store)
    restored.states[installation]["active_site"] = restored_site
    harness.check(restored, installation, restored_site, group=g,
                  expect="current", expect_held=False)
    alt3 = record(installation, 3, "log-rollback-alt-3", generation=1)
    result, = harness.run_workers(restored, g, [dict(site=restored_site, old=row2, new=alt3)])
    assert result["decision"] == "appended", result
    again = DurableArbiter(harness, "log-rollback-again", restored_store)
    harness.check(again, installation, restored_site, group=g,
                  expect="current", expect_held=False)
    assert not again.is_held(installation)
    harness.check(again, installation, site, group=g, expect="conflict", expect_held=False)
    assert again.is_held(installation)
    harness.check(again, installation, restored_site, group=g,
                  expect="current", expect_held=True)
    assert harness.blocked(again, g, installation, restored_site, alt3,
                           "rollback-restored") == "held"
    harness.check(base, installation, site, group=g, expect="current", expect_held=False)
    harness.check(base, installation, restored_site, group=g,
                  expect="conflict", expect_held=False)
    assert base.is_held(installation)
    assert harness.blocked(base, g, installation, site, row4,
                           "rollback-base") == "held"
    harness.count(g, "item/joint-rollback-undetected-until-meet")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int, required=True)
    args = parser.parse_args()
    remaining = args.deadline - time.time()
    if (not __debug__ or sys.version_info[:2] != (3, 14) or not 360 < remaining <= 1800
            or selected != CURRENT or ROOT != Path.cwd() or sys.platform != "darwin"
            or os.geteuid() == 0):
        parser.error("Use Python 3.14 with assertions enabled as a non-root user on macOS.")
    volume_name = os.environ.get("SUPERLOOP_VOLUME")
    if (not volume_name or "/" in volume_name or volume_name in (".", "..")
            or Path(volume_name).name != volume_name):
        parser.error("Set SUPERLOOP_VOLUME to a single volume name.")
    volume = Path("/Volumes") / volume_name
    try:
        volume_stat = os.stat(volume)
        root_stat = os.stat(ROOT)
    except OSError:
        parser.error("Registered volume is unavailable.")
    if (volume.parent != Path("/Volumes") or not volume.is_dir() or volume.resolve() != volume
            or not ROOT.is_relative_to(volume) or root_stat.st_dev != volume_stat.st_dev):
        parser.error("Registered volume does not contain the working tree on the same device.")
    end = time.monotonic() + remaining
    original = check_release()
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="arbiter-evidence-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    try:
        harness = Harness(work, end)
        normal(harness, "1-durable-log")
        dropped_reply(harness, "2-dropped-reply")
        crash_before_save(harness, "3-crash-window")
        broken_journal(harness, "4-broken-journal")
        backup_and_stale(harness, "5-backup-stale")
        multi_generation(harness, "6-multi-generation")
        forked_backup(harness, "7-forked-backup")
        joint_rollback(harness, "8-joint-rollback")
        for group in sorted(harness.groups):
            print(group, dict(sorted(harness.groups[group].items())), flush=True)
        print("Finished", harness.serial, "checks and",
              dict(sorted(harness.counts.items())), flush=True)
    finally:
        assert check_release() == original


if __name__ == "__main__":
    main()
