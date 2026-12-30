"""#7 offline multi-coordinator partition drills using one trusted arbiter record."""

from argparse import ArgumentParser
import copy
import os
from pathlib import Path
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from offline_baseline import CURRENT
from offline_history import (Coordinator, Harness, binding_digest, chain_prefixes,
                             valid_binding)
from offline_peer import inventory, record
from offline_recovery import ROOT, check_release, selected
from peer_probe import append_file, encode, successor


class Arbiter(Coordinator):
    """One independent serial record. No leader choice by node count, sequence or clock."""

    def handle_proposal(self, proposal, *, deliver=True):
        installation = proposal.get("installation")
        state = self.states.get(installation)
        if state is not None:
            binding = proposal.get("binding")
            if (not valid_binding(binding) or binding != state["binding"]
                    or binding_digest(binding) != state["digest"]):
                return "revoked"
            if self.is_held(installation, state["digest"]):
                return "held"
            old = proposal.get("old")
            independent = proposal.get("prefix_digest")
            try:
                seq = old["sequence"]
                current = chain_prefixes(state["rows"], state["initial_binding"], state["certs"])[-1]
                full_prefix = (old["installation"] == installation and 1 <= seq <= len(state["rows"])
                               and state["rows"][seq - 1] == old and seq == len(state["rows"])
                               and state["prefixes"][seq - 1] == current
                               and isinstance(independent, str) and independent == current)
            except (KeyError, TypeError, IndexError):
                full_prefix = False
            if not full_prefix:
                self.isolate(installation, active=True)
                return "conflict"
        return super().handle_proposal(proposal, deliver=deliver)


def commit(harness, coord, group, installation, value):
    state = coord.states[installation]
    head = state["rows"][-1]
    row = record(installation, head["sequence"] + 1, value, generation=head["generation"])
    result, = harness.run_workers(
        coord, group, [dict(site=state["active_site"], old=head, new=row)])
    assert result["decision"] == "appended", result
    return row


def clone_coord(harness, source, tag, installation, site):
    target = Coordinator(harness, tag)
    target.states = {installation: copy.deepcopy(source.states[installation])}
    target.states[installation]["active_site"] = site
    return target


def negative(harness, group):
    source = Coordinator(harness, "neg-source")
    installation, site, row1, _ = source.enroll("neg")
    site_a = harness.clone_site(site, "neg-domain-a")
    site_b = harness.clone_site(site, "neg-domain-b")
    coord_a = clone_coord(harness, source, "neg-a", installation, site_a)
    coord_b = clone_coord(harness, source, "neg-b", installation, site_b)
    commit(harness, coord_a, group, installation, "neg-branch-a")
    commit(harness, coord_b, group, installation, "neg-branch-b")
    fork_a = coord_a.states[installation]["rows"][-1]
    fork_b = coord_b.states[installation]["rows"][-1]
    assert fork_a != fork_b and successor(row1, fork_a) and successor(row1, fork_b)
    harness.log(group, dict(kind="double-write", installation=installation,
                            branch_a=fork_a, branch_b=fork_b))
    harness.check(coord_a, installation, site_a, group=group, expect="current", expect_held=False)
    harness.check(coord_b, installation, site_b, group=group, expect="current", expect_held=False)
    harness.count(group, "negative/local-both-current")
    harness.check(coord_b, installation, site_a, group=group, expect="conflict", expect_held=False)
    harness.check(coord_a, installation, site_b, group=group, expect="conflict", expect_held=False)
    assert coord_a.is_held(installation) and coord_b.is_held(installation)
    harness.count(group, "negative/reconnect-isolated-both")
    for coord, own, label in ((coord_a, site_a, "a"), (coord_b, site_b, "b")):
        before = inventory(own)
        harness.check(coord, installation, own, group=group, expect="current", expect_held=True)
        assert inventory(own) == before
        head = coord.states[installation]["rows"][-1]
        assert harness.blocked(coord, group, installation, own, head, "neg-" + label) == "held"
        assert inventory(own) == before
    harness.count(group, "negative/recheck-blocks-writes")


def protected(harness, group):
    for order in ("a-first", "b-first"):
        tag = "arb-" + order
        arb = Arbiter(harness, tag)
        installation, site, row1, _ = arb.enroll(tag)
        site_a = harness.clone_site(site, tag + "-domain-a")
        site_b = harness.clone_site(site, tag + "-domain-b")
        view_a = clone_coord(harness, arb, tag + "-view-a", installation, site_a)
        view_b = clone_coord(harness, arb, tag + "-view-b", installation, site_b)
        harness.check(view_a, installation, site_a, group=group, expect="current", expect_held=False)
        harness.check(view_b, installation, site_b, group=group, expect="current", expect_held=False)
        specs = [
            dict(site=site_a, old=row1, new=record(installation, 2, tag + "-a", generation=1), label="a"),
            dict(site=site_b, old=row1, new=record(installation, 2, tag + "-b", generation=1), label="b"),
        ]
        if order == "b-first":
            specs.reverse()
        before_a, before_b = inventory(site_a), inventory(site_b)
        results = harness.run_workers(arb, group, specs)
        assert [item["decision"] for item in results] == ["appended", "conflict"], results
        assert inventory(site_a) == before_a and inventory(site_b) == before_b
        assert len(arb.states[installation]["rows"]) == 2
        assert arb.states[installation]["rows"][-1] == specs[0]["new"]
        assert arb.is_held(installation)
        arb_site = arb.states[installation]["active_site"]
        head = arb.states[installation]["rows"][-1]
        harness.check(arb, installation, arb_site, group=group, expect="current", expect_held=True)
        assert harness.blocked(arb, group, installation, arb_site, head, "protected-" + order) == "held"
        harness.count(group, "protected/single-successor-" + order)
    harness.count(group, "protected/no-node-seq-time-leader")

    arb = Arbiter(harness, "arb-prefix-fork")
    installation, site, _, _ = arb.enroll("arb-prefix-fork")
    commit(harness, arb, group, installation, "arb-prefix-fork-2")
    row3 = commit(harness, arb, group, installation, "arb-prefix-fork-3")
    arb_site = arb.states[installation]["active_site"]
    other = harness.clone_site(site, "arb-prefix-fork-other")
    alt = record(installation, 2, "arb-prefix-fork-alt", generation=1)
    for name in ("node", "independent", "client"):
        (other / name / "history/2").rename(other / ("saved-" + name + "-2"))
        append_file(other / name / "history/2", encode(alt))
    assert (other / "node/history/1").read_bytes() == (site / "node/history/1").read_bytes()
    assert (other / "node/history/3").read_bytes() == (site / "node/history/3").read_bytes()
    assert (other / "node/history/2").read_bytes() != (site / "node/history/2").read_bytes()
    before_arb, before_other = inventory(arb_site), inventory(other)
    result, = harness.run_workers(arb, group, [dict(
        site=other, old=row3,
        new=record(installation, 4, "arb-prefix-fork-4", generation=1))])
    assert result["decision"] == "conflict", result
    assert arb.is_held(installation)
    assert len(arb.states[installation]["rows"]) == 3
    assert arb.states[installation]["rows"][-1] == row3
    assert inventory(arb_site) == before_arb
    assert inventory(other) == before_other
    assert harness.blocked(arb, group, installation, arb_site, row3,
                           "prefix-fork") == "held"
    assert inventory(arb_site) == before_arb
    assert inventory(other) == before_other
    harness.check(arb, installation, arb_site, group=group,
                  expect="current", expect_held=True)
    assert inventory(arb_site) == before_arb
    harness.count(group, "protected/prefix-self-compare-conflict")


def partitions(harness, group):
    arb = Arbiter(harness, "part-one")
    installation, site, _, _ = arb.enroll("part-one")
    row2 = commit(harness, arb, group, installation, "part-one-2")
    arb_site = arb.states[installation]["active_site"]
    old_site = harness.clone_site(site, "part-one-old")
    old_view = clone_coord(harness, arb, "part-one-view", installation, old_site)
    before_arb, before_old = inventory(arb_site), inventory(old_site)
    offline, = harness.run_workers(arb, group, [
        dict(site=old_site, old=row2, offline=True,
             new=record(installation, 3, "part-one-offline", generation=1))])
    assert offline["decision"] == "offline" and offline["code"] == 76
    assert inventory(arb_site) == before_arb and inventory(old_site) == before_old
    old_view.isolate(installation, active=True)
    assert old_view.is_held(installation)
    assert harness.blocked(old_view, group, installation, old_site, row2,
                           "part-one-offline") == "held"
    assert inventory(arb_site) == before_arb and inventory(old_site) == before_old
    harness.count(group, "partition/single-offline-view-isolated")
    online = commit(harness, arb, group, installation, "part-one-online-3")
    assert not arb.is_held(installation)
    harness.check(arb, installation, arb_site, group=group,
                  expect="current", expect_held=False)
    before_reconnect = inventory(old_site)
    harness.check(old_view, installation, old_site, group=group,
                  expect="current", expect_held=True)
    assert inventory(old_site) == before_reconnect
    assert harness.blocked(old_view, group, installation, old_site, row2,
                           "part-one-reconnect") == "held"
    assert inventory(old_site) == before_reconnect
    harness.count(group, "partition/single-offline-reconnect-isolated")

    arb2 = Arbiter(harness, "part-both")
    installation2, site2, _, _ = arb2.enroll("part-both")
    row2b = commit(harness, arb2, group, installation2, "part-both-2")
    side_a = harness.clone_site(site2, "part-both-a")
    side_b = harness.clone_site(site2, "part-both-b")
    view_a = clone_coord(harness, arb2, "part-both-view-a", installation2, side_a)
    view_b = clone_coord(harness, arb2, "part-both-view-b", installation2, side_b)
    before_a, before_b = inventory(side_a), inventory(side_b)
    offs = harness.run_workers(arb2, group, [
        dict(site=side_a, old=row2b, offline=True,
             new=record(installation2, 3, "part-both-a", generation=1)),
        dict(site=side_b, old=row2b, offline=True,
             new=record(installation2, 3, "part-both-b", generation=1))])
    assert all(item["decision"] == "offline" and item["code"] == 76 for item in offs)
    assert inventory(side_a) == before_a and inventory(side_b) == before_b
    harness.count(group, "partition/both-unreachable-no-change")
    for view, side, before, label in ((view_a, side_a, before_a, "a"),
                                      (view_b, side_b, before_b, "b")):
        view.isolate(installation2, active=True)
        assert view.is_held(installation2)
        harness.check(view, installation2, side, group=group,
                      expect="current", expect_held=True)
        assert inventory(side) == before
        assert harness.blocked(view, group, installation2, side, row2b,
                               "part-both-" + label) == "held"
        assert inventory(side) == before
    assert len(arb2.states[installation2]["rows"]) == 2
    harness.count(group, "partition/both-offline-reconnect-isolated")

    arb_drop = Arbiter(harness, "part-dropped")
    installation_d, site_d, _, _ = arb_drop.enroll("part-dropped")
    row2_d = commit(harness, arb_drop, group, installation_d, "part-dropped-2")
    row3_d = record(installation_d, 3, "part-dropped-3", generation=1)
    dropped, = harness.run_workers(arb_drop, group, [dict(site=site_d, old=row2_d, new=row3_d)],
                                   deliver=False, reply_drop=True)
    assert dropped["decision"] == "appended" and dropped["code"] == 77
    arb_drop.isolate(installation_d, active=True)
    assert arb_drop.is_held(installation_d)
    assert not (site_d / "client/history/3").exists()
    assert (site_d / "node/history/3").is_file() and (site_d / "independent/history/3").is_file()
    before_drop = inventory(site_d)
    assert harness.blocked(arb_drop, group, installation_d, site_d, row3_d,
                           "part-dropped") == "held"
    assert inventory(site_d) == before_drop
    assert not (site_d / "client/history/3").exists()
    harness.check(arb_drop, installation_d, site_d, group=group,
                  expect="stale", expect_held=True)
    assert inventory(site_d) == before_drop
    assert not (site_d / "client/history/3").exists()
    harness.check(arb_drop, installation_d, site_d, group=group,
                  expect="stale", expect_held=True)
    assert inventory(site_d) == before_drop
    assert not (site_d / "client/history/3").exists()
    harness.count(group, "partition/dropped-reply-no-confirm")

    arb3 = Arbiter(harness, "part-lost")
    installation3, site3, _, _ = arb3.enroll("part-lost")
    row2c = commit(harness, arb3, group, installation3, "part-lost-2")
    copy_site = harness.clone_site(site3, "part-lost-copy")
    harness.check(arb3, installation3, copy_site, group=group, expect="current", expect_held=False)
    harness.check(arb3, installation3, site3, group=group, expect="current", expect_held=False)
    lost = Arbiter(harness, "part-lost-new")
    before_copy = inventory(copy_site)
    harness.check(lost, installation3, copy_site, group=group, expect="unknown", expect_held=False)
    assert inventory(copy_site) == before_copy
    assert harness.blocked(lost, group, installation3, copy_site, row2c, "lost-arb") == "no-evidence"
    assert inventory(copy_site) == before_copy
    harness.check(lost, installation3, site3, group=group, expect="unknown", expect_held=True)
    assert harness.blocked(lost, group, installation3, site3, row2c, "lost-arb-2") == "no-evidence"
    harness.count(group, "partition/arbiter-loss-refuses-copies")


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
    work = Path(tempfile.mkdtemp(prefix="partition-evidence-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    try:
        harness = Harness(work, end)
        negative(harness, "1-negative-fork")
        protected(harness, "2-protected-arbiter")
        partitions(harness, "3-partition-faults")
        for group in sorted(harness.groups):
            print(group, dict(sorted(harness.groups[group].items())), flush=True)
        print("Finished", harness.serial, "checks and",
              dict(sorted(harness.counts.items())), flush=True)
    finally:
        assert check_release() == original


if __name__ == "__main__":
    main()
