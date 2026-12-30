"""#7: compare restore observations, using only archived synthetic image digests.

The four profiles are assumptions about storage, not drivers. No network, key
operations, security devices, application launch, job API or writable ledger.
"""

from argparse import ArgumentParser
from collections import Counter
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


@dataclass(frozen=True)
class Profile:
    name: str
    outside_restore: bool
    needs_lan: bool = False
    needs_device: bool = False


# An old authentic record remains authentic with the same device key. Only the
# third profile assumes a protected (sequence, digest) register, not just a key.
PROFILES = (Profile("local", False), Profile("key-only", False, needs_device=True),
            Profile("hardware-head", True, needs_device=True), Profile("external-head", True, needs_lan=True))


@dataclass(frozen=True)
class Record:
    installation: str
    generation: int
    sequence: int
    digest: str
    held: bool = False


@dataclass(frozen=True)
class Restore:
    image: Record
    disk_copy: Record
    independent: Record
    lan: bool = True
    device: bool = True
    source_ok: bool = True
    identity_ok: bool = True
    pending: bool = False


def observe(profile, restored):
    # There is no "was restored" bit available to the decision. Public internet
    # access is never assumed; the external example is an independent LAN peer.
    head = restored.independent if profile.outside_restore else restored.disk_copy
    if (not restored.source_ok or not restored.identity_ok or (profile.needs_lan and not restored.lan)
            or (profile.needs_device and not restored.device)):
        head = None  # Never fall back to a cached reply or local copy.
    return dict(image=asdict(restored.image), head=asdict(head) if head else None,
                pending=restored.pending)


def classify(profile, observation):
    """Only 'match' is a positive comparison, never authority to issue work."""
    local, head = observation["image"], observation["head"]
    if local["held"]:
        return "held"
    if not head or head["installation"] != local["installation"] or not head["digest"]:
        return "unknown"
    if head["held"]:
        return "held"
    if local["sequence"] < head["sequence"] and local["generation"] <= head["generation"]:
        return "behind"
    if head != local:
        return "conflict"
    if observation["pending"]:
        return "pending"
    if not profile.outside_restore:
        return "local-match-only"
    return "match"


def matrix(old, latest):
    # Expected columns: local, device key only, independent hardware, independent LAN.
    same = ("local-match-only", "local-match-only", "match", "match")
    behind = ("local-match-only", "local-match-only", "behind", "behind")
    complete = Restore(latest, latest, latest)
    rollback = Restore(old, old, latest)
    yield "formerly-current", Restore(old, old, old), same
    yield "latest", complete, same
    yield "application-only", Restore(old, latest, latest), ("behind",) * 4
    yield "whole-machine", rollback, behind
    yield "disconnected-old", replace(rollback, lan=False), (*behind[:3], "unknown")
    yield "disconnected-latest", replace(complete, lan=False), (*same[:3], "unknown")
    yield "device-not-available", replace(rollback, device=False), (
        "local-match-only", "unknown", "unknown", "behind")
    yield "no-current-proof", replace(rollback, source_ok=False), ("unknown",) * 4
    yield "lost-identity", replace(complete, identity_ok=False), ("unknown",) * 4
    yield "other-installation", replace(complete, image=replace(latest, installation="other")), ("unknown",) * 4
    yield "same-number-other-data", replace(complete, image=replace(latest, digest=old.digest)), ("conflict",) * 4
    incomplete = replace(latest, digest="")
    yield "counter-without-digest", replace(complete, disk_copy=incomplete, independent=incomplete), ("unknown",) * 4
    yield "local-write-before-head", Restore(latest, old, old, pending=True), ("conflict",) * 4
    yield "head-write-before-reply", replace(complete, pending=True), ("pending",) * 4
    yield "prior-hold-survives", replace(complete, independent=replace(latest, held=True)), (
        "local-match-only", "local-match-only", "held", "held")
    yield "both-restored-no-proof", Restore(old, old, old, source_ok=False), ("unknown",) * 4
    yield "reconnected-with-local-hold", replace(complete, image=replace(latest, held=True)), ("held",) * 4
    # Deliberate counterexample. If even the assumed independent authority silently
    # certifies a rewound head, its view is identical to an earlier healthy state.
    yield "authority-also-rewound-and-trusted", Restore(old, old, old), same


def replay(evidence, root):
    from rollback_probe import measure

    assert evidence.parent == root / "var" and evidence.name.startswith("rollback-evidence-")
    assert evidence.resolve() == evidence
    image, witness = (Path((evidence / name).read_text().strip()) for name in ("fixture.path", "witness.path"))
    for p, prefix in ((image, "offline-protected-"), (witness, "offline-witness-")):
        assert p.parent == Path("/private/tmp") and p.name.startswith(prefix) and p.resolve() == p
    checks = [json.loads(p.read_bytes()) for p in sorted(evidence.glob("check-*.json"))]
    assert len(checks) == 48
    for case in ("cross", "shorter", "empty", "pending"):
        name = "case-" + case
        base = witness / name
        assert (base / "hold").read_bytes() == b"stop\n"
        before, after = [json.loads((base / str(i)).read_bytes()) for i in (1, 2)]
        earlier, later = after["history"]
        assert before == dict(case=name, history=[earlier]) and after["case"] == name and earlier != later
        assert measure(image / name) == (later if case == "cross" else earlier)
        events = [c["out"].strip() for c in checks if c["case"] == name]
        assert events[-2:] == ["stale", "held"]
        # Separate labels prevent any verdict here being reused for the held fixtures.
        def label(mark):
            return sha256(("simulation/" + name + "/" + mark).encode()).hexdigest()
        yield case, Record(case, 1, 1, label(earlier)), Record(case, 2 if case == "cross" else 1, 2, label(later))


def compare(work, case, old, latest, end):
    expected, batch = {}, {}
    for event, state, outcomes in matrix(old, latest):
        expected[event] = list(outcomes)
        batch[event] = [observe(profile, state) for profile in PROFILES]
    # Same observations with different ground truth cannot be separated by a local clock,
    # a fresh process, or an authenticity check on the same record.
    for i, profile in enumerate(PROFILES):
        good = batch["formerly-current"][i]
        assert (good == batch["whole-machine"][i]) == (not profile.outside_restore)
        assert good == batch["authority-also-rewound-and-trusted"][i]
    # Fresh processes receive only observations, never the event label, expectations,
    # historical file locations, live system state, or a previous verdict.
    encoded = json.dumps(list(batch.values())).encode()
    (work / (case + ".inputs")).write_bytes(encoded)
    for attempt in (1, 2):
        if time.monotonic() + 300 >= end:
            raise TimeoutError("reserve five minutes for verification and reporting")
        output = subprocess.check_output([sys.executable, "-IBS", Path(__file__).resolve(), "--observations"],
                                         input=encoded, cwd=work, env={"PATH": "/usr/bin:/bin"}, timeout=10)
        result = dict(zip(batch, json.loads(output), strict=True))
        (work / f"{case}.{attempt}.json").write_text(json.dumps(result, sort_keys=True))
        assert result == expected
    print(case, "x", len(result), "x", len(PROFILES), "cold comparison repeated", flush=True)
    return Counter(v for outcomes in result.values() for v in outcomes)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    remaining = args.deadline - time.time()
    if not __debug__ or not 300 < remaining <= 1800:
        parser.error("Use the original deadline with assertions enabled.")
    end = time.monotonic() + remaining
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from offline_baseline import CURRENT
    from offline_recovery import ROOT, check_release, selected
    assert selected == CURRENT and ROOT == Path.cwd()
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="progress-options-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    original = check_release()
    try:
        totals = Counter()
        for case, old, latest in replay(args.evidence.absolute(), ROOT):
            totals.update(compare(work, case, old, latest, end))
        print("Per pass (including assumptions and negative controls):", totals, flush=True)
    finally:
        assert check_release() == original


if __name__ == "__main__":
    if sys.argv[1:] == ["--observations"]:
        print(json.dumps([[classify(p, v) for p, v in zip(PROFILES, row, strict=True)]
                          for row in json.load(sys.stdin)]))
    else:
        main()
