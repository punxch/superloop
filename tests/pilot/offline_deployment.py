"""#7 pre-deployment snapshot. Read-only, no service, identity or installer mutations."""

from argparse import ArgumentParser
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from offline_baseline import CURRENT
from offline_recovery import ROOT, check_release, package, selected
from protected_runtime import source_binding
from authority_preflight import Review
from deployment_preflight import Observation, check_payload
from internal_install import ReleasePins
from history_v2 import Refused as ReleaseRefused
from protected_fs import Refused, require


def check(end, *, authority=False):
    source = source_binding(ROOT)
    original = check_release()
    try:
        review = Review.read() if authority else None
        first = review.targets if review else Observation.read()
        disk, parents = first.targets
        require(disk.device != source[1] and disk.uuid != source[0], "runtime on source volume")
        require(time.monotonic() + 360 < end, "insufficient time to finish checks")
        pins = ReleasePins(CURRENT.version, CURRENT.bundle, CURRENT.manifest)
        require(pins.executable == package.BIN, "program path differs from release")
        payload = check_payload(ROOT / pins.executable, pins)
        if review:
            payload["authority"] = review.report(Review.read())
        else:
            first.check(Observation.read())
        require(time.monotonic() + 300 < end, "insufficient reporting time")
        return dict(version=CURRENT.version, parent_chains=sorted(parents),
                    local_names=first.names, admin_group=80 in os.getgroups(), **payload)
    finally:
        require(source_binding(ROOT) == source and check_release() == original,
                "release or default installation changed")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", type=int, required=True)
    parser.add_argument("--authority", action="store_true",
                        help="Include local account and management checks before provisioning")
    args = parser.parse_args()
    remaining = args.deadline - time.time()
    if (not __debug__ or not 420 < remaining <= 1800 or ROOT != Path.cwd() or selected != CURRENT
            or sys.platform != "darwin" or sys.version_info[:2] != (3, 14)
            or not os.getuid() or os.getuid() != os.geteuid()):
        parser.error("Require original deadline, +4.3, Python 3.14 and unprivileged macOS.")
    report = dict(installation="blocked", registration="blocked", dispatch="blocked")
    try:
        report.update(check(time.monotonic() + remaining, authority=args.authority))
    except (OSError, subprocess.SubprocessError, Refused, ReleaseRefused, KeyError, ValueError) as error:
        report.update(preflight="incomplete", reason=str(error) if isinstance(error, Refused)
                      else type(error).__name__)
        print(json.dumps(report, sort_keys=True))
        return 1
    report.update(preflight="checked")
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
