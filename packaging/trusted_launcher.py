"""Trusted bootstrap library. The only approved diagnostic is a version query."""

import os
import subprocess
import sys

from install_target import Order, RELEASE
from internal_install import ENV, PROGRAM_DIR
from protected_fs import require
from system_install import check_accepted, locked


def _check_bootstrap():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "interpreter")
    require(all(os.environ.get(k) == v for k, v in ENV.items())
            and os.environ.keys() - ENV.keys() <= {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"},
            "unexpected launcher environment")


def launch_version(system, order, pin):
    """The supervisor supplies both trusted inputs. Never take launch options from a client."""
    _check_bootstrap()
    require(type(order) is Order and type(pin) is str and len(pin) == 64, "missing credentials")
    with system.parents("launcher", order) as parents, locked(
            system, parents, order, reader=True) as intent:
        check_accepted(system, parents, intent, pin)
        program = system.root / PROGRAM_DIR
        try:
            result = subprocess.run([program / RELEASE.executable, "--version"], cwd=program,
                                    input=b"", capture_output=True, env=dict(ENV),
                                    umask=0o077, close_fds=True, timeout=10, check=True)
        finally:
            with system.parents("launcher", order) as current, locked(
                    system, current, order, reader=True) as latest:
                require(latest == intent, "installation changed")
                check_accepted(system, current, latest, pin)
        require(not result.stderr and result.stdout == f"superloop {RELEASE.version}\n".encode(),
                "unexpected version response")
        return RELEASE.version
