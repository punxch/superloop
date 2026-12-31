"""#7 first-install and trusted-launch acceptance in disposable, unprivileged fixtures."""

from argparse import ArgumentParser
from dataclasses import replace
import fcntl
import json
from multiprocessing import get_context
import os
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from offline_internal_install import POLICY, PINS, ProbeHarness, refused
from offline_baseline import CURRENT
from offline_recovery import ROOT, check_release, selected
from protected_runtime import source_binding
from internal_install import PROGRAM_DIR, STATE_DIR, STATE_NAMES
from install_fixture import CLIENT, Fixture, IDS, INSTALLER, SERVICE, management_paths
from authority_preflight import MODES
from install_target import JOB, Order, RELEASE
from protected_fs import Refused
import system_install as tx


class Trial(ProbeHarness):
    worker_name = "install_fixture.py"
    modules = ProbeHarness.modules + ("deployment_preflight.py", "install_target.py",
                                      "system_install.py", "trusted_launcher.py", "authority_preflight.py")

    def plan(self, label):
        machine = Fixture.fresh(self.fresh(label))
        order = machine.plan()
        self.save(label + ".order", json.dumps(vars(order)))
        return machine, order

    def ready(self, label):
        machine, order = self.plan(label)
        pin = tx.install(machine, order, self.blob)
        self.save(label + ".pin", pin)
        return machine, order, pin

    def launch(self, machine, order, pin, reason=None, *, actor=SERVICE, extra=None):
        self.probes += 1
        result = self.run(machine.root, [sys.executable, "-IBS", self.worker, "launch"],
                          machine.request(order, pin, actor), extra)
        if reason is None:
            assert result == (0, CURRENT.version.encode()), result
            self.launches += 1
        else:
            assert result == (2, reason.encode()), (result, reason)
            print("Stopped before execution:", reason, flush=True)

    def normal(self):
        machine, order, pin = self.ready("normal")
        self.launch(machine, order, pin)
        # A different bootstrap process gets the original supervisor's saved credentials.
        saved = Order(**json.loads((self.work / "normal.order").read_bytes()))
        self.launch(machine, saved, (self.work / "normal.pin").read_text().strip())
        refused(lambda: tx.install(machine, order, self.blob))
        refused(lambda: tx.withdraw(machine, order))
        self.launch(machine, order, None, "missing credentials")
        self.launch(machine, order, "0" * 64, "untrusted installation")
        other, foreign_order, foreign_pin = self.ready("foreign")
        self.launch(machine, foreign_order, foreign_pin, "order mismatch")
        self.launch(machine, order, foreign_pin, "untrusted installation")
        self.launch(machine, replace(order, nonce="0" * 32), pin, "installation evidence mismatch")
        self.launch(machine, order, pin, "launcher identity", actor=CLIENT)
        self.launch(machine, order, pin, "launcher identity", actor=INSTALLER)
        self.launch(machine, order, pin, "launcher identity", actor=(*SERVICE[:4], [80]))
        self.launch(machine, order, pin, "unexpected launcher environment", extra={"EXTRA": "1"})
        self.launch(other, foreign_order, foreign_pin)
        print("Cold launch, release binding and identity checks passed.", flush=True)

    def check_tree(self, root, policy, role, denials, *options):
        self.probes += 1
        command = [sys.executable, "-IBS", self.worker, role, *options]
        code, output = self.run(root, command, policy=policy)
        assert code == 0, (role, code, output)
        rows = json.loads(output)
        expected = ["main", "helper", "child"] if role == "main" else [role]
        assert [r["role"] for r in rows] == expected
        for index, row in enumerate(rows):
            assert row["group"] == rows[0]["pid"]
            assert row["parent"] == (rows[index - 1]["pid"] if index else os.getpid())
            assert row["denied"] == denials

    def management(self):
        root = Fixture.fresh(self.fresh("authority")).root
        directories, files = management_paths(root)
        for path in directories.values():
            path.mkdir()
        for kind, path in files.items():
            with path.open("xb") as stream:
                stream.write(b"offline only\n")
            path.chmod(MODES[kind][1])
        for slot, path in directories.items():
            path.chmod(MODES[slot + "_directory"][1])

        def snapshot():
            return [(p.stat().st_ino, p.stat().st_mode, sorted(os.listdir(p)) if p.is_dir()
                     else p.read_bytes()) for p in (*directories.values(), *files.values())]

        before = snapshot()
        self.check_tree(root, POLICY, "control", 0, "authority")
        for role, denials in (("service", 18), ("main", 21)):
            hidden = [p for key, p in directories.items() if role == "main" or key != "launcher"]
            rules = " ".join(f"(subpath {json.dumps(str(path))})" for path in hidden)
            policy = POLICY + "\n(deny file-read* " + rules + ")"
            self.check_tree(root, policy, role, denials, "authority")
        assert before == snapshot()
        print("Authority samples unchanged. Service 18 denials, desktop 3 x 21.", flush=True)

    def permissions(self):
        machine, order, pin = self.ready("permissions")
        root = machine.root
        state = root / STATE_DIR
        service = POLICY + "\n(allow file-write* " + " ".join(
            f"(subpath {json.dumps(str(state / name))})" for name in STATE_NAMES) + ")"
        desktop = POLICY + "\n(deny file-read* " + " ".join(
            f"(subpath {json.dumps(str(root / name))})" for name in ("Library", "private")) + ")"
        self.check_tree(root, service, "service", 10)
        self.check_tree(root, desktop, "main", 25)
        self.launch(machine, order, pin, "private state in use")
        for name in STATE_NAMES:
            assert (state / name / "probe").read_bytes() == b"offline"
        print("Service 3 private writes, 10 denials. Desktop tree 3 x 25 denials.", flush=True)

    def drift(self):
        for case in ("group", "owner", "mode", "program", "config", "receipt", "alias",
                     "link", "parent", "missing", "job"):
            machine, order, pin = self.ready(case)
            program = machine.root / PROGRAM_DIR
            state = machine.root / STATE_DIR
            config = program / "boot.json"
            receipt = program.parent / tx.ACCEPTED
            reason = "incorrect ownership or mode"
            if case == "group":
                machine.owners[config.stat().st_ino] = (0, 8002)
            elif case == "owner":
                machine.owners[(state / "ledger").stat().st_ino] = (0, IDS.group)
            elif case == "mode":
                program.chmod(0o750)
            elif case == "program":
                path = program / RELEASE.executable
                path.chmod(0o700)
                with path.open("ab") as f:
                    f.write(b"x")
                path.chmod(0o550)
                reason = "installation evidence mismatch"
            elif case == "config":
                config.chmod(0o600)
                config.write_bytes(b"{}")
                config.chmod(0o440)
                reason = "installation evidence mismatch"
            elif case == "receipt":
                receipt.rename(machine.root / "original")
                receipt.write_bytes((machine.root / "original").read_bytes())
                receipt.chmod(0o440)
                machine.owners[receipt.stat().st_ino] = (0, IDS.group)
                reason = "untrusted installation"
            elif case == "alias":
                os.link(config, machine.root / "alias")
                reason = "file type or alias"
            elif case == "link":
                state.chmod(0o750)
                (state / "queue").rename(machine.root / "old")
                (state / "queue").symlink_to("ledger")
                state.chmod(0o550)
                reason = "unsafe directory"
            elif case == "parent":
                program.parent.chmod(0o775)
                reason = "unprotected parent"
            elif case == "missing":
                receipt.rename(machine.root / "original")
                refused(lambda: tx.withdraw(machine, order))
                assert program.is_dir() and state.is_dir()
                reason = "missing file"
            elif case == "job":
                (machine.root / JOB.relative_to("/")).write_bytes(b"occupied")
                reason = "service job present"
            self.launch(machine, order, pin, reason)

    def preconditions(self):
        machine, order = self.plan("blocked")
        program, state = machine.root / PROGRAM_DIR, machine.root / STATE_DIR
        refused(lambda: tx.install(machine, order, self.blob + b"x"))
        with patch.object(machine, "uuid", bytes(16)):
            refused(lambda: tx.install(machine, order, self.blob))
        for actor in (CLIENT, SERVICE):
            with patch.object(machine, "actor", actor):
                refused(lambda: tx.install(machine, order, self.blob))
        state.symlink_to(machine.root / "absent")
        refused(lambda: tx.install(machine, order, self.blob))
        assert state.is_symlink() and not program.exists()
        assert not os.listdir(program.parent)
        print("Bad source, wrong volume, client, service and occupied target blocked.", flush=True)

    def exclusive(self):
        machine, order = self.plan("exclusive")
        program, state = machine.root / PROGRAM_DIR, machine.root / STATE_DIR
        move = tx._move
        foreign = []

        def collision(fd, src, dst):
            if src == tx.STAGED and program.exists():
                state.mkdir()
                foreign.append(state.stat().st_ino)
            move(fd, src, dst)

        with patch.object(tx, "_move", collision):
            try:
                tx.install(machine, order, self.blob)
            except Refused as error:
                assert isinstance(error.__context__, FileExistsError)
            else:
                raise AssertionError("overwrote foreign directory")
        assert foreign == [state.stat().st_ino] and not os.listdir(state)
        assert program.is_dir() and (state.parent / tx.STAGED).is_dir()
        assert not (program.parent / tx.ACCEPTED).exists()
        print("Exclusive rename preserved a racing, empty destination.", flush=True)

    def concurrent(self):
        machine, first = self.plan("race")
        orders = (first, machine.plan())
        self.save("race-second.order", json.dumps(vars(orders[1])))
        context = get_context("fork")

        def attempt(channel, order):
            channel.send("ready")
            assert channel.poll(10) and channel.recv() == "go"
            try:
                pin = tx.install(machine, order, self.blob)
            except (FileExistsError, Refused) as error:
                assert isinstance(error, FileExistsError) or str(error) == "occupied installation"
                channel.send(None)
            else:
                channel.send((pin, machine.owners))
            channel.close()

        workers = []
        try:
            for order in orders:
                parent, child = context.Pipe()
                proc = context.Process(target=attempt, args=(child, order))
                proc.start()
                child.close()
                workers.append((proc, parent))
            for _, channel in workers:
                assert channel.poll(10) and channel.recv() == "ready"
            for _, channel in workers:
                channel.send("go")
            winners = []
            for order, (_, channel) in zip(orders, workers, strict=True):
                assert channel.poll(10)
                if result := channel.recv():
                    winners.append((order, *result))
        finally:
            for proc, channel in workers:
                channel.close()
                proc.join(10)
        assert all(proc.exitcode == 0 for proc, _ in workers)
        (winner, pin, owners), = winners
        self.save("race.pin", pin)
        machine = Fixture(machine.stage, owners, INSTALLER)
        self.launch(machine, winner, pin)
        print("Two installer processes, one committed installation.", flush=True)

    def uncertain(self):
        machine, order = self.plan("no-handoff")
        program, state = machine.root / PROGRAM_DIR, machine.root / STATE_DIR
        move = tx._move

        def stop(fd, src, dst):
            move(fd, src, dst)
            if dst == tx.ACCEPTED:
                raise InterruptedError("handoff lost")

        with patch.object(tx, "_move", stop):
            refused(lambda: tx.install(machine, order, self.blob))
        assert (program.parent / tx.ACCEPTED).is_file()
        assert not (program.parent / tx.PREPARED).exists()
        refused(lambda: tx.withdraw(machine, order))
        refused(lambda: tx.install(machine, order, self.blob))
        self.launch(machine, order, None, "missing credentials")
        assert program.is_dir() and state.is_dir()
        print("Lost handoff preserved both trees and blocked re-enrollment.", flush=True)

    def failures(self):
        for step in ("staging", "prepared", "program", "state", "commit"):
            machine, order = self.plan("failed-" + step)
            program, state = machine.root / PROGRAM_DIR, machine.root / STATE_DIR
            write, move = tx._file, tx._move

            def fail_write(fd_system, fd, name, *args):
                if name == {"staging": "boot.json", "prepared": tx.PREPARED}.get(step):
                    raise InterruptedError(step)
                write(fd_system, fd, name, *args)

            moves = []

            def fail_move(fd, src, dst):
                if step == "commit" and dst == tx.ACCEPTED:
                    raise InterruptedError(step)
                move(fd, src, dst)
                moves.append(dst)
                if (step, len(moves)) in (("program", 1), ("state", 2)):
                    raise InterruptedError(step)

            with patch.object(tx, "_file", fail_write), patch.object(tx, "_move", fail_move):
                try:
                    tx.install(machine, order, self.blob)
                except InterruptedError as exc:
                    assert str(exc) == step
                else:
                    raise AssertionError("fault not reached")
            assert not program.exists() and not state.exists()
            assert (program.parent / tx.INTENT).is_file()
            assert not (program.parent / tx.ACCEPTED).exists()
            if step in ("staging", "prepared"):
                refused(lambda: tx.withdraw(machine, order))
                assert not moves
            else:
                tx.withdraw(machine, order)
                for target in (program, state):
                    assert (target.parent / tx.STAGED).is_dir()
            refused(lambda: tx.install(machine, order, self.blob))
            print("Inert after failure:", step, flush=True)

    def interrupted(self, label):
        machine, order = self.plan(label)
        context = get_context("fork")
        parent, child = context.Pipe(duplex=False)
        move = tx._move

        def crash(fd, src, dst):
            if dst == tx.ACCEPTED:
                child.send(machine.owners)
                os._exit(74)
            move(fd, src, dst)

        with patch.object(tx, "_move", crash):
            worker = context.Process(target=tx.install, args=(machine, order, self.blob))
            worker.start()
        child.close()
        try:
            assert parent.poll(10)
            owners = parent.recv()
        finally:
            parent.close()
            worker.join(10)
        assert worker.exitcode == 74
        return Fixture(machine.stage, owners, INSTALLER), order

    def recover(self):
        machine, order = self.interrupted("resume")
        program, state = machine.root / PROGRAM_DIR, machine.root / STATE_DIR
        self.launch(machine, order, "0" * 64, "ambiguous commit")
        refused(lambda: tx.withdraw(machine, replace(order, nonce="0" * 32)))
        with (program.parent / tx.INTENT).open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            refused(lambda: tx.withdraw(machine, order))
        assert program.is_dir() and state.is_dir()
        move = tx._move

        def stop(fd, src, dst):
            move(fd, src, dst)
            raise InterruptedError("withdraw")

        with patch.object(tx, "_move", stop):
            refused(lambda: tx.withdraw(machine, order))
        assert program.is_dir() and not state.exists()
        tx.withdraw(machine, order)
        tx.withdraw(machine, order)
        assert not program.exists() and not state.exists()
        assert (program.parent / tx.STAGED / RELEASE.executable).is_file()
        assert set(os.listdir(state.parent / tx.STAGED)) == set(STATE_NAMES)
        print("Installer death, interrupted withdrawal, resume and replay passed.", flush=True)

    def hold(self):
        for case in ("private-data", "occupied", "tamper", "missing-proof"):
            machine, order = self.interrupted("hold-" + case)
            program, state = machine.root / PROGRAM_DIR, machine.root / STATE_DIR
            if case == "private-data":
                sample = state / "ledger" / "existing"
                sample.write_bytes(b"existing")
            elif case == "occupied":
                sample = program.parent / tx.STAGED
                sample.mkdir()
            elif case == "tamper":
                sample = program / "boot.json"
                sample.chmod(0o600)
                sample.write_bytes(b"drift")
                sample.chmod(0o440)
            else:
                sample = machine.root / "saved"
                (program.parent / tx.PREPARED).rename(sample)
            before = [path.stat() for path in (program, state, sample)]
            refused(lambda: tx.withdraw(machine, order))
            assert before == [path.stat() for path in (program, state, sample)]
            print("Preserved both sides:", case, flush=True)

    def run_all(self, *, authority=False):
        assert PINS == RELEASE
        if authority:
            self.management()
        self.normal()
        self.permissions()
        self.drift()
        self.preconditions()
        self.failures()
        self.exclusive()
        self.concurrent()
        self.uncertain()
        self.recover()
        self.hold()
        print("Sandbox groups:", self.probes, "version checks:", self.launches, flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--deadline", required=True, type=int)
    parser.add_argument("--authority", action="store_true",
                        help="Include synthetic management and credential access probes")
    args = parser.parse_args()
    remaining = args.deadline - time.time()
    if (not __debug__ or not 360 < remaining <= 1800 or selected != CURRENT or ROOT != Path.cwd()
            or sys.version_info[:2] != (3, 14) or sys.platform != "darwin"
            or os.getuid() != os.geteuid() or not os.getuid()):
        parser.error("Use original deadline, pinned +4.3, unprivileged macOS and Python 3.14.")
    end = time.monotonic() + remaining
    os.umask(0o077)
    source, original = source_binding(ROOT), check_release()
    work = Path(tempfile.mkdtemp(prefix="system-install-evidence-", dir=ROOT / "var"))
    print("Local evidence:", work.name, flush=True)
    try:
        Trial(work, end, source).run_all(authority=args.authority)
    finally:
        assert source_binding(ROOT) == source and check_release() == original


if __name__ == "__main__":
    main()
