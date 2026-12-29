use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File, TryLockError};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command as Process, Stdio};
use superloop_core::{Command, Effect, Fact, Input, Kind, Mode, Phase, State, decide};

const WRITER: &str = r#"
import fcntl, hashlib, json, os, sys
from pathlib import Path
fault = sys.argv[1]
lease = json.loads(Path("lease.json").read_bytes())
epoch = lease["epoch"]
copy = Path(f"copy-{epoch}")
copy.write_bytes(f"draft-{epoch}".encode())
if fault == "lingering":
    held = copy.open("ab")
    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
def emit(kind, seq, payload):
    print(json.dumps(dict(type=kind, seq=seq, payload=payload, pid=os.getpid(),
        epoch=epoch, call=lease["call"], operation=lease["operation"],
        job="job", step="s1", attempt=1)), flush=True)
def progress(seq):
    emit("progress", seq, hashlib.sha256(copy.read_bytes()).hexdigest())
progress(1)
if fault == "seed":
    sys.exit(0)
if sys.stdin.readline() != "continue\n":
    sys.exit(1)
if fault == "valid":
    copy.write_bytes(b"revision")
    progress(2)
elif fault == "duplicate":
    progress(1)
elif fault == "tamper":
    emit("progress", 1, hashlib.sha256(b"other").hexdigest())
elif fault == "gap":
    emit("finish", 3, "success")
elif fault == "old_finish":
    emit("finish", 2, "success")
elif fault == "old_write":
    for path in (copy, Path("copy-2")):
        try:
            path.write_bytes(b"stale")
        except PermissionError:
            continue
        raise RuntimeError("retired process wrote to " + str(path))
    emit("write", 2, "denied-both")
elif fault == "lingering":
    held.write(b"-late")
    held.close()
"#;

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Event {
    #[serde(rename = "type")]
    kind: Kind,
    seq: u64,
    epoch: u64,
    call: String,
    operation: String,
    job: String,
    step: String,
    attempt: u64,
    pid: u32,
    payload: String,
}

fn read_event(stream: &mut impl BufRead, pid: u32, lease: &Lease) -> Result<Event> {
    let mut line = String::new();
    stream.take(4096).read_line(&mut line)?;
    ensure!(line.ends_with('\n'), "事件不完整或过长");
    let event: Event = serde_json::from_str(&line)?;
    ensure!(
        event.pid == pid
            && event.epoch == lease.epoch
            && event.call == lease.call
            && event.operation == lease.operation
            && event.job == "job"
            && event.step == "s1"
            && event.attempt == 1,
        "事件与登记的进程或调用不符"
    );
    Ok(event)
}

fn writer(dir: &Path, fault: &str) -> Process {
    let mut command = Process::new("/opt/homebrew/bin/python3.14");
    command
        .env_clear()
        .current_dir(dir)
        .args(["-IBS", "-c", WRITER, fault])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    command
}

#[derive(Clone, Serialize, Deserialize)]
struct Lease {
    epoch: u64,
    call: String,
    operation: String,
    expires: u64,
}

fn lease(dir: &Path, epoch: u64, expires: u64) -> Result<Lease> {
    let record = Lease {
        epoch,
        call: format!("c{epoch}"),
        operation: format!("op{epoch}"),
        expires,
    };
    fs::write(dir.join("next.json"), serde_json::to_vec(&record)?)?;
    fs::rename(dir.join("next.json"), dir.join("lease.json"))?;
    Ok(serde_json::from_slice(&fs::read(dir.join("lease.json"))?)?)
}

fn digest(path: &Path) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(fs::read(path)?)))
}

fn observe(dir: &Path, state: &State, event: &Event, tick: u64) -> Result<Input> {
    let mut command = Command::new(event.kind);
    command.epoch = Some(event.epoch);
    command.call = Some(event.call.clone());
    command.operation = Some(event.operation.clone());
    command.seq = Some(event.seq);
    let mut facts = Vec::new();
    if event.epoch < state.epoch {
        facts.push(Fact::EpochRetired);
    } else if event.seq <= state.seq {
        let original: Event =
            serde_json::from_slice(&fs::read(dir.join(format!("c2.{}.json", event.seq)))?)?;
        facts.push(if *event == original {
            Fact::PayloadMatches
        } else {
            Fact::PayloadChanged
        });
    } else if event.seq > state.seq + 1 {
        facts.push(Fact::Gap(state.seq + 1));
    } else if event.kind == Kind::Progress {
        ensure!(
            event.payload == digest(&dir.join("copy-2"))?,
            "证据与副本不符"
        );
        let previous = dir.join(format!("c2.{}.json", state.seq));
        if state.seq > 0
            && serde_json::from_slice::<Event>(&fs::read(previous)?)?.payload == event.payload
        {
            facts.push(Fact::SameDigest);
        } else {
            facts.push(Fact::NewHostEvidence);
        }
    }
    if event.kind == Kind::Finish && event.payload == "success" {
        facts.push(if event.epoch < state.epoch {
            Fact::SuccessTextOnly
        } else {
            Fact::Finished
        });
    }
    Ok(Input {
        command,
        facts,
        tick,
    })
}

pub(super) fn run(dir: &Path, id: &str) -> Result<Value> {
    let (epoch, expires) = match id {
        "R02.old_write" | "R02.old_finish" => (1, 2),
        "R02.lingering" => (2, 2),
        "R02.valid" | "R02.duplicate" | "R02.tamper" | "R02.gap" => (2, 9),
        _ => bail!("未知消息场景"),
    };
    let source = lease(dir, epoch, expires)?;
    let mut child = writer(dir, &id[4..]).spawn()?;
    let mut pipe = BufReader::new(child.stdout.take().unwrap());
    let mut gate = child.stdin.take().unwrap();
    let result = (|| -> Result<Value> {
        let ready = read_event(&mut pipe, child.id(), &source)?;
        ensure!(ready.payload == digest(&dir.join(format!("copy-{epoch}")))?);
        fs::write(
            dir.join("registration.json"),
            serde_json::to_vec(&json!({
                "source":source, "ready":ready
            }))?,
        )?;
        let copy = dir.join("copy-2");
        let (active, first) = if epoch == 1 {
            fs::set_permissions(dir.join("copy-1"), fs::Permissions::from_mode(0o400))?;
            File::open(dir.join("copy-1"))?.try_lock()?;
            let active = lease(dir, 2, 9)?;
            let seed = writer(dir, "seed").spawn()?;
            let pid = seed.id();
            let output = seed.wait_with_output()?;
            ensure!(output.status.success());
            fs::set_permissions(&copy, fs::Permissions::from_mode(0o400))?;
            let first = read_event(&mut output.stdout.as_slice(), pid, &active)?;
            (active, first)
        } else {
            (source.clone(), ready.clone())
        };
        let initial = State {
            phase: Phase::Running,
            mode: Some(Mode::B),
            held: 1,
            grant_used: true,
            reservations: [(first.call.clone(), 1)].into(),
            epoch: active.epoch,
            operation: Some(first.operation.clone()),
            call: Some(first.call.clone()),
            ..Default::default()
        };
        let first_input = observe(dir, &initial, &first, 1)?;
        let accepted = decide(initial, &first_input);
        ensure!(accepted.effects == [Effect::Progress]);
        fs::write(dir.join("c2.1.json"), serde_json::to_vec(&first)?)?;
        fs::write(
            dir.join("checkpoint.json"),
            serde_json::to_vec(&accepted.state)?,
        )?;
        let mut state: State = serde_json::from_slice(&fs::read(dir.join("checkpoint.json"))?)?;
        let before = fs::read_to_string(&copy)?;
        let lock = File::open(&copy)?;
        let tick = 2;
        let (event, input) = if tick >= active.expires {
            ensure!(
                matches!(lock.try_lock(), Err(TryLockError::WouldBlock))
                    && child.try_wait()?.is_none()
            );
            state.writer_unknown = true;
            state.mode = None;
            state.phase = Phase::Recovering;
            let mut command = Command::new(Kind::Claim);
            command.epoch = Some(state.epoch);
            (
                None,
                Input {
                    command,
                    facts: vec![Fact::LeaseExpired, Fact::PreviousWriterNotExcluded],
                    tick,
                },
            )
        } else {
            gate.write_all(b"continue\n")?;
            let event = read_event(&mut pipe, child.id(), &source)?;
            let input = observe(dir, &state, &event, tick)?;
            (Some(event), input)
        };
        let decision = decide(state.clone(), &input);
        let (action, record) = match decision.effects.as_slice() {
            [Effect::Progress] => ("c2.2.json", json!(event)),
            [Effect::Isolate] => ("quarantine.json", json!(event)),
            [Effect::Archive] => ("archive.json", json!(event)),
            [Effect::DenyWrite] => ("denied.json", json!(event)),
            [Effect::RequestGap] => (
                "pending.json",
                json!({"event":event,"request":state.seq + 1}),
            ),
            [Effect::Acknowledge] => ("ack.json", json!(event)),
            [Effect::FreezeSlot, Effect::Reconcile] => (
                "freeze.json",
                json!({"holder":child.id(),"facts":input.facts}),
            ),
            _ => bail!("未批准的消息动作"),
        };
        File::create_new(dir.join(action))?.write_all(&serde_json::to_vec(&record)?)?;
        fs::write(dir.join("decision.json"), serde_json::to_vec(&decision)?)?;
        if event.is_none() {
            ensure!(
                decision.state.frozen && matches!(lock.try_lock(), Err(TryLockError::WouldBlock))
            );
            gate.write_all(b"continue\n")?;
        }
        Ok(json!({"id":id,"decision":decision,"evidence":{
            "source":source, "active":active, "ready":ready, "first":first,
            "before":before, "state":state, "input":input, "event":event, "action":action
        }}))
    })();
    drop(gate);
    let status = child.wait()?;
    let mut row = result?;
    ensure!(
        status.success() && pipe.fill_buf()?.is_empty(),
        "消息进程退出异常或有多余输出"
    );
    let copy = dir.join("copy-2");
    File::open(&copy)?.try_lock()?;
    row["evidence"]["after"] = json!(fs::read_to_string(copy)?);
    if epoch == 1 {
        row["evidence"]["retired"] = json!(fs::read_to_string(dir.join("copy-1"))?);
    }
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_and_lease_fences() -> Result<()> {
        for (fault, effects) in [
            ("valid", json!(["Progress"])),
            ("duplicate", json!(["Acknowledge"])),
            ("tamper", json!(["Isolate"])),
            ("gap", json!(["RequestGap"])),
            ("old_finish", json!(["Archive"])),
            ("old_write", json!(["DenyWrite"])),
            ("lingering", json!(["FreezeSlot", "Reconcile"])),
        ] {
            let dir = tempfile::tempdir()?;
            let row = run(dir.path(), &format!("R02.{fault}"))?;
            let decision = &row["decision"];
            assert_eq!(decision["effects"], effects, "{fault}");
            assert_eq!(
                decision["state"]["seq"],
                if fault == "valid" { 2 } else { 1 }
            );
            assert_eq!(decision["state"]["success"], false);
            assert_eq!(decision["state"]["accepted"], 0);
            let expected = match fault {
                "valid" => "revision",
                "lingering" => "draft-2-late",
                _ => "draft-2",
            };
            assert_eq!(fs::read_to_string(dir.path().join("copy-2"))?, expected);
        }
        Ok(())
    }
}
