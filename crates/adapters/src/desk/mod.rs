mod pilot;
use crate::trial::activity::Recorder;
mod store;
use anyhow::{Context, Result, ensure};
pub(crate) use pilot::{pilot_card, serve_pilot};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
pub(crate) use store::Store;
use superloop_app::desk::{Book, Proof, Ready};
use superloop_contracts::desk::{Request, identifier};
use superloop_core::{Phase, Verdict};
const RUNS: &str = "var/phase3-24c";
const DESK: &str = "desk/phase324d";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64
}
fn hash(p: impl AsRef<Path>) -> Result<String> {
    let p = p.as_ref();
    ensure!(p.symlink_metadata()?.is_file() && p.metadata()?.nlink() == 1);
    Ok(format!("{:x}", Sha256::digest(fs::read(p)?)))
}
#[cfg(test)]
fn intact_in(p: &Proof, runs: &Path) -> bool {
    intact_for(p, runs, false)
}
fn intact_for(p: &Proof, runs: &Path, project: bool) -> bool {
    let root = runs.join(&p.run);
    [
        (
            if project {
                "sealed/tree.json"
            } else {
                "sealed/units.py"
            },
            &p.candidate,
        ),
        ("diff.patch", &p.diff),
        ("vault/contract.json", &p.contract),
        ("evidence.json", &p.evidence),
    ]
    .iter()
    .all(|(file, sha)| hash(root.join(file)).as_ref().ok() == Some(*sha))
}
pub(crate) fn ready(book: &Book) -> Ready {
    let a = [
        "/usr/bin/git",
        "/opt/homebrew/bin/codex",
        "/opt/homebrew/bin/python3.14",
        "/usr/bin/sandbox-exec",
        "extensions/phase3-24d/codex_actor.py",
        "extensions/phase3-24d/verifier.py",
        "extensions/phase3-24c/grant.py",
    ]
    .iter()
    .all(|f| Path::new(f).is_file());
    let b = a
        && [
            "/opt/homebrew/bin/node",
            "/opt/homebrew/bin/codebuddy",
            crate::trial::B_SERVICE,
            "extensions/phase3-24c/buddy.py",
            "extensions/phase3-24c/delegate.py",
            "extensions/phase3-24c/relay.mjs",
            "releases/0.3.4/vendor/rack/bin/agent-rack.js",
        ]
        .iter()
        .chain(crate::trial::B_PILOT_TOOLS)
        .all(|f| Path::new(f).is_file());
    Ready {
        a,
        b,
        corrupt: book
            .jobs
            .iter()
            .filter(|(_, j)| {
                !j.proofs
                    .iter()
                    .chain(&j.inherited)
                    .all(|p| intact_for(p, Path::new(RUNS), j.order.text.starts_with("project/")))
            })
            .map(|(id, _)| id.clone())
            .collect(),
    }
}
fn publish(store: &Store, dir: &Path, open: bool) -> Result<()> {
    let card = store.view(open)?;
    let archive = dir.join("cards").join(format!("{:04}.md", store.book.seq));
    File::create_new(archive)?.write_all(card.as_bytes())?;
    let mut t = tempfile::NamedTempFile::new_in(DESK)?;
    t.write_all(card.as_bytes())?;
    t.as_file().sync_all()?;
    t.persist(Path::new(DESK).join("QUEUE.md"))?;
    Ok(())
}
fn valid_file(p: &Path) -> Result<Vec<u8>> {
    let mut f = File::options()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(p)?;
    let info = f.metadata()?;
    ensure!(info.is_file() && info.nlink() == 1 && info.len() <= 16384 && info.len() > 0);
    let mut bytes = vec![];
    Read::by_ref(&mut f).take(16385).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == info.len());
    Ok(bytes)
}
// A reject event is public by file name only. Never persist parser messages,
// untrusted identifiers or fragments of the input as its reason.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum FileRejection {
    Format,
    Window,
    Protocol,
    Policy,
}

fn classify(
    parsed: serde_json::Result<Request>,
    window: &str,
    restricted: bool,
) -> Result<Request, FileRejection> {
    match parsed {
        Err(_) => Err(FileRejection::Format),
        Ok(r) if r.window != window => Err(FileRejection::Window),
        Ok(r) if !r.valid(window) => Err(FileRejection::Protocol),
        Ok(r) if restricted && !pilot::allowed(&r) => Err(FileRejection::Policy),
        Ok(r) => Ok(r),
    }
}

fn rejection(file: &str, reason: FileRejection, raw: &[u8]) -> Value {
    json!({"file":file,"reason":reason,"sha256":format!("{:x}",Sha256::digest(raw))})
}

// Only the bytes that produced a pilot rejection can be handed over.
// Legacy notices remain readable but cannot attest to a file retrospectively.
pub(crate) fn rejected_file(dir: &Path, window: &str, event: &Value) -> Result<Vec<u8>> {
    let name = field(event, "file")?;
    ensure!(name.strip_suffix(".txt").is_some_and(identifier));
    let path = dir.join(name);
    ensure!(path.canonicalize()? == path, "拒绝文件路径异常");
    let bytes = valid_file(&path)?;
    let Err(reason) = classify(serde_json::from_slice(&bytes), window, true) else {
        anyhow::bail!("拒绝文件可被受理");
    };
    ensure!(
        *event == rejection(name, reason, &bytes),
        "拒绝文件与事件不符"
    );
    Ok(bytes)
}

#[derive(Default)]
struct Inbox {
    seen: HashSet<String>,
    pending: HashMap<String, (Instant, Vec<u8>)>,
    pilot: Option<pilot::Pilot>,
    recovery: Option<crate::trial::restart::Recovery>,
}
impl Inbox {
    fn ready(&self, book: &Book) -> Ready {
        let mut tools = ready(book);
        if self.pilot.is_some() {
            tools.b &= crate::pilot::buddy_ready();
        }
        tools
    }

    fn scan(
        &mut self,
        store: &mut Store,
        path: &Path,
        dir: &Path,
        publish_card: impl Fn(&Store) -> Result<()>,
    ) -> Result<()> {
        let mut files = fs::read_dir(path)?.collect::<std::io::Result<Vec<_>>>()?;
        files.sort_by_key(|f| {
            (
                f.metadata().ok().and_then(|m| m.modified().ok()),
                f.file_name(),
            )
        });
        self.pending.retain(|name, _| path.join(name).is_file());
        for f in files {
            let Some(file) = f.file_name().to_str().map(String::from) else {
                continue;
            };
            if self.seen.contains(&file) || !file.strip_suffix(".txt").is_some_and(identifier) {
                continue;
            }
            if !f.file_type()?.is_file() {
                continue;
            }
            let Ok(raw) = valid_file(&f.path()) else {
                continue;
            };
            let previous = self
                .pending
                .entry(file.clone())
                .or_insert_with(|| (Instant::now(), raw.clone()));
            if previous.1 != raw {
                *previous = (Instant::now(), raw);
                continue;
            }
            if previous.0.elapsed() < Duration::from_millis(320) {
                continue;
            }
            if let Some(pilot) = &self.pilot
                && !pilot.accepting(dir, &store.window)?
            {
                break;
            }
            let parsed = serde_json::from_slice::<Request>(&raw);
            if parsed.as_ref().is_err_and(|e| e.is_eof())
                && previous.0.elapsed() < Duration::from_secs(5)
            {
                continue;
            }
            let request = match classify(parsed, &store.window, self.pilot.is_some()) {
                Ok(r) => r,
                Err(reason) => {
                    let detail = if self.pilot.is_some() {
                        rejection(&file, reason, &raw)
                    } else {
                        json!({"file": file, "reason":reason})
                    };
                    store.commit("reject", detail, store.book.clone())?;
                    self.pending.remove(&file);
                    self.seen.insert(file);
                    publish_card(store)?;
                    continue;
                }
            };
            let id = request.request_id.clone();
            let tools = self.ready(&store.book);
            // Same flock as the scoped adapter's final check + spawn. Do not
            // hold it across the model call or across task-card publication.
            let gate = if store
                .book
                .active
                .as_ref()
                .is_some_and(|f| f.mode == superloop_core::Mode::B)
            {
                let gate = File::open(RUNS)?;
                gate.lock()?;
                Some(gate)
            } else {
                None
            };
            let reply = store.accept(&file, request, &tools)?;
            if gate.is_some() {
                publish_cancel(&store.book, Path::new(RUNS))?;
            }
            drop(gate);
            self.seen.insert(file.clone());
            self.pending.remove(&file);
            let archive = dir.join("requests").join(&file);
            if self.pilot.is_some() {
                pilot::archive(&archive, &raw)?;
            } else {
                File::create_new(archive)?.write_all(&raw)?;
            }
            eprintln!("{} {id} {reply}", store.book.seq);
            publish_card(store)?;
        }
        Ok(())
    }
}
fn publish_cancel(book: &Book, runs: &Path) -> Result<()> {
    if let Some(f) = &book.active
        && book.jobs[&f.job].state.cancelled
    {
        let vault = runs.join(&f.run).join("vault");
        let marker = if vault.is_dir() {
            vault.join("cancel")
        } else if f.mode == superloop_core::Mode::B {
            // Cancellation may beat even the creation of the attempt.
            runs.join(format!(".cancel-{}", f.run))
        } else {
            return Ok(());
        };
        if !marker.try_exists()? {
            File::create_new(marker)?.sync_all()?;
        }
    }
    Ok(())
}

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().with_context(|| format!("缺少 {k}"))
}
pub(crate) fn finish_in(book: &mut Book, v: &Value, runs: &Path) -> Result<()> {
    let f = book.active.as_ref().context("没有运行步骤")?;
    let run = field(v, "run")?;
    ensure!(run == f.run);
    let root = runs.join(run);
    let tokens = v["tokens"].as_u64().context("未知计量")?;
    let status = field(v, "status")?;
    if book.jobs[&f.job].state.cancelled {
        ensure!(matches!(status, "pass" | "cancelled" | "retry"));
        return book.recovered(run, true, tokens);
    }
    ensure!(matches!(status, "pass" | "retry"));
    let proof = Proof {
        run: run.into(),
        contract: field(v, "contract")?.into(),
        candidate: field(v, "candidate")?.into(),
        diff: field(v, "diff")?.into(),
        evidence: hash(root.join("evidence.json"))?,
    };
    ensure!(
        intact_for(
            &proof,
            runs,
            book.jobs[&f.job].order.text.starts_with("project/")
        ),
        "封存摘要不一致"
    );
    let checks = v["checks"]
        .as_array()
        .context("缺少必检")?
        .iter()
        .map(|c| {
            Ok((
                field(c, "id")?.to_owned(),
                match field(c, "status")? {
                    "PASS" => Verdict::Pass,
                    "FAIL" => Verdict::Fail,
                    _ => anyhow::bail!("检查未完成"),
                },
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    book.finish(proof, checks, tokens, status == "retry")
}
struct Worker {
    handle: thread::JoinHandle<Result<Value>>,
    events: mpsc::Receiver<Value>,
}

impl Worker {
    fn start(run: impl FnOnce(mpsc::Sender<Value>) -> Result<Value> + Send + 'static) -> Self {
        let (tx, events) = mpsc::channel();
        let handle = thread::spawn(move || {
            // Keep a sender through the entire attempt, even if a component
            // drops its progress channel early. A panic also closes the stream.
            let result = run(tx.clone());
            drop(tx);
            result
        });
        Self { handle, events }
    }
}

fn drive(store: &mut Store, dir: &Path, mut inbox: Inbox) -> Result<()> {
    let pilot = inbox.pilot;
    let volume;
    let (inbox_path, mut roots) = if pilot.is_some() {
        (dir.join("inbox"), vec![dir, Path::new(RUNS)])
    } else {
        volume = crate::pilot::volume_root()?;
        let path = Path::new(DESK).join(&store.window);
        fs::create_dir(&path)?;
        (
            path,
            vec![
                volume.as_path(),
                Path::new("."),
                Path::new(DESK),
                dir,
                Path::new(RUNS),
            ],
        )
    };
    roots.push(&inbox_path);
    let watch = roots
        .into_iter()
        .map(|p| -> Result<_> {
            let m = p.symlink_metadata()?;
            ensure!(m.is_dir() && m.dev() == dir.metadata()?.dev());
            Ok((p.to_owned(), m.dev(), m.ino()))
        })
        .collect::<Result<Vec<_>>>()?;
    if pilot.is_none() {
        ensure!(watch[0].1 != Path::new("/Volumes").metadata()?.dev());
    }
    let mut activity: Option<Recorder> = None;
    let publish_card = |s: &Store, open, trace: Option<&Recorder>| match pilot {
        Some(_) => pilot::publish(s, dir, open, trace),
        None => publish(s, dir, open),
    };
    let mut reverify = matches!(
        inbox.recovery,
        Some(crate::trial::restart::Recovery::Verifying { .. })
    );
    let mut worker: Option<Worker> = None;
    let mut pending: Option<Result<Value, mpsc::RecvTimeoutError>> = None;
    let start = Instant::now();
    let parent = rustix::process::getppid();
    let mut guard_lost = false;
    if pilot.is_some() {
        crate::pilot::check_runtime(dir, &store.window)?;
    }
    let mut failure = None;
    let mut closing = pilot.is_some() && dir.join("STOP").try_exists()?;
    publish_card(store, !closing, activity.as_ref())?;
    eprintln!(
        "OPEN {} pid={} {}",
        store.window,
        std::process::id(),
        dir.display()
    );
    loop {
        for (p, dev, ino) in &watch {
            let m = p.symlink_metadata()?;
            ensure!(
                m.is_dir() && m.dev() == *dev && m.ino() == *ino,
                "运行区身份改变"
            );
        }
        if pilot.is_some() {
            if !guard_lost && parent != rustix::process::getppid() {
                guard_lost = true;
                failure.get_or_insert_with(|| anyhow::anyhow!("守护进程已退出"));
                if let Some(f) = &store.book.active
                    && f.mode == superloop_core::Mode::B
                {
                    let gate = File::open(RUNS)?;
                    gate.lock()?;
                    // Revoke the running attempt without fabricating a user
                    // control request. Drain its channel before isolation.
                    let mut revoked = store.book.clone();
                    revoked
                        .jobs
                        .get_mut(&f.job)
                        .context("缺少在途任务")?
                        .state
                        .cancelled = true;
                    publish_cancel(&revoked, Path::new(RUNS))?;
                }
            }
            if !closing && (failure.is_some() || dir.join("STOP").try_exists()?) {
                closing = true;
                publish_card(store, false, activity.as_ref())?;
            }
        } else {
            closing = dir.join("STOP").exists() || start.elapsed() > Duration::from_secs(2700);
        }
        if !closing
            && !store.book.frozen
            && let Err(error) = inbox.scan(store, &inbox_path, dir, |s| {
                publish_card(s, true, activity.as_ref())
            })
        {
            if pilot.is_none() || worker.is_none() {
                return Err(error);
            }
            failure = Some(error);
            closing = true;
            publish_card(store, false, activity.as_ref())?;
        }
        publish_cancel(&store.book, Path::new(RUNS))?;
        // Scan controls first, even when a completion woke the supervisor.
        let event = pending.take();
        let done = matches!(event, Some(Err(mpsc::RecvTimeoutError::Disconnected)));
        if let Some(Ok(event)) = event {
            let mut next = store.book.clone();
            let phase = serde_json::from_value(event["phase"].clone())?;
            let refs = if phase == Phase::Verifying {
                Some((field(&event, "contract")?, field(&event, "candidate")?))
            } else {
                None
            };
            if std::mem::take(&mut reverify) {
                pilot::register_reverification(&mut next, &event)?;
            } else {
                next.progress(field(&event, "run")?, phase, refs)?;
            }
            if pilot.is_some() && phase == Phase::Verifying {
                let f = next.active.as_ref().context("缺少执行步骤")?;
                let job = next.jobs.get_mut(&f.job).context("任务不存在")?;
                if !job.state.cancelled
                    && let Some(alias) = job.order.text.strip_prefix("project/")
                {
                    job.state.required_checks = crate::projects::pilot::spec(alias, f.mode)?.1;
                }
            }
            eprintln!("{} {:?}", field(&event, "run")?, phase);
            store.commit("progress", event, next)?;
            publish_card(store, !closing, activity.as_ref())?;
        }
        if done {
            let mut next = store.book.clone();
            let result = worker
                .take()
                .unwrap()
                .handle
                .join()
                .map_err(|_| anyhow::anyhow!("执行线程异常"))
                .and_then(|r| r)
                .and_then(|v| {
                    if pilot.is_some()
                        && next
                            .active
                            .as_ref()
                            .is_some_and(|f| f.mode == superloop_core::Mode::B)
                    {
                        ensure!(
                            parent == rustix::process::getppid(),
                            "守护进程已退出，拒收迟到结果"
                        );
                    }
                    finish_in(&mut next, &v, Path::new(RUNS))?;
                    Ok(v)
                });
            let detail = match result {
                Ok(v) => v,
                Err(error) => {
                    next = store.book.clone();
                    next.isolate("执行异常，隔离待复核");
                    let mut detail = json!({"status":"error","reason":error.to_string()});
                    if let Some(c) = error.downcast_ref::<crate::projects::pilot::FailedComponent>()
                    {
                        detail["reason"] = json!(format!("{error:#}"));
                        detail["component"] = json!({"batch":c.batch,"step":c.step});
                        if c.step > 1 {
                            detail["component"]["completed"] = c.completed.clone();
                        }
                    }
                    detail
                }
            };
            next.parents(&inbox.ready(&next));
            eprintln!("finish {detail}");
            if let Some(a) = &activity {
                a.finish();
            }
            store.commit("finish", detail, next)?;
            publish_card(store, !closing, activity.as_ref())?;
        }
        if worker.is_none() {
            if closing || store.book.frozen {
                break;
            }
            let resuming = store.book.active.is_some();
            if (resuming && inbox.pending.is_empty()) || (!resuming && !store.book.ready.is_empty())
            {
                if let Some(pilot) = pilot
                    && !pilot.accepting(dir, &store.window)?
                {
                    break;
                }
                let flight = if resuming {
                    ensure!(pilot.is_some(), "仅受守护窗口可恢复委派");
                    store.book.active.clone()
                } else {
                    let mut next = store.book.clone();
                    let tools = inbox.ready(&store.book);
                    let flight = next.claim(&store.window, &tools);
                    next.parents(&tools);
                    store.commit("claim", serde_json::to_value(&flight)?, next)?;
                    flight
                };
                activity = flight
                    .as_ref()
                    .filter(|_| pilot.is_some())
                    .map(|f| Recorder::new(&f.run));
                publish_card(store, true, activity.as_ref())?;
                if let Some(f) = flight {
                    let spec = json!({"job":f.job,"step":f.step,"attempt":f.attempt,"mode":f.mode,"run":f.run,"limit":f.spec.limit,"delay":f.spec.delay,"challenge":f.spec.challenge,"text":store.book.jobs[&f.job].order.text});
                    eprintln!("start {}", f.run);
                    let observer = activity.clone();
                    let recovery = inbox.recovery.take();
                    ensure!(resuming == recovery.is_some(), "恢复资格与执行位不符");
                    worker = Some(Worker::start(move |tx| {
                        if let Some(recovery) = recovery {
                            return crate::trial::restart::resume(recovery, spec, tx, observer);
                        }
                        if pilot.is_some()
                            && let Some(alias) = spec["text"]
                                .as_str()
                                .and_then(|s| s.strip_prefix("project/"))
                        {
                            crate::projects::pilot::execute(alias, &f.run, f.mode, tx, observer)
                        } else {
                            crate::trial::run_observed(spec, tx, observer)
                        }
                    }));
                }
            }
        }
        // Refresh only the disposable public projection, without adding book events
        // or keeping a worker sender alive after the single attempt exits.
        if let Some(a) = &activity
            && a.dirty()
        {
            pilot::publish_monitor(store, dir, !closing && !store.book.frozen, Some(a));
        }
        // Only filesystem controls need a timer. Progress and the last sender
        // dropping wake us immediately, in order, on this attempt's own channel.
        let interval = Duration::from_millis(120);
        if let Some(w) = &worker {
            pending = Some(w.events.recv_timeout(interval));
        } else {
            thread::sleep(interval);
        }
    }
    failure.map_or(Ok(()), Err)
}

pub fn serve() -> Result<()> {
    let base = PathBuf::from("var/phase3-24d");
    for p in [&base, Path::new(RUNS), Path::new(DESK)] {
        fs::create_dir_all(p)?;
        ensure!(p.canonicalize()? == std::env::current_dir()?.join(p));
    }
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(Path::new(RUNS).join("slot"))?;
    lock.try_lock().context("单执行位已占用")?;
    let dir = tempfile::Builder::new()
        .prefix("D")
        .rand_bytes(10)
        .tempdir_in(base)?
        .keep();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    for name in ["cards", "requests"] {
        fs::create_dir(dir.join(name))?;
    }
    let mut store = Store::open(
        &dir.join("queue.sqlite3"),
        dir.file_name().unwrap().to_str().unwrap().into(),
    )?;
    let outcome = drive(&mut store, &dir, Inbox::default());
    store.commit(
        "close",
        json!({"clean":outcome.is_ok()}),
        store.book.clone(),
    )?;
    publish(&store, &dir, false)?;
    outcome?;
    ensure!(!store.book.frozen, "执行位已隔离");
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
mod scoped_tests;
#[cfg(test)]
mod tests;
