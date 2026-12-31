pub(crate) mod activity;
pub(crate) mod delivery;
mod host;
#[cfg(all(test, target_os = "macos"))]
pub(crate) use host::offline;
pub(crate) mod restart;
mod step;
use anyhow::{Context, Result, ensure};
use host::{PY, git, now};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    path::{Path, PathBuf},
};
pub(crate) use step::run_observed;
pub use step::run_step;
use superloop_app::trial::{complete_report, transition, verification};
use superloop_contracts::trial::{Binding, Report};
use superloop_core::{Command, Effect, Fact, Input, Kind, Mode, Phase, State, decide};

pub(crate) use host::reconcile::reconcile;
const B_EDITOR: &str = "extensions/pilot/editor.py";
const B_SCOPE: &str = "extensions/pilot/scope_actor.py";
const B_DISPATCH: &str = "extensions/pilot/scoped/dispatch.py";
const B_ENQUEUE: &str = "extensions/pilot/scoped/enqueue.mjs";
const B_BRIDGE: &str = "extensions/pilot/scoped/bridge.mjs";
pub(crate) const B_SERVICE: &str = "releases/0.3.4/vendor/bridge/mcp-server/dist/src/service.js";
pub(crate) const B_PILOT_TOOLS: &[&str] = &[
    "extensions/pilot/delegate.py",
    "extensions/pilot/author.py",
    B_SCOPE,
    B_EDITOR,
    B_DISPATCH,
    B_ENQUEUE,
    B_BRIDGE,
];
const A_DIRECT: &str = "extensions/pilot/direct.py";

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn hash(path: impl AsRef<Path>) -> Result<String> {
    Ok(digest(&fs::read(path)?))
}
fn check_tool(path: &Path, expected: &str, actual: String) -> Result<()> {
    ensure!(
        actual == expected,
        "工具在运行中发生变化 {}",
        path.display()
    );
    Ok(())
}
fn check_tool_files(tools: &BTreeMap<PathBuf, String>, codebuddy: &Path) -> Result<()> {
    let Some(expected) = tools.get(codebuddy).filter(|_| tools.len() > 1) else {
        for (path, expected) in tools {
            check_tool(path, expected, hash(path)?)?;
        }
        return Ok(());
    };
    std::thread::scope(|scope| {
        let worker = std::thread::Builder::new().spawn_scoped(scope, || {
            let mut sha = Sha256::new();
            std::io::copy(&mut File::open(codebuddy)?, &mut sha)?;
            check_tool(codebuddy, expected, format!("{:x}", sha.finalize()))
        })?;
        let mut failure = None;
        for (path, expected) in tools {
            if path == codebuddy {
                continue;
            }
            if let Err(err) = hash(path).and_then(|actual| check_tool(path, expected, actual)) {
                failure = Some((path, err));
                break;
            }
        }
        let buddy = worker
            .join()
            .map_err(|_| anyhow::anyhow!("CodeBuddy 校验线程异常"))?;
        match failure {
            None => buddy,
            Some((path, err)) if path.as_path() < codebuddy => Err(err),
            Some((_, err)) => buddy.and(Err(err)),
        }
    })
}
fn readonly(path: &Path) -> Result<()> {
    Ok(fs::set_permissions(
        path,
        fs::Permissions::from_mode(0o400),
    )?)
}
fn create(path: &Path, v: &Value) -> Result<()> {
    use std::io::Write;
    let mut f = File::create_new(path)?;
    f.write_all(&serde_json::to_vec_pretty(v)?)?;
    f.sync_all()?;
    readonly(path)
}
fn json_file(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

struct Lab {
    root: PathBuf,
    path: PathBuf,
    db: Connection,
    state: State,
    job: String,
    calls: u64,
    revision: u64,
    threads: BTreeSet<String>,
    tools: BTreeMap<PathBuf, String>,
    contract: Value,
    step: Option<step::Step>,
    // Exclusive lease on vault/owner.lock while this supervisor runs a role.
    lease: Option<std::fs::File>,
}

impl Lab {
    fn ids(&self) -> (String, String) {
        let n = self.calls + 1;
        (
            format!("{}-op-{n}", self.job),
            format!("{}-call-{n}", self.job),
        )
    }
    fn observe(&self, event: Value) -> Result<()> {
        self.db.execute(
            "INSERT INTO observations(data) VALUES(?1)",
            [event.to_string()],
        )?;
        Ok(())
    }
    fn check_tools(&self) -> Result<()> {
        check_tool_files(&self.tools, Path::new("/opt/homebrew/bin/codebuddy"))
    }
    fn apply(&mut self, command: Command, facts: Vec<Fact>, expected: Effect) -> Result<()> {
        let input = Input {
            command,
            facts,
            tick: self.revision + 1,
        };
        let d = transition(&self.state, &input)?;
        ensure!(d.effects.contains(&expected), "{} {}", d.card, d.reason);
        let tx = self.db.transaction()?;
        let record = json!({"input":input,"decision":d});
        ensure!(
            tx.execute(
                "INSERT INTO events SELECT ?1,?2 WHERE (SELECT count(*) FROM events)=?3",
                params![
                    i64::try_from(input.tick)?,
                    record.to_string(),
                    i64::try_from(self.revision)?
                ]
            )? == 1
        );
        if d.state.success {
            ensure!(expected == Effect::Finish && d.state.accepted == 1);
            tx.execute(
                "INSERT INTO proof VALUES(1,?1,?2,?3)",
                params![
                    d.state.candidate,
                    d.state.contract,
                    i64::try_from(d.state.verification)?
                ],
            )?;
            tx.execute("INSERT INTO trial_receipt VALUES(1,?1)", [&self.job])?;
        }
        tx.commit()?;
        self.state = d.state;
        self.revision += 1;
        if matches!(expected, Effect::PrepareAuthor | Effect::Seal) {
            self.notify()?;
        }
        Ok(())
    }
    fn archive(&self) -> Result<()> {
        let rows = |q: &str| -> Result<Vec<Value>> {
            let mut stmt = self.db.prepare(q)?;
            let values = stmt.query_map([], |row| row.get::<_, String>(0))?;
            values.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
        };
        let mut evidence = json!({"schema":1,"job":self.job,"contract":self.contract,"state":self.state,
        "observations":rows("SELECT data FROM observations ORDER BY rowid")?,
        "events":rows("SELECT data FROM events ORDER BY revision")?,
        "proofs":rows("SELECT json_object('candidate',candidate,'contract',contract,'verification',verification) FROM proof")?,
        "trial_receipts":rows("SELECT json_quote(job) FROM trial_receipt")?,
        "unsettled":rows("SELECT json_quote(call) FROM calls WHERE actual IS NULL OR exit IS NULL")?});
        if let Some(history) = delivery::archive(&self.db)? {
            evidence["completion_delivery"] = history;
        }
        create(&self.path.join("evidence.json"), &evidence)
    }
    fn quarantine(&self) -> Result<()> {
        let vault = self.path.join("vault");
        if vault.join("permit.json").is_file() && !vault.join("revoked").exists() {
            match File::create_new(vault.join("cancel")) {
                Ok(file) => file.sync_all()?,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e.into()),
            }
        }
        if let Some(record) = delivery::inspect(&self.db)?
            && matches!(
                record.snapshot.state,
                delivery::State::Pending | delivery::State::Claimed | delivery::State::Delivered
            )
        {
            delivery::stop(
                &self.db,
                &record.binding,
                record.owner,
                delivery::Reason::Uncertain,
            )?;
            if let Some(activity) = self.step.as_ref().and_then(|s| s.activity.as_ref()) {
                activity.delivery(delivery::snapshot(&self.db)?.context("缺少投递")?);
            }
        }
        self.observe(
            json!({"quarantined":true,"last_committed_phase":self.state.phase,
            "grant_spent":vault.join("used").is_file(),"retry":false}),
        )
    }
    fn setup(root: PathBuf, path: PathBuf, step: Option<step::Step>) -> Result<Self> {
        fs::create_dir(path.join("vault"))?;
        let db = Connection::open(path.join("vault/supervisor.sqlite3"))?;
        db.execute_batch("PRAGMA synchronous=FULL;
      CREATE TABLE events(revision INTEGER PRIMARY KEY,data TEXT NOT NULL);
      CREATE TABLE observations(data TEXT NOT NULL);
      CREATE TABLE calls(operation TEXT PRIMARY KEY,call TEXT UNIQUE,role TEXT,reserved INTEGER,start INTEGER,actual INTEGER,exit INTEGER,end INTEGER);
      CREATE TABLE proof(slot INTEGER PRIMARY KEY CHECK(slot=1),candidate TEXT,contract TEXT,verification INTEGER);
      CREATE TABLE trial_receipt(slot INTEGER PRIMARY KEY CHECK(slot=1),job TEXT);")?;
        let job = path.file_name().unwrap().to_str().unwrap().to_owned();
        Ok(Lab {
            root,
            path,
            db,
            state: State::default(),
            job,
            calls: 0,
            revision: 0,
            threads: BTreeSet::new(),
            tools: BTreeMap::new(),
            contract: Value::Null,
            step,
            lease: None,
        })
    }
    fn prepare(&mut self) -> Result<()> {
        let repo = self.path.join("repo");
        fs::create_dir(&repo)?;
        for f in ["units.py", "check.py"] {
            fs::copy(
                self.root.join("tests/phase3-24c/project").join(f),
                repo.join(f),
            )?;
        }
        for tool in [
            PY,
            "/usr/bin/git",
            "/usr/bin/sandbox-exec",
            "/opt/homebrew/bin/codex",
            "extensions/phase3-24c/codex_actor.py",
            "extensions/phase3-24c/grant.py",
            "extensions/phase3-24c/verifier.py",
        ] {
            self.register(tool)?;
        }
        if let Some(step) = &self.step {
            step.prepare(self)?;
            for tool in ["variant", "codex_actor", "verifier"] {
                self.register(&format!("extensions/phase3-24d/{tool}.py"))?;
            }
            self.register(A_DIRECT)?;
            self.register("extensions/pilot/direct_writer.py")?;
        }
        Ok(())
    }
    fn register(&mut self, tool: &str) -> Result<()> {
        let p = self.root.join(tool);
        let sha = hash(&p).with_context(|| format!("缺少 {tool}"))?;
        self.observe(json!({"tool":tool,"resolved":fs::canonicalize(&p)?.strip_prefix(&self.root).unwrap_or(&fs::canonicalize(&p)?),"sha256":sha}))?;
        self.tools.insert(p, sha);
        Ok(())
    }
    fn preflight(&mut self) -> Result<()> {
        self.prepare()?;
        let fixed = self.call("verifier", "freeze", Value::Null)?;
        let path = self.path.join("vault/contract.json");
        readonly(&path)?;
        let mut spec = json_file(&path)?;
        ensure!(
            hash(&path)? == fixed["contract_ref"]
                && fixed["required"] == spec["required"]
                && spec["environment_ref"] == fixed["environment_ref"]
        );
        spec["contract_ref"] = fixed["contract_ref"].clone();
        spec.as_object_mut().unwrap().remove("private");
        self.contract = spec;
        let repo = self.path.join("repo");
        git(&repo, &["init", "-q"])?;
        git(&repo, &["add", "--", "units.py", "check.py"])?;
        git(&repo, &["commit", "-qm", "Synthetic baseline"])?;
        let grant = self.call("grant", "probe", Value::Null)?;
        for key in ["baseline_ref", "public_ref", "contract_ref"] {
            ensure!(grant[key] == self.contract[key]);
        }
        for key in [
            "target_writable",
            "check_write_denied",
            "contract_read_denied",
            "queue_denied",
            "sibling_denied",
            "creation_denied",
            "writer_closed",
        ] {
            ensure!(grant[key] == true, "授权探测失败 {key}");
        }
        let actor = self.call("codex_actor", "probe", Value::Null)?;
        ensure!(
            actor["role"] == "probe"
                && [
                    "public_read",
                    "git_diff",
                    "units_write_denied",
                    "check_write_denied",
                    "contract_read_denied",
                    "queue_read_denied",
                    "auth_read_denied",
                    "create_denied"
                ]
                .iter()
                .all(|k| actor[k] == true),
            "只读权限预检失败"
        );
        Ok(())
    }
}

pub fn qualify(choice: &str) -> Result<()> {
    ensure!(
        matches!(choice, "preflight" | "A" | "B"),
        "只允许登记的单次试验"
    );
    let root = std::env::current_dir()?.canonicalize()?;
    let parent = root.join("var/phase3-24c");
    fs::create_dir_all(&parent)?;
    ensure!(parent.canonicalize()? == parent, "运行目录不能是链接");
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(parent.join("slot"))?;
    lock.try_lock().context("试验执行位已占用")?;
    let path = tempfile::Builder::new()
        .prefix(&format!("{choice}-"))
        .tempdir_in(&parent)?
        .keep();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    eprintln!("run {}", path.display());
    let mut lab = Lab::setup(root, path, None)?;
    let result = lab.preflight().and_then(|_| {
        if choice == "preflight" {
            Ok(())
        } else {
            lab.produce(if choice == "A" { Mode::A } else { Mode::B })?;
            lab.verify()
        }
    });
    if result.is_err() {
        lab.quarantine()?;
    }
    lab.archive()?;
    result?;
    println!(
        "{} {} {}",
        lab.job,
        choice,
        if choice == "preflight" {
            "权限检查通过"
        } else {
            "单次试验通过"
        }
    );
    Ok(())
}

mod acceptance;
mod author;
mod delegation;
impl Lab {
    fn compare(
        &self,
        id: &str,
        state: &State,
        command: Command,
        facts: Vec<Fact>,
        expected: Effect,
    ) -> Result<()> {
        if self.step.is_some() {
            return Ok(());
        }
        let input = Input {
            command,
            facts,
            tick: self.revision,
        };
        let d = decide(state.clone(), &input);
        ensure!(
            d.effects.contains(&expected) && !d.state.success,
            "对照试验 {id} {}",
            d.reason
        );
        self.observe(json!({"comparison":id,"input":input,"card":d.card,"reason":d.reason,"effects":d.effects,"dispatch":false}))
    }
    fn produce(&mut self, mode: Mode) -> Result<()> {
        self.start(mode)?;
        match mode {
            Mode::A => self.direct(),
            Mode::B => self.delegated(),
        }
    }
    fn start(&mut self, mode: Mode) -> Result<()> {
        use Fact::*;
        let mut submit = Command::new(Kind::Submit);
        submit.request = Some(self.job.clone());
        submit.mode = Some(mode);
        self.apply(submit, vec![Valid], Effect::Enqueue)?;
        let mut freeze = Command::new(Kind::Freeze);
        freeze.plan = vec![mode];
        freeze.contract = Some(self.contract["contract_ref"].as_str().unwrap().into());
        self.compare(
            "V02.empty",
            &self.state,
            freeze.clone(),
            vec![],
            Effect::Reject,
        )?;
        freeze.required = serde_json::from_value(self.contract["required"].clone())?;
        self.apply(freeze, vec![], Effect::PreserveEvidence)?;
        let mut cmd = Command::new(Kind::Start);
        cmd.mode = Some(mode);
        if mode == Mode::B {
            return self.delegation_tools(cmd);
        }
        self.compare(
            "D01.query",
            &self.state,
            Command::new(Kind::Query),
            vec![],
            Effect::ReadOnly,
        )?;
        self.compare(
            "D01.direct",
            &self.state,
            cmd.clone(),
            vec![AReady],
            Effect::PrepareAuthor,
        )?;
        self.apply(cmd, vec![AReady], Effect::PrepareAuthor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_checks_reread_both_files_after_changes_and_removal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let buddy = dir.path().join("codebuddy");
        let codex = dir.path().join("codex");
        let original = vec![1; 1024 * 1024 + 1];
        let mut changed = original.clone();
        *changed.last_mut().unwrap() = 2;
        let mut tools = BTreeMap::new();
        for path in [&buddy, &codex] {
            fs::write(path, &original)?;
            tools.insert(path.clone(), digest(&original));
            check_tool_files(&tools, &buddy)?;
        }
        for path in [&buddy, &codex] {
            fs::write(path, &changed)?;
            let error = check_tool_files(&tools, &buddy).unwrap_err();
            assert!(error.to_string().contains(path.to_str().unwrap()));
            fs::remove_file(path)?;
            let error = check_tool_files(&tools, &buddy).unwrap_err();
            assert_eq!(
                error.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::NotFound
            );
            fs::write(path, &original)?;
            check_tool_files(&tools, &buddy)?;
        }
        Ok(())
    }

    #[test]
    fn tool_checks_report_the_first_changed_path_in_registry_order() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let buddy = dir.path().join("codebuddy");
        let mut tools = BTreeMap::new();
        for name in ["codex", "codebuddy", "bridge"] {
            let path = dir.path().join(name);
            fs::write(&path, "changed")?;
            tools.insert(path.clone(), digest(b"original"));
            let error = check_tool_files(&tools, &buddy).unwrap_err();
            assert!(error.to_string().contains(path.to_str().unwrap()));
        }
        Ok(())
    }

    #[test]
    fn cancelled_call_still_verifies_tools_before_stopping_without_a_reservation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut lab = Lab::setup(dir.path().into(), dir.path().into(), None)?;
        let script = "extensions/phase3-24c/buddy.py";
        let path = dir.path().join(script);
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(&path, "pass")?;
        lab.register(script)?;
        fs::write(dir.path().join("vault/cancel"), "")?;
        fs::write(&path, "changed")?;
        let error = lab.call("buddy", "probe", Value::Null).unwrap_err();
        assert!(error.to_string().contains(script));
        fs::write(&path, "pass")?;
        assert!(lab.call("buddy", "probe", Value::Null).is_err());
        let calls: i64 = lab
            .db
            .query_row("SELECT count(*) FROM calls", [], |r| r.get(0))?;
        assert_eq!(calls, 0);
        Ok(())
    }

    #[test]
    fn quarantine_revokes_even_when_only_the_permit_was_created() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let vault = dir.path().join("vault");
        fs::create_dir(&vault)?;
        create(&vault.join("permit.json"), &json!({"files":["units.py"]}))?;
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE observations(data TEXT)")?;
        let lab = Lab {
            root: dir.path().into(),
            path: dir.path().into(),
            db,
            state: State::default(),
            job: "test".into(),
            calls: 0,
            revision: 0,
            threads: BTreeSet::new(),
            tools: BTreeMap::new(),
            contract: Value::Null,
            step: None,
            lease: None,
        };
        lab.quarantine()?;
        lab.quarantine()?;
        assert!(vault.join("cancel").is_file());
        assert!(!vault.join("used").exists());
        assert!(!lab.state.success);
        Ok(())
    }
}
