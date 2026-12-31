mod controls;
mod delivery;
pub(crate) mod pilot;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::{Path, PathBuf},
    sync::mpsc,
};
use superloop_core::Mode;

pub const HELP: &str = "superloop projects run <项目> <A|B>  临时工程验证，消耗模型额度\nsuperloop projects isolation | checks | fixed <mkdocs|flask>  运行登记的本地验证\nsuperloop projects recheck <批号>  复验封存组件，不调用模型，不签发回执";
pub(crate) const REGISTRY: &str = include_str!("../../../../extensions/phase3-25/profiles.json");
const RUNS: &str = "var/phase3-25";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    limits: BTreeMap<String, u8>,
    modes: Vec<Mode>,
    checks: Vec<String>,
    lock: u8,
}
fn profile(name: &str, mode: Mode) -> Result<Profile> {
    let mut entries: BTreeMap<String, Profile> = serde_json::from_str(REGISTRY)?;
    let p = entries.remove(name).context("未登记工程")?;
    ensure!(
        p.modes.contains(&mode) && !p.checks.is_empty() && matches!(p.lock, 1 | 2),
        "未登记的组合"
    );
    ensure!(
        !p.limits.is_empty()
            && p.limits
                .iter()
                .all(|(f, n)| matches!(f.as_str(), "units.py" | "returns.py")
                    && (3..=99).contains(n))
    );
    Ok(p)
}

fn author(
    work: &Path,
    name: &str,
    mode: Mode,
    p: &Profile,
    prepared: &Value,
    queue: Option<&pilot::Queue<'_>>,
) -> Result<Value> {
    if let Some(q) = queue {
        q.notify(superloop_core::Phase::Running, prepared)?;
        if q.cancelled()? {
            return Ok(json!({"run":q.run,"status":"cancelled","tokens":0}));
        }
    }
    let mut results = BTreeMap::new();
    let new_batch = || {
        tempfile::Builder::new()
            .prefix("C")
            .rand_bytes(10)
            .tempdir_in(RUNS)
            .map(tempfile::TempDir::keep)
    };
    #[cfg(not(test))]
    let dir = new_batch()?;
    #[cfg(test)]
    let dir = if queue.is_some() && Path::new("offline-first.json").try_exists()? {
        // Only the test driver can start with a previously sealed first component.
        let seed: Value = serde_json::from_slice(&fs::read("offline-first.json")?)?;
        let batch = seed["batch"].as_str().context("缺少回放批号")?;
        let first = p.limits.keys().next().context("缺少首组件")?;
        let run = format!("{batch}-multi-S1-T1");
        ensure!(
            Path::new("offline-only").is_file()
                && name == "multi"
                && first == "returns.py"
                && seed["mode"] == json!(mode)
                && seed["first"]["status"] == "pass"
                && seed["first"]["run"] == run
                && batch.len() == 11
                && batch.starts_with('C')
                && batch.bytes().all(|c| c.is_ascii_alphanumeric())
        );
        let dir = Path::new(RUNS).join(batch);
        fs::create_dir(&dir)?;
        results.insert(first, seed["first"].clone());
        dir
    } else {
        new_batch()?
    };
    let job = dir.file_name().unwrap().to_str().unwrap();
    eprintln!("component batch {job} {name} {mode:?}");
    let mut cancelled = None;
    for (ix, (file, limit)) in p.limits.iter().enumerate() {
        #[cfg(test)]
        if results.contains_key(file) {
            continue;
        }
        let step = ix + 1;
        let run = format!("{job}-{name}-S{step}-T1");
        let (tx, _rx) = mpsc::channel();
        let mut request = json!({"job":name,"mode":mode,"step":step,"attempt":1,"run":run,
    "limit":limit,"challenge":false,"delay":0,"text":format!("{name}/{file}")});
        if let Some(q) = queue {
            q.component(&run, step, p.limits.len());
            if mode == Mode::B {
                request["project_run"] = json!(q.run);
            }
        }
        let row = crate::trial::run_observed(request, tx, queue.and_then(|q| q.activity.clone()))
            .with_context(|| pilot::FailedComponent {
            batch: job.into(),
            step,
            completed: json!(results),
        })?;
        ensure!(row["status"] == "pass" && row["run"] == run);
        results.insert(file, row);
        if let Some(q) = queue
            && q.cancelled()?
        {
            cancelled = Some(q);
            break;
        }
    }
    let receipt = json!({"batch":job,"project":name,"mode":mode,"components":results});
    fs::write(
        dir.join("components.json"),
        serde_json::to_vec_pretty(&receipt)?,
    )?;
    if let Some(q) = cancelled {
        return q.archive(work, &receipt, None);
    }
    let _lock = File::create_new(dir.join("delivery.lock")).context("批次已登记，禁止重复签发")?;
    let report = delivery::qualify(work, name, mode, p, prepared, job, queue)?;
    if let Some(q) = queue {
        crate::pilot::backup::write(
            &work.join("report.json"),
            &serde_json::to_vec_pretty(&report)?,
        )?;
        return q.archive(work, &receipt, Some(&report));
    }
    Ok(report)
}

fn call(dir: &Path, action: &str, args: &[&str]) -> Result<Value> {
    let out = std::process::Command::new("/opt/homebrew/bin/python3.14")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin")
        .env("HOME", dir)
        .args(["-IB", "extensions/pilot/project_git.py", action])
        .arg(dir)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .output()?;
    ensure!(
        out.status.success() && out.stdout.len() <= 1024 * 1024,
        "{action} 失败，不签发回执"
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

enum Launch<'a> {
    Run(Option<&'a pilot::Queue<'a>>),
    Recheck(&'a str),
}

fn run(dir: &Path, name: &str, mode: Mode, launch: Launch<'_>) -> Result<Value> {
    let p = profile(name, mode)?;
    let prepared = call(
        dir,
        "prepare",
        &[name, if mode == Mode::A { "A" } else { "B" }],
    )?;
    match launch {
        Launch::Run(queue) => author(dir, name, mode, &p, &prepared, queue),
        Launch::Recheck(batch) => {
            let path = Path::new(RUNS).join(batch);
            let info: Value = serde_json::from_slice(&fs::read(path.join("components.json"))?)?;
            ensure!(
                info["batch"] == batch && info["project"] == name && info["mode"] == json!(mode)
            );
            delivery::confirm_components(batch, name, mode, &p, &info)?;
            let sealed = call(dir, "assess", &[batch])?;
            let applied = call(dir, "apply", &["complete"])?;
            let undo = call(dir, "reverse", &["complete"])?;
            ensure!(
                prepared["contract"] == sealed["contract"]
                    && prepared["baseline"] == applied["before"]
                    && applied["after"] == sealed["candidate"]
                    && applied["patch"] == sealed["patch"]
                    && applied["report"]["passed"] == true
                    && sealed["report"]["passed"] == true
                    && undo["restored"] == prepared["baseline"]
                    && undo["original"] == prepared["baseline"]
            );
            Ok(
                json!({"rechecked":batch,"patch":sealed["patch"],"candidate":sealed["candidate"],
                         "restored":undo["restored"],"contract":prepared["contract"]}),
            )
        }
    }
}

fn check_registry() -> Result<()> {
    let root = std::env::current_dir()?;
    for dir in [RUNS, "var/phase3-24c"] {
        fs::create_dir_all(dir)?;
        ensure!(
            Path::new(dir).canonicalize()? == root.join(dir),
            "运行目录身份冲突"
        );
    }
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(RUNS, fs::Permissions::from_mode(0o700))?;
    ensure!(
        fs::read_to_string("extensions/phase3-25/sources.json")?
            == include_str!("../../../../extensions/phase3-25/sources.json"),
        "样本登记发生变化"
    );
    ensure!(
        fs::read_to_string("extensions/phase3-25/profiles.json")? == REGISTRY,
        "登记表发生变化"
    );
    Ok(())
}

fn workspace(prefix: &str) -> Result<PathBuf> {
    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .rand_bytes(10)
        .tempdir_in(RUNS)?
        .keep()
        .canonicalize()?;
    eprintln!("project run {}", dir.display());
    Ok(dir)
}

pub fn execute(args: &[String]) -> Result<()> {
    check_registry()?;
    let root = std::env::current_dir()?;
    let slot = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open("var/phase3-24c/slot")?;
    slot.try_lock().context("单执行位被占用")?;
    let dir = workspace(if args.first().is_some_and(|s| s == "recheck") {
        "T"
    } else {
        "P"
    })?;
    let result = match args {
        [action, name, m] if action == "run" => {
            let mode: Mode = serde_json::from_value(Value::String(m.clone()))?;
            run(&dir, name, mode, Launch::Run(None))?
        }
        [action, batch] if action == "recheck" => {
            ensure!(
                batch.len() == 11
                    && batch.starts_with('C')
                    && batch.bytes().all(|b| b.is_ascii_alphanumeric()),
                "批号格式错误"
            );
            let path = Path::new(RUNS).join(batch);
            ensure!(
                path.canonicalize()? == root.join(&path)
                    && path.join("delivery.lock").is_file()
                    && !path.join("components.json").is_symlink(),
                "未投递或路径异常"
            );
            let info: Value = serde_json::from_slice(&fs::read(path.join("components.json"))?)?;
            run(
                &dir,
                info["project"].as_str().context("未知工程")?,
                serde_json::from_value(info["mode"].clone())?,
                Launch::Recheck(batch),
            )?
        }
        [action] if action == "checks" => controls::exercise(&dir)?,
        [action] if action == "isolation" => call(&dir, action, &[])?,
        [action, name] if action == "fixed" && matches!(name.as_str(), "mkdocs" | "flask") => {
            call(&dir, action, &[name])?
        }
        _ => anyhow::bail!(HELP),
    };
    fs::write(dir.join("report.json"), serde_json::to_vec_pretty(&result)?)?;
    println!(
        "{} {} {}",
        dir.file_name().unwrap().to_string_lossy(),
        args.join(" "),
        result
            .get("receipt")
            .and_then(Value::as_str)
            .unwrap_or("checked")
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_registered_pairs_can_start() -> Result<()> {
        ensure!(profile("../pure", Mode::A).is_err());
        for mode in [Mode::A, Mode::B] {
            for name in ["pure", "multi", "database", "web", "modules"] {
                let files = profile(name, mode)?.limits.len();
                ensure!(files == if name == "multi" { 2 } else { 1 });
            }
            for name in ["mkdocs", "flask", "other"] {
                ensure!(profile(name, mode).is_err());
            }
        }
        Ok(())
    }
}
