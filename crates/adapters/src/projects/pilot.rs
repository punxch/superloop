use super::*;
use crate::pilot::backup::{read, write};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use superloop_core::Phase;

pub(crate) const PROJECT_FILES: [&str; 7] = [
    "report.json",
    "contract.json",
    "negative.json",
    "delivery.patch",
    "permit/permit.json",
    "permit/sealed.json",
    "permit/used",
];
pub(crate) const RUN_FILES: [&str; 10] = [
    "diff.patch",
    "evidence.json",
    "sealed/check.py",
    "sealed/units.py",
    "vault/contract.json",
    "vault/permit.json",
    "vault/step.json",
    "vault/written.json",
    "vault/used",
    "vault/revoked",
];
pub(crate) const BUDDY_FILES: [&str; 3] = [
    "vault/buddy-started.json",
    "vault/buddy-ended.json",
    "vault/buddy-meter.json",
];

pub(crate) fn spec(alias: &str, mode: Mode) -> Result<(u8, Vec<String>)> {
    let p = profile(alias, mode)?;
    Ok((
        *p.limits.get("units.py").context("缺少 units.py 限幅值")?,
        p.checks,
    ))
}

pub(super) struct Queue<'a> {
    pub(super) run: &'a str,
    pub(super) activity: Option<crate::trial::activity::Recorder>,
    root: PathBuf,
    send: mpsc::Sender<Value>,
}

// A failed step never reaches Queue::archive. Keep its identity in the
// queue's original finish event, without treating it as a delivery.
#[derive(Debug)]
pub(crate) struct FailedComponent {
    pub batch: String,
    pub step: usize,
    pub completed: Value,
}

impl std::fmt::Display for FailedComponent {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "工程组件 {} 第 {} 步中断", self.batch, self.step)
    }
}

impl Queue<'_> {
    pub(super) fn component(&self, child: &str, step: usize, total: usize) {
        if let Some(a) = &self.activity {
            a.component(step, total);
        }
        let _ = crate::pilot::save(
            &self.root.join("flow.json"),
            &json!({"run":self.run,"stage":"component","child":child,"step":step,"total":total}),
        );
    }

    pub(super) fn notify(&self, phase: Phase, refs: &Value) -> Result<()> {
        self.send.send(json!({
            "run":self.run, "phase":phase, "contract":refs["contract"], "candidate":refs["candidate"]
        })).context("监督器已断开")
    }

    pub(super) fn cancelled(&self) -> Result<bool> {
        let path = self.root.join("vault/cancel");
        if !path.try_exists()? {
            return Ok(false);
        }
        ensure!(read(&path)?.is_empty(), "取消标记无效");
        Ok(true)
    }
}

fn collect(
    files: &mut BTreeMap<String, String>,
    prefix: &str,
    dir: &Path,
    names: &[&str],
) -> Result<()> {
    for name in names {
        let bytes = read(&dir.join(name))?;
        files.insert(format!("{prefix}/{name}"), String::from_utf8(bytes)?);
    }
    Ok(())
}

impl Queue<'_> {
    pub(super) fn archive(
        &self,
        work: &Path,
        components: &Value,
        report: Option<&Value>,
    ) -> Result<Value> {
        let alias = components["project"].as_str().context("缺少工程名")?;
        let mode = serde_json::from_value(components["mode"].clone())?;
        let p = profile(alias, mode)?;
        let batch = components["batch"].as_str().context("缺少批号")?;
        let slot = work
            .file_name()
            .and_then(|s| s.to_str())
            .context("缺少工程编号")?;
        let mut files = BTreeMap::new();
        let names: &[&str] = if report.is_some() {
            &PROJECT_FILES
        } else {
            &["contract.json", "negative.json"]
        };
        collect(&mut files, "project", work, names)?;
        let count = components["components"]
            .as_object()
            .context("缺少组件")?
            .len();
        ensure!(
            count > 0 && (count == p.limits.len() || report.is_none() && count < p.limits.len())
        );
        let mut tokens = 0u64;
        for (ix, file) in p.limits.keys().take(count).enumerate() {
            let id = format!("{batch}-{alias}-S{}-T1", ix + 1);
            let component = &components["components"][file];
            ensure!(component["run"] == id);
            tokens = tokens
                .checked_add(component["tokens"].as_u64().context("组件计量缺失")?)
                .context("计量溢出")?;
            let dir = self.root.parent().unwrap().join(&id);
            let prefix = format!("runs/{id}");
            collect(&mut files, &prefix, &dir, &RUN_FILES)?;
            if mode == Mode::B {
                collect(&mut files, &prefix, &dir, &BUDDY_FILES)?;
            }
        }
        let evidence = json!({"schema":1,"job":self.run,"project":alias,"work":slot,
        "report":report,"components":components,"files":files});
        write(
            &self.root.join("evidence.json"),
            &serde_json::to_vec(&evidence)?,
        )?;
        let Some(report) = report else {
            return Ok(
                json!({"run":self.run,"status":"cancelled","tokens":tokens,"project":alias,"batch":batch,"work":slot}),
            );
        };
        let assessment = &report["events"][1]["assessment"];
        let tree = serde_json::to_vec(&assessment["proof"]["after"])?;
        for (name, bytes, key) in [
            ("sealed/tree.json", tree.as_slice(), "candidate"),
            (
                "vault/contract.json",
                files["project/contract.json"].as_bytes(),
                "contract",
            ),
            (
                "diff.patch",
                files["project/delivery.patch"].as_bytes(),
                "patch",
            ),
        ] {
            ensure!(
                assessment[key] == format!("{:x}", Sha256::digest(bytes)),
                "工程封存摘要不符"
            );
            write(&self.root.join(name), bytes)?;
        }
        let mut checks = Vec::new();
        for id in p.checks {
            ensure!(assessment["verdicts"][&id] == "Pass");
            checks.push(json!({"id":id, "status":"PASS"}));
        }
        Ok(
            json!({"run":self.run,"status":"pass","checks":checks,"tokens":tokens,
        "contract":assessment["contract"], "candidate":assessment["candidate"],
        "diff":assessment["patch"],"project":alias,"batch":batch,"work":slot,
        "project_receipt":report["receipt"]}),
        )
    }
}

pub(crate) fn execute(
    alias: &str,
    run: &str,
    mode: Mode,
    send: mpsc::Sender<Value>,
    activity: Option<crate::trial::activity::Recorder>,
) -> Result<Value> {
    ensure!(superloop_contracts::desk::identifier(run), "无效运行编号");
    check_registry()?;
    let root = std::env::current_dir()?.join("var/phase3-24c").join(run);
    fs::create_dir(&root)?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    fs::create_dir(root.join("vault"))?;
    fs::create_dir(root.join("sealed"))?;
    let q = Queue {
        run,
        root,
        send,
        activity,
    };
    let work = workspace("P")?;
    super::run(&work, alias, mode, Launch::Run(Some(&q)))
}

#[cfg(test)]
pub(crate) fn archive_fixture(root: PathBuf, work: &Path, report: &Value) -> Result<Value> {
    let q = Queue {
        activity: None,
        run: root.file_name().unwrap().to_str().unwrap(),
        root: root.clone(),
        send: mpsc::channel().0,
    };
    let manifest = work
        .parent()
        .unwrap()
        .join(report["batch"].as_str().unwrap())
        .join("components.json");
    q.archive(
        work,
        &serde_json::from_slice(&read(&manifest)?)?,
        report.get("receipt").map(|_| report),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires local phase3-25-closure archive"]
    fn cancellation_preserves_first_component_without_project_receipt() -> Result<()> {
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../archive/phase3-25-closure/series")
            .canonicalize()?;
        let temp = tempfile::tempdir()?;
        let runs = temp.path().canonicalize()?;
        let q = Queue {
            activity: None,
            run: "pilot-J001-S1-T1",
            root: runs.join("pilot-J001-S1-T1"),
            send: mpsc::channel().0,
        };
        let id = "CLA60XQS0cm-multi-S1-T1";
        let mut manifest: Value =
            serde_json::from_slice(&read(&source.join("CLA60XQS0cm/components.json"))?)?;
        manifest["components"]
            .as_object_mut()
            .unwrap()
            .remove("units.py");
        for name in RUN_FILES.into_iter().chain(BUDDY_FILES) {
            let file = Path::new(id).join(name);
            write(&runs.join(&file), &read(&source.join("runs").join(file))?)?;
        }
        assert!(!q.cancelled()?);
        write(&q.root.join("vault/cancel"), b"")?;
        assert!(q.cancelled()?);
        let result = q.archive(&source.join("PT0uLs2OMFw"), &manifest, None)?;
        assert_eq!(result["status"], "cancelled");
        assert_eq!(result["tokens"], 102830);
        assert!(result.get("project_receipt").is_none());
        assert!(!q.root.join("diff.patch").exists());
        let evidence: Value = serde_json::from_slice(&read(&q.root.join("evidence.json"))?)?;
        assert_eq!(evidence["components"], manifest);
        assert!(evidence["report"].is_null());
        let recorded = &evidence["files"][format!("runs/{id}/evidence.json")];
        assert_eq!(
            recorded,
            &fs::read_to_string(source.join("runs").join(id).join("evidence.json"))?
        );
        Ok(())
    }
}
