use super::*;
use std::collections::BTreeSet;

pub(super) const OLD: &str = "0.3.27";
const OLD_SHA: &str = "677053a22d78fbb3040a76b5c97c0dce70e4c09ef5d1e458e38404735d4e6f4f";

fn previous_build() -> Result<()> {
    let bytes = raw(Path::new("releases/0.3.27/manifest.json"))?;
    ensure!(sha(&bytes) == OLD_SHA, "首版清单不符");
    let manifest: Value = serde_json::from_slice(&bytes)?;
    for (file, digest) in manifest["files"].as_object().context("首版缺少清单")? {
        ensure!(
            sha(&raw(Path::new(file))?) == *digest,
            "首版文件变化 {file}"
        );
    }
    Ok(())
}

fn reconcile(base: &Path, new_sha: &str) -> Result<Value> {
    let mut windows = json!({});
    let mut calls = BTreeSet::new();
    let root = base.join("windows");
    identity(&root)?;
    for item in fs::read_dir(&root)? {
        let name = item?.file_name();
        let w = name.to_str().context("窗口名异常")?;
        let dir = window(base, w)?;
        let seal = guard::closed(&dir, w)?;
        let build = read(&dir.join("binding.json"))?["manifest"].clone();
        ensure!(build == OLD_SHA || build == new_sha, "存在未知版本的窗口");
        let status = card(&dir, w)?;
        let book: Book = serde_json::from_value(status["book"].clone())?;
        ensure!(
            status["open"] == false
                && book.active.is_none()
                && !book.frozen
                && book.ready.is_empty()
                && book.jobs.values().all(|j| !j.state.frozen
                    && (j.state.success || j.state.cancelled)
                    && j.state.held == 0
                    && j.state.reservations.is_empty()),
            "窗口有未完成任务或预留 {w}"
        );
        for item in fs::read_dir(dir.join("inbox"))? {
            let file = item?;
            ensure!(
                raw(&file.path())?
                    == raw(&dir.join("requests").join(file.file_name())).context("收件尚未归档")?,
                "收件与归档不符"
            );
        }
        for folder in ["backups", "restored"] {
            identity(&base.join(folder).join(w)).context("切换前需备份并恢复所有窗口")?;
        }
        let pin =
            read(&base.join("pins").join(format!("{w}.json"))).context("先备份并恢复所有窗口")?;
        ensure!(
            pin == archived(base, w, "backup")?
                && pin == archived(base, w, "restore")?
                && pin["unsettled"] == json!({}),
            "窗口备份或结算不符"
        );
        let manifest = read(&base.join("backups").join(w).join("manifest.json"))?;
        ensure!(
            seal["seq"] == pin["seq"]
                && seal["queue"] == manifest["files"]["queue.sqlite3"]
                && seal["status"] == manifest["files"]["status.json"]
                && seal == guard::closed(&dir, w)?,
            "原窗口与备份不同"
        );
        for ids in manifest["operations"]
            .as_object()
            .context("缺少操作清单")?
            .values()
        {
            for id in ids.as_array().context("缺少调用明细")? {
                ensure!(
                    calls.insert(id.as_str().context("无效调用号")?.to_owned()),
                    "重复调用号"
                );
            }
        }
        windows[w] = json!({"manifest":build,"pin":pin,"requests":manifest["requests"],
            "operations":manifest["operations"],"receipts":manifest["receipts"]});
    }
    Ok(windows)
}

fn check(ctl: &Control, base: &Path, new_sha: &str, windows: &Value) -> Result<()> {
    ensure!(
        ctl.root == identity(base)?
            && ctl.owner == 0
            && matches!(ctl.phase, Phase::Stopped | Phase::RolledBack | Phase::Ready),
        "先正常停机，禁止接管运行或隔离中的窗口"
    );
    ensure!(
        (ctl.version == OLD && ctl.manifest == OLD_SHA)
            || (ctl.version == VERSION && ctl.manifest == new_sha),
        "控制文件版本不符"
    );
    if let Some(w) = &ctl.window {
        ensure!(windows[w]["manifest"] == ctl.manifest, "版本与历史窗口不符");
    }
    Ok(())
}

pub(super) fn select(target: &str) -> Result<Value> {
    ensure!(
        matches!(target, OLD | VERSION),
        "只能在两个兼容试用版之间切换"
    );
    let base = home()?;
    let _admin = admin(&base)?;
    let _slot = lock(&Path::new(RUNS).join("slot"))?;
    let new_sha = package::check(true)?;
    previous_build()?;
    let path = base.join("control.json");
    let current: Control = serde_json::from_slice(&raw(&path)?)?;
    ensure!(
        current.owner == 0 && !matches!(current.phase, Phase::Running | Phase::Quarantined),
        "执行位尚未正常释放"
    );
    let windows = reconcile(&base, &new_sha)?;
    check(&current, &base, &new_sha, &windows)?;
    let parked = base.join("versions");
    make(&parked)?;
    let record = |v: &str| parked.join(format!("{v}.json"));
    let mut next = Control {
        version: target.into(),
        manifest: if target == OLD {
            OLD_SHA.to_owned()
        } else {
            new_sha.clone()
        },
        phase: if target == OLD {
            Phase::RolledBack
        } else {
            Phase::Ready
        },
        window: None,
        root: current.root,
        owner: 0,
    };
    for version in [OLD, VERSION] {
        if record(version).try_exists()? {
            let entry = read(&record(version))?;
            let prior: Control = serde_json::from_value(entry["control"].clone())?;
            check(&prior, &base, &new_sha, &windows)?;
            ensure!(
                prior.version == version
                    && entry["windows"]
                        .as_object()
                        .context("缺少交接记录")?
                        .iter()
                        .all(|(w, v)| windows[w] == *v),
                "先前交接记录发生变化"
            );
            if version == target {
                next.window = prior.window;
            }
        }
    }
    if current.version == target {
        return Ok(json!({"selected":current,"windows":windows,"changed":false}));
    }
    save(
        &record(&current.version),
        &json!({"control":current,"windows":windows}),
    )?;
    save(&path, &next)?;
    Ok(json!({"selected":next,"windows":windows,"changed":true}))
}
