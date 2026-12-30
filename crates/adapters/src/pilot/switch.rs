use super::*;
use std::collections::BTreeSet;

pub(super) const OLD: &str = "0.3.27";
const OLD_SHA: &str = "677053a22d78fbb3040a76b5c97c0dce70e4c09ef5d1e458e38404735d4e6f4f";

const HISTORY: [(&str, &str); 4] = [
    (
        "0.3.27+1",
        "ce989ad8fb93f23e1e9dfaee1321bc3394c9afe4632ffc1ccbf20deafc735721",
    ),
    (
        "0.3.27+2",
        "3f6196daa17bcd55fbf88ca88e949dd7600e9f67ca1cd8d9e5d7aab4b90e0f37",
    ),
    (
        "0.3.27+3",
        "74b47214a9e14a3c9e9a4abad19fb79267bda0abdacf249a428b70bd53eb9d90",
    ),
    (
        "0.3.27+4",
        "71a5296c1e711a0c311fddef680b2ec38150738684620f5060c6ebbc66b563d7",
    ),
];

fn previous_build(version: &str, expected: &str) -> Result<()> {
    let bytes = raw(&Path::new("releases").join(version).join("manifest.json"))?;
    ensure!(sha(&bytes) == expected, "旧版清单不符 {version}");
    let manifest: Value = serde_json::from_slice(&bytes)?;
    for (file, digest) in manifest["files"].as_object().context("旧版缺少清单")? {
        ensure!(
            sha(&raw(Path::new(file))?) == *digest,
            "旧版文件变化 {version} {file}"
        );
    }
    Ok(())
}

fn reconcile(base: &Path, new_sha: &str, isolated: Option<&str>) -> Result<Value> {
    let mut windows = json!({});
    let mut calls = BTreeSet::new();
    let root = base.join("windows");
    identity(&root)?;
    for item in fs::read_dir(&root)? {
        let name = item?.file_name();
        let w = name.to_str().context("窗口名异常")?;
        let dir = window(base, w)?;
        let fault = isolated == Some(w);
        let build = read(&dir.join("binding.json"))?["manifest"].clone();
        ensure!(
            build == OLD_SHA
                || build == new_sha
                || HISTORY.iter().any(|(_, digest)| build == *digest),
            "存在未知版本的窗口"
        );
        let status = card(&dir, w)?;
        let book: Book = serde_json::from_value(status["book"].clone())?;
        ensure!(
            status["open"] == false
                && book.active.is_none()
                && (fault
                    || (!book.frozen
                        && book.ready.is_empty()
                        && book.jobs.values().all(|j| !j.state.frozen
                            && (j.state.success || j.state.cancelled)
                            && j.state.held == 0
                            && j.state.reservations.is_empty()))),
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
        let verified_seal = || {
            if fault {
                guard::fault(&dir, w, &pin)
            } else {
                guard::closed(&dir, w)
            }
        };
        let seal = verified_seal()?;
        ensure!(
            pin == archived(base, w, "backup", fault)?
                && pin == archived(base, w, "restore", fault)?
                && (fault || pin["unsettled"] == json!({})),
            "窗口备份或结算不符"
        );
        let manifest = read(&base.join("backups").join(w).join("manifest.json"))?;
        ensure!(
            seal["seq"] == pin["seq"]
                && seal["queue"] == manifest["files"]["queue.sqlite3"]
                && seal["status"] == manifest["files"]["status.json"]
                && seal == verified_seal()?,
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

// The rollback request records the original control and all reconciled
// windows. It is not a release of the slot or a normal handover.
fn fault_handover(
    base: &Path,
    ctl: &Control,
    digest: &str,
    windows: &Value,
) -> Result<(PathBuf, Value)> {
    let w = ctl.window.as_deref().context("缺少故障窗口")?;
    ensure!(
        ctl.root == identity(base)?
            && ctl.version == VERSION
            && ctl.manifest == digest
            && ctl.phase == Phase::Quarantined
            && ctl.owner == 0
            && windows[w]["manifest"] == digest,
        "隔离窗口与当前版本不符"
    );
    let seal = guard::fault(&window(base, w)?, w, &windows[w]["pin"])?;
    Ok((
        base.join("pins").join(format!("{w}.rollback")),
        json!({"control":ctl,"windows":windows,"seal":seal,"target":OLD}),
    ))
}

pub(super) fn prepare_fault(base: &Path, ctl: &Control, w: &str) -> Result<Value> {
    let digest = package::check(true)?;
    let windows = reconcile(base, &digest, Some(w))?;
    let (path, entry) = fault_handover(base, ctl, &digest, &windows)?;
    if path.try_exists()? {
        ensure!(read(&path)? == entry, "隔离回退记录不符");
    } else {
        save(&path, &entry)?;
    }
    Ok(
        json!({"window":w,"phase":ctl.phase,"open":false,"fallback":"仅查询",
        "target":OLD,"pin":windows[w]["pin"]}),
    )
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

fn check_handover(
    path: &Path,
    version: &str,
    digest: &str,
    root: [u64; 2],
    windows: &Value,
) -> Result<()> {
    let entry = read(path).with_context(|| format!("无法读取历史试用版交接记录 {version}"))?;
    let prior: Control = serde_json::from_value(entry["control"].clone())?;
    let saved = entry["windows"].as_object().context("缺少历史交接记录")?;
    let actual = windows.as_object().unwrap();
    ensure!(
        prior.version == version
            && prior.manifest == digest
            && prior.root == root
            && prior.owner == 0
            && prior.phase == Phase::RolledBack
            && prior
                .window
                .as_ref()
                .is_some_and(|w| windows[w]["manifest"] == digest)
            && saved.iter().all(|(w, v)| actual.get(w) == Some(v))
            && actual
                .iter()
                .all(|(w, v)| v["manifest"] != digest || saved.get(w) == Some(v)),
        "历史试用版交接不符 {version}"
    );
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
    previous_build(OLD, OLD_SHA)?;
    let path = base.join("control.json");
    let current: Control = serde_json::from_slice(&raw(&path)?)?;
    ensure!(
        current.owner == 0 && current.phase != Phase::Running,
        "执行位尚未释放"
    );
    let isolated = if current.phase == Phase::Quarantined {
        ensure!(
            target == OLD && current.version == VERSION,
            "隔离后只能回退至首版查询"
        );
        Some(current.window.as_deref().context("缺少隔离窗口")?)
    } else {
        None
    };
    let windows = reconcile(&base, &new_sha, isolated)?;
    if isolated.is_some() {
        let (path, entry) = fault_handover(&base, &current, &new_sha, &windows)?;
        ensure!(
            read(&path).context("先核对故障窗口并执行 rollback")? == entry,
            "故障窗口与回退记录不符"
        );
    } else {
        check(&current, &base, &new_sha, &windows)?;
    }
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
    for item in fs::read_dir(&parked)? {
        let item = item?;
        let name = item.file_name();
        let version = name
            .to_str()
            .and_then(|n| n.strip_suffix(".json"))
            .context("交接记录名异常")?;
        ensure!(
            item.file_type()?.is_file()
                && (matches!(version, OLD | VERSION) || HISTORY.iter().any(|(v, _)| version == *v)),
            "未知版本交接记录 {version}"
        );
    }
    for (version, digest) in HISTORY {
        let path = record(version);
        if windows
            .as_object()
            .unwrap()
            .values()
            .any(|v| v["manifest"] == digest)
        {
            previous_build(version, digest)?;
            check_handover(&path, version, digest, current.root, &windows)?;
        } else {
            ensure!(!path.try_exists()?, "历史试用版窗口缺失 {version}");
        }
    }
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
                        .all(|(w, v)| windows.get(w) == Some(v)),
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
    if let Some(w) = isolated {
        next.phase = Phase::Quarantined;
        next.window = Some(w.to_owned());
    } else {
        save(
            &record(&current.version),
            &json!({"control":current,"windows":windows}),
        )?;
    }
    save(&path, &next)?;
    Ok(json!({"selected":next,"windows":windows,"changed":true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_historical_build_requires_its_complete_rollback_record() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = [1, 2];
        for (version, digest) in HISTORY {
            let path = dir.path().canonicalize()?.join(format!("{version}.json"));
            let mut windows = json!({
                "first": {"manifest":digest,"receipts":["one"]},
                "last": {"manifest":digest,"receipts":["two"]},
            });
            let mut entry = json!({
                "control": {"version":version,"manifest":digest,"phase":"rolled_back",
                    "window":"last","root":root,"owner":0},
                "windows":windows,
            });
            windows["later"] = json!({"manifest":"current"});
            let validate = || check_handover(&path, version, digest, root, &windows);
            assert!(validate().is_err());
            save(&path, &entry)?;
            validate()?;
            for (field, bad) in [
                ("phase", json!("stopped")),
                ("manifest", json!(OLD_SHA)),
                ("window", json!("later")),
                ("owner", json!(1)),
                ("version", json!(OLD)),
                ("root", json!([2, 3])),
            ] {
                let mut changed = entry.clone();
                changed["control"][field] = bad;
                save(&path, &changed)?;
                assert!(validate().is_err(), "{version} {field}");
            }
            entry["windows"]["first"]["receipts"] = json!([]);
            save(&path, &entry)?;
            assert!(validate().is_err());
            entry["windows"].as_object_mut().unwrap().remove("first");
            save(&path, &entry)?;
            assert!(validate().is_err());
        }
        Ok(())
    }
}
