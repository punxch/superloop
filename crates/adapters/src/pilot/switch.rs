use super::*;
use std::collections::BTreeSet;

pub(super) const OLD: &str = "0.3.27";
const OLD_SHA: &str = "677053a22d78fbb3040a76b5c97c0dce70e4c09ef5d1e458e38404735d4e6f4f";

const BASELINE: &str = "0.3.27+4.2";
const PREVIOUS: &str = "0.3.27+4.3";
const PREVIOUS_SHA: &str = "0b7e286ace7a92958bf7c4b6297063d8f55e3c39419ba5117a7e6f8896e876f4";
const HISTORY: [(&str, &str); 7] = [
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
    (
        "0.3.27+4.1",
        "cd6be83e759f3b28e76b46a2ffeb34713c2e058ddf7133c047b9861af0af851f",
    ),
    (
        BASELINE,
        "833fbef08da7e15fc50033c9d97dfbd17d91387392d83a12b6fced22b0e15d50",
    ),
    (PREVIOUS, PREVIOUS_SHA),
];

// The original archives predate removal of private, absolute home paths.
// Only these exact old/new pairs are compatible for read-only handover.
fn relocated_asset(file: &str, previous: &Value, current: &str) -> bool {
    let (old, new) = match file {
        "extensions/phase3-24c/codex_actor.py" => (
            "06001c6612fc63f1b212039b0431e87a45a1ef557343e03dded857ecb99dfd74",
            "8874b18c5296411fd28f922bce26be01720834be6640285347de2d1c5f22c561",
        ),
        "extensions/phase3-25/integration.py" => (
            "85452bbfa067d89c26f4ce758bb63e66c99bd42533730c843b1aad8b00ce57f7",
            "5298b350bc06d8ed910faafbd805836a153d71529cd78bf40b87d127d91ecf2e",
        ),
        _ => return false,
    };
    previous == old && current == new
}

fn verify_archive(version: &str) -> Result<()> {
    let digest = match version {
        OLD => "6841855b6ef08f0a22489ada0bdc7e3de2daa3d45375823dbfd548849bcba7b6",
        "0.3.27+1" => "75bc76649fa40d4c5a91af80698aa885f32004b38755a49b1f44ac755a587057",
        "0.3.27+2" => "92b92c503908aebbd6aed71b82a12e12222df5dd58348212a08b107d408590f5",
        "0.3.27+3" => "0fd5bfc58f68e57c00f56922491b7200374777df3085b3f2ca67f51a4f1ddd52",
        "0.3.27+4" => "e93e2e5982b6c219829c9cb4b648d2e07e4a56a340c9b33f65949c26618f2f79",
        "0.3.27+4.1" => "4f2a483dc55300a27c381b8a0f80d931f3a72c04bc48791182b78aa136e82abe",
        BASELINE => "63ffd726ff0198e92dc15ca80d324c13e619cd5e205556f7b18bef88d807fc15",
        PREVIOUS => "4532917ae1023725574e3b70a95b8ed288130ececef8c4133d4b5de18b3fc5c0",
        _ => bail!("未知历史包"),
    };
    let archive = Path::new("releases").join(format!("superloop-{version}-macos-arm64.tar.gz"));
    ensure!(
        sha(&raw(&archive).context("共用脚本已迁移，缺少原发行包")?) == digest,
        "旧版压缩包不符 {version}"
    );
    Ok(())
}

fn previous_build(version: &str, expected: &str) -> Result<()> {
    let bytes = raw(&Path::new("releases").join(version).join("manifest.json"))?;
    ensure!(sha(&bytes) == expected, "旧版清单不符 {version}");
    let manifest: Value = serde_json::from_slice(&bytes)?;
    let mut relocated = false;
    for (file, digest) in manifest["files"].as_object().context("旧版缺少清单")? {
        let current = sha(&raw(Path::new(file))?);
        if current == *digest {
            continue;
        }
        ensure!(
            relocated_asset(file, digest, &current),
            "旧版文件变化 {version} {file}"
        );
        relocated = true;
    }
    if relocated || matches!(version, BASELINE | PREVIOUS) {
        verify_archive(version)?;
    }
    Ok(())
}

// Every intake must have exactly one committed disposition. A closed card,
// or the mere absence of a request, is never evidence of a rejection.
fn reconcile_intake(dir: &Path, restored: &Path, w: &str) -> Result<()> {
    let db = backup::stopped_db(&restored.join("queue.sqlite3"))?;
    let inbox = dir.join("inbox");
    let requests = dir.join("requests");
    let mut files = BTreeSet::new();
    let mut accepted = BTreeSet::new();
    let mut stmt = db.prepare(
        "SELECT kind,detail FROM events WHERE kind IN ('request','reject') ORDER BY seq",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let event: Value = serde_json::from_str(&row.get::<_, String>(1)?)?;
        let file = event["file"].as_str().context("缺少收件文件名")?;
        ensure!(
            file.strip_suffix(".txt").is_some_and(identifier) && files.insert(file.to_owned()),
            "收件名无效或重复"
        );
        if row.get::<_, String>(0)? == "reject" {
            let bytes = crate::desk::rejected_file(&inbox, w, &event)?;
            ensure!(
                bytes == backup::read(&restored.join("rejected").join(file))?,
                "拒绝文件与恢复副本不符"
            );
        } else {
            ensure!(
                raw(&inbox.join(file))? == raw(&requests.join(file)).context("收件尚未归档")?,
                "收件与归档不符"
            );
            accepted.insert(file.to_owned());
        }
    }
    for (path, expected) in [(inbox, files), (requests, accepted)] {
        let actual = fs::read_dir(path)?
            .map(|entry| {
                entry?
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("收件名无效"))
            })
            .collect::<Result<BTreeSet<_>>>()?;
        ensure!(actual == expected, "存在未处理收件或归档不符");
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
        reconcile_intake(&dir, &base.join("restored").join(w), w)?;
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
        if let Some(deliveries) = manifest.get("deliveries") {
            ensure!(
                manifest["schema"] == 2 && deliveries.is_object(),
                "投递备份版本不符"
            );
            windows[w]["deliveries"] = deliveries.clone();
        }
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

// An idle build may have been selected, then returned to the original read-only
// release before opening its first window. It still writes a handover.
// Accept only that exact idle state and the complete pre-upgrade inventory.
fn check_idle_baseline(
    path: &Path,
    version: &str,
    digest: &str,
    root: [u64; 2],
    windows: &Value,
    new_sha: &str,
) -> Result<()> {
    let mut earlier = windows.as_object().context("缺少窗口清单")?.clone();
    earlier.retain(|_, item| {
        item["manifest"] != new_sha && !(version == BASELINE && item["manifest"] == PREVIOUS_SHA)
    });
    ensure!(
        earlier.values().all(|item| item["manifest"] != digest)
            && read(path)?
                == json!({
                    "control":{"version":version, "manifest":digest, "root":root,
                               "phase":"ready","owner":0,"window":null},
                    "windows":earlier
                }),
        "未开窗的历史交接记录不符 {version}"
    );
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
    ensure!(matches!(target, OLD | VERSION | PREVIOUS), "目标版本不兼容");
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
        } else if matches!(version, BASELINE | PREVIOUS)
            && (path.try_exists()? || Path::new("releases").join(version).try_exists()?)
        {
            previous_build(version, digest)?;
            check_idle_baseline(&path, version, digest, current.root, &windows, &new_sha)?;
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
    if target == PREVIOUS {
        // Before either release has opened a window, there is no new history to
        // park. Restore exactly the previous idle selection under both locks.
        ensure!(
            current.version == VERSION
                && current.phase == Phase::Ready
                && current.window.is_none()
                && !record(VERSION).try_exists()?
                && windows
                    .as_object()
                    .unwrap()
                    .values()
                    .all(|w| w["manifest"] != new_sha),
            "当前版本已有运行记录，请按停机交接流程回退至首版查询"
        );
        let prior = record(PREVIOUS);
        check_idle_baseline(
            &prior,
            PREVIOUS,
            PREVIOUS_SHA,
            current.root,
            &windows,
            &new_sha,
        )?;
        next.manifest = PREVIOUS_SHA.to_owned();
        save(&path, &next)?;
        return Ok(json!({"selected":next,"windows":windows,"changed":true}));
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

    // The archived drill invokes this one test in each original, pinned
    // installation. Never activate, rebind, write to its queue or invent a seal.
    #[test]
    fn unsealed_empty_window_is_not_a_handover() -> Result<()> {
        let Some(restored) = std::env::var_os("SUPERLOOP_TEST_RETAINED_WINDOW") else {
            let temp = tempfile::tempdir()?;
            let dir = temp.path().canonicalize()?;
            let mut store = crate::desk::Store::open(&dir.join("queue.sqlite3"), "fixture".into())?;
            store.commit("open", json!({}), Book::default())?;
            assert!(backup::audit(&store.db, "fixture", None)?.jobs.is_empty());
            assert!(backup::audit(&store.db, "fixture", Some(&json!({}))).is_err());
            return Ok(());
        };
        let cwd = std::env::current_dir()?;
        let var = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../var")
            .canonicalize()?;
        ensure!(
            cwd.ends_with("stand-in/isolated") && cwd.ancestors().nth(3) == Some(var.as_path())
        );
        let base = home()?;
        // This read-only test audits the two retained +4.2 incidents. The live
        // control() gate intentionally accepts only the running release.
        let ctl: Control = serde_json::from_slice(&raw(&base.join("control.json"))?)?;
        let manifest = cwd.join("releases").join(BASELINE).join("manifest.json");
        ensure!(
            ctl.version == BASELINE
                && HISTORY.contains(&(BASELINE, ctl.manifest.as_str()))
                && ctl.manifest == sha(&raw(&manifest)?)
                && ctl.root == identity(&base)?
                && ctl.phase == Phase::Quarantined
                && ctl.owner == 0
        );
        let w = ctl.window.as_deref().context("missing window")?;
        let original = window(&base, w)?;
        guard::verify_paths(&original, w)?;
        ensure!(read(&original.join("binding.json"))?["manifest"] == ctl.manifest);
        let copy = PathBuf::from(restored);
        ensure!(
            copy.canonicalize()? == copy
                && copy.starts_with(&var)
                && !copy.starts_with(&cwd)
                && copy.file_name() == Some(std::ffi::OsStr::new(w))
        );
        for dir in [&original, &copy] {
            let view = card(dir, w)?;
            ensure!(view["open"] == true && !dir.join("quarantine.json").try_exists()?);
            let db = backup::stopped_db(&dir.join("queue.sqlite3"))?;
            let book = backup::audit(&db, w, None)?;
            ensure!(json!(book) == view["book"] && book.jobs.is_empty() && book.launches == 0);
            let stage = tempfile::tempdir()?;
            let output = stage.path().canonicalize()?;
            let error = backup::create_fault(dir, w, &output).unwrap_err();
            ensure!(error.to_string().contains("窗口状态不一致"));
        }
        assert!(
            reconcile(&base, &ctl.manifest, Some(w))
                .unwrap_err()
                .to_string()
                .contains("窗口有未完成")
        );
        Ok(())
    }

    #[test]
    fn handover_accepts_only_the_two_pinned_home_path_migrations() {
        for (path, old, bytes) in [
            (
                "extensions/phase3-24c/codex_actor.py",
                "06001c6612fc63f1b212039b0431e87a45a1ef557343e03dded857ecb99dfd74",
                include_bytes!("../../../../extensions/phase3-24c/codex_actor.py").as_slice(),
            ),
            (
                "extensions/phase3-25/integration.py",
                "85452bbfa067d89c26f4ce758bb63e66c99bd42533730c843b1aad8b00ce57f7",
                include_bytes!("../../../../extensions/phase3-25/integration.py").as_slice(),
            ),
        ] {
            let new = sha(bytes);
            assert!(relocated_asset(path, &json!(old), &new));
            assert!(!relocated_asset(path, &json!(null), &new));
            assert!(!relocated_asset(path, &json!(old), &sha(b"changed")));
            assert!(!relocated_asset("other", &json!(old), &new));
        }
    }

    #[test]
    fn idle_baseline_binds_every_earlier_window_and_never_owns_one() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().canonicalize()?.join("idle.json");
        let root = [1, 2];
        let entry = json!({"control":{"version":BASELINE,"manifest":"prior","root":root,
            "phase":"ready","owner":0,"window":null},
            "windows":{"first":{"manifest":"original","receipts":["one"]}}});
        let mut actual = entry["windows"].clone();
        let verify = |w: &Value| check_idle_baseline(&path, BASELINE, "prior", root, w, "new");
        assert!(verify(&actual).is_err());
        save(&path, &entry)?;
        verify(&actual)?;
        actual["later"] = json!({"manifest":"new"});
        verify(&actual)?;
        for (key, bad) in [
            ("owner", json!(1)),
            ("phase", json!("quarantined")),
            ("window", json!("first")),
            ("manifest", json!("other")),
            ("version", json!(OLD)),
            ("root", json!([1, 3])),
        ] {
            let mut changed = entry.clone();
            changed["control"][key] = bad;
            save(&path, &changed)?;
            assert!(verify(&actual).is_err());
        }
        save(&path, &entry)?;
        assert!(verify(&json!({})).is_err());
        actual["extra"] = json!({"manifest":"prior"});
        assert!(verify(&actual).is_err());
        actual["extra"] = json!({"manifest":"original"});
        assert!(verify(&actual).is_err());
        Ok(())
    }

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
