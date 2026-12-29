mod business;
mod events;
mod limits;
mod window;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub const HELP: &str = "superloop reliability R02.valid  3.26 单个 R02 至 R04 本地故障样本\nsuperloop reliability live  R01 组合恢复试验，调用真实 A、B 并消耗模型额度";
const BASE: &str = "var/phase3-26";
const RUNS: &str = "var/phase3-24c";

fn stamp(path: &Path) -> Result<Value> {
    let m = path.symlink_metadata()?;
    ensure!(m.is_file() && m.nlink() == 1 && path.canonicalize()? == path);
    Ok(
        json!({"dev":m.dev(),"ino":m.ino(),"sha256":format!("{:x}",Sha256::digest(fs::read(path)?))}),
    )
}

fn write(path: &Path, value: &Value) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    serde_json::to_writer_pretty(tmp.as_file_mut(), value)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)?;
    File::open(path.parent().unwrap())?.sync_all()?;
    Ok(())
}

fn supervise(dir: &Path) -> Result<Value> {
    let mut trace = Vec::new();
    let mut previous = Value::Null;
    for (epoch, expected) in [
        "sealed",
        "uncommitted",
        "committed",
        "clean",
        "intent",
        "done",
    ]
    .iter()
    .enumerate()
    {
        let ticket = tempfile::Builder::new()
            .prefix("once")
            .rand_bytes(22)
            .tempfile_in(dir)?;
        let resume = json!({"window":dir.file_name().unwrap().to_str().unwrap(),"epoch":epoch,
            "ticket":ticket.path().file_name().unwrap().to_str().unwrap(),"previous":previous});
        serde_json::to_writer(ticket.as_file(), &resume)?;
        ticket.as_file().sync_all()?;
        let mut child = Command::new(std::env::current_exe()?)
            .args(["reliability", "--supervisor"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let pid = child.id();
        writeln!(child.stdin.as_mut().unwrap(), "{resume}")?;
        let mut output = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut output)?;
        if output.is_empty() {
            anyhow::bail!("监督器 {pid} 未到达 {expected}，退出 {}", child.wait()?);
        }
        if *expected != "done" {
            child.kill()?;
        }
        let status = child.wait()?;
        let info: Value = serde_json::from_str(&output)?;
        ensure!(info["at"] == *expected && info["pid"] == pid);
        ensure!(if *expected == "done" {
            status.success()
        } else {
            status.signal() == Some(9)
        });
        ensure!(info["queue"] == stamp(&dir.join("queue.sqlite3"))?);
        previous = info.clone();
        let record =
            json!({"epoch":epoch,"checkpoint":info,"signal":status.signal(),"exit":status.code()});
        write(&dir.join(format!("epoch-{epoch}.json")), &record)?;
        trace.push(record);
    }
    Ok(json!({"trace":trace}))
}

fn worker(root: &Path) -> Result<()> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let ticket: Value = serde_json::from_str(&line)?;
    let field = |key: &str, prefix: &str, n: usize| -> Result<&str> {
        let s = ticket[key].as_str().context("缺少一次性启动凭证")?;
        ensure!(
            s.len() == n && s.starts_with(prefix) && s.bytes().all(|c| c.is_ascii_alphanumeric())
        );
        Ok(s)
    };
    let name = field("window", "R", 11)?;
    let dir = root.join(BASE).join(name);
    let gate = dir.join(field("ticket", "once", 26)?);
    ensure!(
        gate.canonicalize()? == gate
            && serde_json::from_slice::<Value>(&fs::read(&gate)?)? == ticket
    );
    let epoch = ticket["epoch"].as_u64().context("代次无效")?;
    let path = dir.join("queue.sqlite3");
    if epoch > 0 {
        ensure!(
            stamp(&path)? == ticket["previous"]["queue"],
            "队列身份或内容变化"
        );
    }
    let _fence = File::create_new(dir.join(format!("owner-{epoch}")))?;
    let mut info = window::advance(&dir, name, epoch, &ticket["previous"])?;
    info["pid"] = json!(std::process::id());
    info["queue"] = stamp(&path)?;
    println!("{info}");
    std::io::stdout().flush()?;
    if info["at"] != "done" {
        std::io::stdin().read_line(&mut String::new())?;
        anyhow::bail!("监督器中断屏障失效");
    }
    Ok(())
}

fn base(root: &Path, rel: &str) -> Result<PathBuf> {
    let p = root.join(rel);
    fs::create_dir_all(&p)?;
    ensure!(p.canonicalize()? == p);
    Ok(p)
}

pub fn execute(args: &[String]) -> Result<()> {
    let [id] = args else { anyhow::bail!(HELP) };
    let root = std::env::current_dir()?;
    if id == "--supervisor" {
        return worker(&root);
    }
    let handler = match id.split_once('.').map(|p| p.0) {
        Some("R02") => events::run,
        Some("R03") => business::run,
        Some("R04") => limits::run,
        _ if id == "live" => |d: &Path, _: &str| supervise(d),
        _ => anyhow::bail!(HELP),
    };
    ensure!(
        id.len() <= 32
            && id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._".contains(&c))
    );
    let slot = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(base(&root, RUNS)?.join("slot"))?;
    slot.try_lock().context("单执行位被占用")?;
    let dir = tempfile::Builder::new()
        .prefix("R")
        .rand_bytes(10)
        .tempdir_in(base(&root, BASE)?)?
        .keep();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    eprintln!("3.26 {id} {}", dir.display());
    let result = handler(&dir, id)?;
    write(&dir.join("report.json"), &result)?;
    println!("{} {id}", dir.file_name().unwrap().to_string_lossy());
    Ok(())
}
