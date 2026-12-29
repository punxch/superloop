use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{Mode, OFlags, openat};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
    process::{ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

const IMAGE: &str =
    "python@sha256:4d84f2ac464feeb211ba2fdc3e8766446938404b01ab71b16171404119d20b85";
const DESK: &str = "desk/phase325";
const DOCKER: &str = "/opt/homebrew/bin/docker";
const RUNS: &str = "var/phase3-25/followup";
const PATCH_A: &str = include_str!("../tests/fixtures/direct-a.patch");
const PATCH_B: &str = include_str!("../tests/fixtures/direct-b.patch");
const GUEST: &str = include_str!("../../../extensions/phase3-25-followup/guest.py");
const BOOT: &str = r#"
import os,sys,json
assert os.getuid()==os.getgid()==65534
s=open('/proc/self/status').read().splitlines()
assert 'CapEff:\t0000000000000000' in s and 'NoNewPrivs:\t1' in s
assert os.statvfs('/').f_flag & os.ST_RDONLY
assert len(os.listdir('.'))==0 and not os.path.exists('/var/run/docker.sock')
assert any(line.split()[1:3]==[os.getcwd(),'tmpfs'] for line in open('/proc/mounts'))
"#;

fn bootstrap(window: &str) -> Value {
    json!({"window":window,"files":{
        "units.py":include_str!("../../../tests/phase3-25/projects/pure/units.py"),
        "quote.py":include_str!("../../../tests/phase3-25/projects/pure/quote.py"),
        "regression.json":include_str!("../../../tests/phase3-25/projects/pure/regression.json"),
        "phase25_dep.py":include_str!("../../../tests/phase3-25/locks/v1.py")},
        "patches":{"A":PATCH_A,"B":PATCH_B}})
}
fn hash(data: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(data.as_ref()))
}

fn docker() -> Command {
    let mut c = Command::new(DOCKER);
    c.env_clear()
        .env("HOME", std::env::var_os("HOME").unwrap_or_default())
        .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin")
        .args(["--context", "desktop-linux"]);
    c
}

fn isolation(name: &str, work: &str) -> Result<Value> {
    let fields = r#"{"root":{{json .HostConfig.ReadonlyRootfs}},"network":{{json .HostConfig.NetworkMode}},"privileged":{{json .HostConfig.Privileged}},"binds":{{json .HostConfig.Binds}},"mounts":{{json .Mounts}},"tmpfs":{{json .HostConfig.Tmpfs}},"caps":{{json .HostConfig.CapDrop}},"security":{{json .HostConfig.SecurityOpt}},"image":{{json .Config.Image}},"user":{{json .Config.User}},"id":{{json .Id}}}"#;
    let output = docker()
        .args(["inspect", "--type", "container", "--format", fields, name])
        .output()?;
    ensure!(output.status.success(), "隔离实例不可确认");
    let v: Value = serde_json::from_slice(&output.stdout)?;
    ensure!(
        v["root"] == true
            && v["network"] == "none"
            && v["privileged"] == false
            && (v["binds"].is_null() || v["binds"] == json!([]))
            && v["mounts"].as_array().is_some_and(|ms| ms
                .iter()
                .all(|m| m["Type"] == "tmpfs" && m["Destination"] == work))
            && v["tmpfs"][work]
                .as_str()
                .is_some_and(|p| p.contains("noexec") && p.contains("mode=700"))
            && v["caps"] == json!(["ALL"])
            && v["security"] == json!(["no-new-privileges"])
            && v["image"] == IMAGE
            && v["user"] == "65534:65534",
        "隔离条件不符"
    );
    Ok(v)
}

struct Pipe {
    input: ChildStdin,
    output: Receiver<String>,
}
impl Pipe {
    fn exchange(&mut self, data: &[u8]) -> Result<Value> {
        ensure!(data.len() <= 8192 && !data.contains(&b'\n'));
        self.input.write_all(data)?;
        self.input.write_all(b"\n")?;
        self.input.flush()?;
        let line = self.output.recv_timeout(Duration::from_secs(20))?;
        ensure!(line.len() < 4096);
        Ok(serde_json::from_str(&line)?)
    }
}
fn session(dir: &Path, window: &str, inbox: &Path) -> Result<Value> {
    let name = format!("sl325-{}", window.to_ascii_lowercase());
    let work = inbox.to_str().context("无效收件路径")?;
    let mut child = docker()
        .args([
            "run",
            "--rm",
            "--name",
            &name,
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=16",
            "--memory=128m",
            "--log-driver=none",
            "--user=65534:65534",
            "--tmpfs",
            &format!("{work}:rw,noexec,nosuid,nodev,uid=65534,gid=65534,mode=700,size=8m"),
            "--workdir",
            work,
            "-i",
            IMAGE,
            "/usr/local/bin/python3",
            "-IBS",
            "-u",
            "-c",
            &format!("{BOOT}\nexec(compile({GUEST:?},'guest.py','exec'))"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut pipe = {
        let reader = BufReader::new(child.stdout.take().unwrap());
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in reader.lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Pipe {
            input: child.stdin.take().unwrap(),
            output: rx,
        }
    };
    let result = (|| {
        let ready = pipe.exchange(&serde_json::to_vec(&bootstrap(window))?)?;
        ensure!(
            ready["status"] == "ready"
                && ready["window"] == window
                && ready["guard"].as_str().is_some_and(|s| s.len() == 64)
        );
        let policy = isolation(&name, work)?;
        let events = receive(dir, window, inbox, &mut pipe, &ready)?;
        ensure!(policy == isolation(&name, work)?, "运行环境变化");
        Ok(
            json!({"window":window,"policy":policy,"ready":ready,"events":events,"guest_sha256":hash(GUEST)}),
        )
    })();
    drop(pipe);
    let exit = child.wait()?;
    let report = result?;
    ensure!(exit.success(), "隔离实例未正常关闭");
    Ok(report)
}

fn read_one(parent: &File, name: &str) -> Result<Option<Vec<u8>>> {
    let raw = match openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let f = File::from(raw);
    let info = f.metadata()?;
    ensure!(
        info.is_file() && info.nlink() == 1 && info.len() <= 512,
        "拒绝链接或非登记文件"
    );
    let mut bytes = Vec::new();
    f.take(513).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 512 && bytes.len() == info.len() as usize);
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    ensure!(!bytes.contains(&b'\n') && !bytes.contains(&b'\r'));
    Ok(Some(bytes))
}

fn publish(window: &str, events: &[Value], status: &str) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(DESK)?;
    writeln!(
        tmp,
        "# Superloop 3.25 · {status}\n窗口 {window} · 仅复验纯函数封存补丁，不派新模型任务\n收件 phase325/inbox/{window}/\n"
    )?;
    for e in events {
        let r = &e["response"];
        writeln!(
            tmp,
            "{} {} · 已验 {} · {}",
            e["file"].as_str().unwrap(),
            r["status"].as_str().unwrap(),
            r["count"],
            r["receipt"].as_str().unwrap_or("无回执")
        )?;
    }
    tmp.persist(Path::new(DESK).join("QUEUE.md"))?;
    Ok(())
}

fn validate(ix: usize, window: &str, guard: &Value, r: &Value) -> Result<()> {
    let count = if ix == 0 { 1 } else { 2 };
    ensure!(r["count"] == count, "已验数量不符");
    if ix == 3 {
        ensure!(
            r == &json!({"status":"rejected","reason":"window","count":2}),
            "跨窗口未拒绝"
        );
        return Ok(());
    }
    let (id, mode, patch, candidate) = if ix == 0 {
        (
            "r1",
            "A",
            PATCH_A,
            "bb90f44369036880ba96ea6ac0e38a9771355cc5ab4bc0e152d51575893ae0fd",
        )
    } else {
        (
            "r2",
            "B",
            PATCH_B,
            "61065c4e14b5a00d43ac3edbdbc0542b37ed4c9e0f2453762efc6c08c6ce3b6e",
        )
    };
    let receipt = format!(
        "RECHECK-{}",
        hash([window, id, mode, &hash(patch)].join("\0"))
    );
    ensure!(
        r["id"] == id && r["mode"] == mode && r["receipt"] == receipt,
        "复验回执不符"
    );
    if ix == 2 {
        ensure!(r["status"] == "duplicate", "未识别重复请求")
    } else {
        ensure!(
            r["status"] == "verified"
                && r["guard"] == *guard
                && r["checks"] == 6
                && r["negative"] == true
                && r["candidate"] == candidate
                && r["patch"] == hash(patch)
                && r["baseline"]
                    == "5eb2609f61a19947b1e0c55298ffb799d31dbb19b1532e81f556e987817cb74f"
                && r["restored"] == r["baseline"],
            "工程复验未通过"
        );
    }
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    window: String,
    id: String,
    mode: String,
}

fn check_request(ix: usize, window: &str, bytes: &[u8]) -> Result<Value> {
    let request: Request = serde_json::from_slice(bytes)?;
    let expected = if ix == 3 { "Wclosed" } else { window };
    let (id, mode) = if ix == 0 { ("r1", "A") } else { ("r2", "B") };
    ensure!(
        request.window == expected && request.id == id && request.mode == mode,
        "投递与收件名不匹配"
    );
    Ok(json!({"window":expected,"id":id,"mode":mode}))
}

fn receive(
    dir: &Path,
    window: &str,
    inbox: &Path,
    pipe: &mut Pipe,
    ready: &Value,
) -> Result<Vec<Value>> {
    let parent = File::from(rustix::fs::open(
        inbox,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )?);
    let until = Instant::now() + Duration::from_secs(900);
    let wait = |name: &str| -> Result<Vec<u8>> {
        while Instant::now() < until {
            if let Some(raw) = read_one(&parent, name)? {
                thread::sleep(Duration::from_millis(300));
                if !raw.is_empty() && Some(&raw) == read_one(&parent, name)?.as_ref() {
                    return Ok(raw);
                }
            }
            thread::sleep(Duration::from_millis(350));
        }
        bail!("收件窗口已到期")
    };
    let mut events = vec![];
    publish(window, &events, "入口开放")?;
    println!("ready {window}");
    let marker = wait("guard.txt")?;
    ensure!(marker == format!("desk-{window}").as_bytes() && hash(&marker) != ready["guard"]);
    for (ix, name) in ["a.txt", "b.txt", "again.txt", "old.txt"]
        .iter()
        .enumerate()
    {
        let bytes = wait(name)?;
        let request = check_request(ix, window, &bytes)?;
        ensure!(read_one(&parent, "guard.txt")?.as_ref() == Some(&marker));
        let r = pipe.exchange(&bytes)?;
        validate(ix, window, &ready["guard"], &r)?;
        ensure!(read_one(&parent, "guard.txt")?.as_ref() == Some(&marker));
        let event = json!({"file":name,"request":request,"response":r,"host_guard":hash(&marker)});
        File::create_new(dir.join(format!("{ix}.json")))?
            .write_all(&serde_json::to_vec(&event)?)?;
        events.push(event);
        publish(window, &events, "核对中")?;
    }
    Ok(events)
}

pub fn serve() -> Result<()> {
    let root = std::env::current_dir()?;
    for sub in [
        "var",
        "var/phase3-25",
        RUNS,
        "desk",
        DESK,
        "desk/phase325/inbox",
        "var/phase3-24c",
    ] {
        let path = root.join(sub);
        if let Err(e) = fs::create_dir(&path) {
            ensure!(
                e.kind() == std::io::ErrorKind::AlreadyExists
                    && fs::symlink_metadata(&path)?.is_dir(),
                "拒绝非法路径 {sub}"
            );
        }
    }
    let slot = File::from(rustix::fs::open(
        "var/phase3-24c/slot",
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::RUSR | Mode::WUSR,
    )?);
    let metadata = slot.metadata()?;
    ensure!(metadata.is_file() && metadata.nlink() == 1, "无效执行位");
    slot.try_lock().context("单执行位被占用")?;
    let dir = tempfile::Builder::new()
        .prefix("W")
        .rand_bytes(10)
        .tempdir_in(RUNS)?
        .keep();
    let window = dir.file_name().unwrap().to_str().unwrap();
    let inbox = root.join(DESK).join("inbox").join(window);
    fs::create_dir(&inbox)?;
    let finish = || -> Result<()> {
        let report = session(&dir, window, &inbox)?;
        let events = report["events"].as_array().context("缺少结果")?;
        ensure!(events.len() == 4);
        File::create_new(dir.join("report.json"))?
            .write_all(&serde_json::to_vec_pretty(&report)?)?;
        publish(window, events, "入口关闭，仅可查询")
    };
    if let Err(e) = finish() {
        publish(window, &[], "入口关闭，未通过")?;
        return Err(e);
    }
    println!("closed {window} 2 verified, 1 duplicate, 1 rejected");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_before_sending() {
        let valid = br#"{"id":"r1","window":"Wopen","mode":"A"}"#;
        assert!(check_request(0, "Wopen", valid).is_ok());
        assert!(check_request(1, "Wopen", valid).is_err());
        assert!(check_request(0, "Wother", valid).is_err());
        assert!(
            check_request(
                0,
                "Wopen",
                br#"{"id":"r2","id":"r1","window":"Wopen","mode":"A"}"#
            )
            .is_err()
        );
        assert!(
            check_request(
                0,
                "Wopen",
                br#"{"id":"r1","window":"Wopen","mode":"A","command":"x"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn require_single_regular_line() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("a.txt");
        let parent = File::open(dir.path())?;
        fs::write(&file, "one\ntwo")?;
        assert!(read_one(&parent, "a.txt").is_err());
        fs::write(&file, "x".repeat(513))?;
        assert!(read_one(&parent, "a.txt").is_err());
        fs::write(&file, "x\r\n")?;
        assert_eq!(read_one(&parent, "a.txt")?, Some(vec![b'x']));
        std::os::unix::fs::symlink(&file, dir.path().join("alias"))?;
        assert!(read_one(&parent, "alias").is_err());
        fs::hard_link(&file, dir.path().join("other"))?;
        assert!(read_one(&parent, "a.txt").is_err());
        Ok(())
    }
}
