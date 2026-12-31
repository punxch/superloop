use super::*;
use rustix::process::{Pid, Signal, kill_process_group, test_kill_process_group};
use std::io::{Read, Seek, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command as Process, Stdio};
use std::time::{Duration, Instant};

mod failure;
pub(super) use failure::delegation_closed;
mod handoff;
#[cfg(all(test, target_os = "macos"))]
pub(crate) use handoff::offline;
pub(super) use handoff::{GrantStatus, acknowledge_sealed, writer_handoff};
mod review;
pub(super) use review::host_review;
pub(super) mod reconcile;
#[cfg(all(test, target_os = "macos"))]
mod tests;

pub(super) const PY: &str = "/opt/homebrew/bin/python3.14";
pub(super) fn git(path: &Path, args: &[&str]) -> Result<()> {
    let output = Process::new("/usr/bin/git")
        .current_dir(path)
        .env_clear()
        .env("HOME", "/var/empty")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CEILING_DIRECTORIES",
            path.parent().context("工作副本缺少父目录")?,
        )
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("PATH", "/usr/bin:/bin")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "user.name=Superloop",
            "-c",
            "user.email=trial@localhost",
        ])
        .args(args)
        .output()?;
    ensure!(
        output.status.success(),
        "git {} failed: {}",
        args[0],
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

pub(super) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}

fn read(mut f: File) -> Result<Vec<u8>> {
    ensure!(f.metadata()?.len() <= 256 * 1024, "适配器输出超限");
    f.rewind()?;
    let mut b = vec![];
    f.read_to_end(&mut b)?;
    Ok(b)
}

pub(super) fn review_seconds(path: &Path) -> Result<u64> {
    let permit = failure::record(&path.join("vault/permit.json"))?;
    let remaining = permit["expires"]
        .as_u64()
        .context("无原始时限")?
        .saturating_sub(now() / 1_000_000);
    ensure!(remaining > 25, "复核与收尾时间不足");
    Ok(remaining.min(210))
}

pub(super) fn cancelled_at(path: &Path, project_run: Option<&str>) -> Result<bool> {
    let runs = path.parent().context("缺少运行目录")?;
    let parent = project_run.unwrap_or(
        path.file_name()
            .and_then(|s| s.to_str())
            .context("运行编号")?,
    );
    ensure!(project_run.is_none() || superloop_contracts::desk::identifier(parent));
    Ok(runs.join(format!(".cancel-{parent}")).try_exists()?
        || runs.join(parent).join("vault/cancel").try_exists()?
        || path.join("vault/cancel").try_exists()?)
}

pub(super) fn run(
    path: &Path,
    script: &Path,
    action: &str,
    request: &Value,
    seconds: u64,
    progress: Option<&activity::Recorder>,
    project_run: Option<&str>,
    mut controller: Option<&mut handoff::Controller<'_>>,
) -> Result<(u32, i32, Vec<u8>, Vec<u8>)> {
    let out = tempfile::tempfile_in(path)?;
    let err = tempfile::tempfile_in(path)?;
    let mut p = Process::new(PY);
    p.env_clear()
        .env("PATH", "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", "/var/empty")
        .env("LANG", "en_US.UTF-8");
    if script.ends_with("codex_actor.py")
        || (script.ends_with(B_DISPATCH) && matches!(action, "delegate" | "rereview"))
        || script.ends_with(B_SCOPE)
        || (script.ends_with(A_DIRECT)
            && matches!(action, "scope" | "author" | "review" | "rereview"))
    {
        p.env("HOME", std::env::var_os("HOME").context("缺少登录目录")?);
    }
    let scoped = script.ends_with(B_DISPATCH);
    let supervised = scoped || script.ends_with(B_SCOPE);
    let cancelled = || -> Result<bool> {
        if !supervised {
            return Ok(false);
        }
        cancelled_at(path, project_run)
    };
    let gate = if supervised {
        let gate = File::open(path.parent().context("缺少运行目录")?)?;
        gate.lock()?;
        ensure!(!cancelled()?, "启动前已取消");
        Some(gate)
    } else {
        None
    };
    let mut child = p
        .args(["-IB"])
        .arg(script)
        .arg(path)
        .arg(action)
        .current_dir(path)
        .stdin(Stdio::piped())
        .stdout(out.try_clone()?)
        .stderr(err.try_clone()?)
        .process_group(0)
        .spawn()?;
    drop(gate);
    let pid = child.id();
    if let Some(control) = controller.as_deref_mut() {
        control.started(pid);
    }
    let pgid = Pid::from_raw(pid as i32).context("无效进程")?;
    let sent = child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(request)?);
    let start = Instant::now();
    let mut sample_after = Duration::ZERO;
    let mut stopped = None;
    let status = loop {
        if let Some(control) = controller.as_deref_mut() {
            control.poll();
        }
        if stopped.is_none() {
            let timeout = start.elapsed() >= Duration::from_secs(seconds);
            if timeout || cancelled().unwrap_or(true) {
                stopped = Some((Instant::now(), timeout));
                if scoped {
                    // Independent role groups observe the fence and drain their meters.
                    let name = if timeout {
                        "execution-timeout"
                    } else {
                        "cancel"
                    };
                    let _ = File::create_new(path.join("vault").join(name));
                }
            }
        }
        if let Some((at, _)) = stopped
            && (!scoped || at.elapsed() >= Duration::from_secs(3))
        {
            // Keep the direct child unreaped through both signals. A PID from
            // an earlier invocation is never sufficient authority to kill.
            let _ = kill_process_group(pgid, Signal::TERM);
            std::thread::sleep(Duration::from_millis(250));
            if test_kill_process_group(pgid).is_ok() {
                let _ = kill_process_group(pgid, Signal::KILL);
            }
            break child.wait()?;
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if let Some(recorder) = progress
            && start.elapsed() >= sample_after
        {
            recorder.sample(path);
            sample_after = start.elapsed() + Duration::from_millis(250);
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    for _ in 0..60 {
        if test_kill_process_group(pgid) == Err(rustix::io::Errno::SRCH) {
            if let Some(recorder) = progress {
                recorder.sample(path);
            }
            if scoped {
                delegation_closed(path)?;
            }
            sent?;
            let code = match stopped {
                Some((_, true)) if !supervised => {
                    anyhow::bail!("{action} 超时，隔离运行目录并保留未结算项")
                }
                Some((_, true)) => 124,
                Some((_, false)) if status.success() => 75,
                _ => status.code().unwrap_or(-1),
            };
            return Ok((pid, code, read(out)?, read(err)?));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    anyhow::bail!("无法确认 {action} 进程组退出")
}

// One reservation covers the two independent controller turns and the writer.
// Validate their ordering and totals before settling the composite invocation.
pub(super) fn review_thread(body: &Value) -> Result<&str> {
    let first = &body["dispatch"];
    let second = &body["review"];
    let parent = first["thread"].as_str().context("缺少派发会话")?;
    let thread = second["thread"].as_str().context("缺少复核会话")?;
    ensure!(
        !parent.is_empty() && !thread.is_empty() && parent == body["thread"] && parent != thread,
        "复核与派发会话冲突"
    );
    let claimed = body["claimed_ns"].as_u64().context("缺少派发证据")?;
    let bridge_start = body["bridge"]["started_ns"]
        .as_u64()
        .context("缺少桥接开始时间")?;
    // Bridge timestamps are truncated to milliseconds.
    ensure!(
        body["started_ns"].as_u64().is_some_and(|n| n <= claimed)
            && claimed / 1_000_000 <= bridge_start / 1_000_000
            && body["writer"]["started_ns"]
                .as_u64()
                .is_some_and(|n| n >= claimed),
        "委派越序"
    );
    let wake = body["wake_ns"].as_u64().context("缺少唤醒证据")?;
    if second.get("material").is_some() {
        host_review(second, &body["evidence"])?;
        review::check_turns(body)?;
    } else {
        review::legacy(body)?;
    }
    ensure!(
        body["writer"]["ended_ns"]
            .as_u64()
            .is_some_and(|n| n <= wake)
            && body["bridge"]["ended_ns"]
                .as_u64()
                .is_some_and(|n| n <= wake)
            && body["evidence"][0]["started_ns"]
                .as_u64()
                .is_some_and(|n| wake <= n),
        "复核唤醒越序"
    );
    for turn in [first, second] {
        let usage = &turn["usage"];
        let input = usage["input_tokens"].as_u64().context("缺少回合输入")?;
        ensure!(
            usage["cached_input_tokens"]
                .as_u64()
                .is_some_and(|n| n <= input)
                && usage["output_tokens"].as_u64().is_some_and(|n| n > 0),
            "回合计量无效"
        );
    }
    for key in ["input_tokens", "output_tokens", "cached_input_tokens"] {
        let count = |turn: &Value| turn["usage"][key].as_u64().context("缺少回合计量");
        ensure!(
            count(first)?.checked_add(count(second)?) == Some(count(body)?),
            "主控用量不符"
        );
    }
    Ok(thread)
}

impl Lab {
    pub(super) fn call(&mut self, script: &str, action: &str, request: Value) -> Result<Value> {
        self.invoke(&self.path.clone(), script, action, request)?
            .context("调用未返回结果")
    }

    pub(super) fn invoke(
        &mut self,
        dir: &Path,
        script: &str,
        action: &str,
        request: Value,
    ) -> Result<Option<Value>> {
        let implementation = match (self.step.is_some(), script) {
            (true, "grant") if action == "write" && self.state.mode == Some(Mode::A) => {
                self.root.join(A_DIRECT)
            }
            (true, "codex_actor") if self.state.mode == Some(Mode::A) && action != "probe" => {
                self.root.join(A_DIRECT)
            }
            (true, "buddy") => self.root.join(B_EDITOR),
            (true, "delegate") => self.root.join(B_DISPATCH),
            (true, "codex_actor") if action == "rereview" && self.state.mode == Some(Mode::B) => {
                self.root.join(B_DISPATCH)
            }
            (true, "codex_actor") if action == "scope" && self.state.mode == Some(Mode::B) => {
                self.root.join(B_SCOPE)
            }
            (true, "codex_actor" | "verifier") => {
                self.root.join(format!("extensions/phase3-24d/{script}.py"))
            }
            _ => self.root.join(format!("extensions/phase3-24c/{script}.py")),
        };
        ensure!(self.tools.contains_key(&implementation), "未登记的适配器");
        self.check_tools()?;
        let reserve = match action {
            "scope" | "author" | "review" | "rereview" => 80000u64,
            "delegate" => 200000,
            _ => 0,
        };
        let (operation, call) = self.ids();
        let start = now();
        let verifying = self.step.is_some() && script == "verifier" && action == "verify";
        let cancel = self.path.join("vault/cancel");
        let direct_write = action == "write" && implementation.ends_with(A_DIRECT);
        let writer_records = [
            ("start_ref", dir.join("vault/direct-started.json")),
            ("end_ref", dir.join("vault/direct-ended.json")),
        ];
        if direct_write {
            ensure!(
                writer_records.iter().all(|(_, p)| p
                    .symlink_metadata()
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)),
                "A 写入凭据已存在，拒绝复用"
            );
        }
        ensure!(
            (verifying || !cancel.try_exists()?) && !self.state.cancelled && !self.state.frozen
        );
        ensure!(
            reserve == 0 || matches!(self.state.phase, Phase::Running | Phase::Reviewing),
            "已停用模型"
        );
        let delegate = script == "delegate" && action == "delegate";
        let review_limit = if action == "rereview" && self.state.mode == Some(Mode::B) {
            Some(review_seconds(&self.path)?)
        } else {
            None
        };
        ensure!(self.db.execute("INSERT INTO calls(operation,call,role,reserved,start) SELECT ?1,?2,?3,?4,?5 WHERE (SELECT coalesce(sum(coalesce(actual,reserved)),0) FROM calls)+?4<=500000",params![operation,call,action,i64::try_from(reserve)?,i64::try_from(start)?])?==1,"额度不足");
        // Orphan evidence can represent an earlier paid attempt. Fence the
        // reservation even when we refuse to launch its replacement.
        let permit = if delegate && self.step.is_some() {
            Some(failure::validate_fresh_permit(self)?)
        } else {
            delegate
                .then(|| failure::validate_fresh_permit(self).ok())
                .flatten()
        };
        eprintln!("{} {script} {action}", call);
        if self.step.is_some()
            && matches!(
                action,
                "scope"
                    | "author"
                    | "write"
                    | "delegate"
                    | "review"
                    | "rereview"
                    | "seal"
                    | "verify"
            )
        {
            let _ = crate::pilot::save(
                &self.path.join("flow.json"),
                &json!({"run":self.job,"stage":action}),
            );
        }
        let activity = self
            .step
            .as_ref()
            .and_then(|s| s.activity.as_ref())
            .cloned();
        if let Some(a) = &activity {
            a.begin(action);
        }
        let mut controller = if delegate && self.step.is_some() {
            Some(handoff::Controller::new(
                &self.db,
                dir,
                permit.clone().context("委派缺少有效许可")?,
                activity.as_ref(),
            )?)
        } else {
            None
        };
        let execution = run(
            dir,
            &implementation,
            action,
            &request,
            if action == "delegate" {
                385
            } else if reserve > 0 {
                review_limit.unwrap_or(210)
            } else if verifying {
                30 + self.step.as_ref().unwrap().delay()
            } else {
                30
            },
            activity.as_ref().filter(|_| delegate),
            self.step.as_ref().and_then(step::Step::project_run),
            controller.as_mut(),
        );
        if execution.is_err()
            && let Some(control) = &controller
        {
            control.failed(None)?;
        }
        let (pid, code, stdout, stderr) = execution?;
        let ended = now();
        let interrupted = action == "interrupt" || (verifying && code == 75 && cancel.is_file());
        let expected = if interrupted { 75 } else { 0 };
        let failure = (delegate && code != 0).then(|| {
            failure::inspect(
                self,
                permit,
                code == 1 && stdout.is_empty() && stderr == b"rack_exit\n",
            )
            .unwrap_or_default()
        });
        let metered = (|| -> Result<(Value, Option<u64>)> {
            let mut body = if code == 0 || (script == "codex_actor" && !stdout.is_empty()) {
                serde_json::from_slice::<Value>(&stdout).context("适配器输出非法")?
            } else {
                json!({})
            };
            let actual = if reserve == 0 {
                Some(0)
            } else if code == 0 {
                let u = &body["usage"];
                let sum = u["input_tokens"]
                    .as_u64()
                    .context("缺少输入计量")?
                    .checked_add(u["output_tokens"].as_u64().context("缺少输出计量")?)
                    .context("用量溢出")?;
                ensure!(sum > 0);
                if action == "delegate" {
                    if let Some(control) = controller.as_ref() {
                        control.check_reply(&body)?;
                    }
                    if self.step.is_some() {
                        ensure!(
                            self.threads.insert(review_thread(&body)?.into()),
                            "复核会话重用"
                        );
                    }
                    let worker = &body["writer"]["usage"];
                    let worker_count = worker["input_tokens"]
                        .as_u64()
                        .context("作者输入计量")?
                        .checked_add(worker["output_tokens"].as_u64().context("作者输出计量")?)
                        .context("作者计量溢出")?;
                    ensure!(worker_count > 0);
                    Some(sum.checked_add(worker_count).context("用量溢出")?)
                } else {
                    Some(sum)
                }
            } else if let Some(failure) = &failure {
                body = json!(failure);
                failure.actual()
            } else {
                None
            };
            Ok((body, actual))
        })();
        if metered.is_err()
            && let Some(control) = &controller
        {
            control.failed(None)?;
        }
        let (mut body, actual) = metered?;
        self.db.execute(
            "UPDATE calls SET actual=?1,exit=?2,end=?3 WHERE call=?4 AND exit IS NULL",
            params![
                actual.map(i64::try_from).transpose()?,
                code,
                i64::try_from(ended)?,
                call
            ],
        )?;
        let mut evidence = body.clone();
        if direct_write && code != 0 {
            // Pin both records in the original observation. Never assign a second
            // model charge to the local grant, even if its child was interrupted.
            for (key, path) in writer_records {
                if let Ok(bytes) = failure::bytes(&path) {
                    evidence[key] = json!(digest(&bytes));
                }
            }
        }
        if let Some(content) = evidence.as_object_mut().and_then(|v| v.remove("content")) {
            evidence["content_ref"] =
                json!(digest(content.as_str().context("生成内容无效")?.as_bytes()));
        }
        let observation = json!({"operation_id":operation,"call_id":call,"adapter":script,"action":action,"reserved":reserve,"actual":actual,"started_us":start,"ended_us":ended,"pgid":pid,"group_closed":true,"exit":code,"stderr_ref":digest(&stderr),"result":evidence});
        self.observe(observation)?;
        self.calls += 1;
        if failure.is_some() {
            if let (Some(recorder), Some(tokens)) = (activity.as_ref(), actual) {
                recorder.failed_usage(tokens);
            }
            if let Some(control) = &controller {
                control.failed(failure.as_ref())?;
            }
            anyhow::bail!("delegate 退出 {code} 阶段 {}", body["stage"]);
        }
        ensure!(
            code == expected,
            "{action} 退出 {code} {:?} {}",
            body.get("error"),
            String::from_utf8_lossy(&stderr)
                .chars()
                .take(450)
                .collect::<String>()
        );
        ensure!(code == 0 || stdout.is_empty());
        ensure!(
            actual.is_some_and(|v| v <= reserve),
            "超出单次预留，停止新操作"
        );
        self.check_tools()?;
        if reserve > 0 {
            ensure!(
                body["role"] == action && body["files"] == json!(["units.py"]) && body["exit"] == 0
            );
            let thread = body["thread"].as_str().context("缺少独立会话编号")?;
            ensure!(
                !thread.is_empty() && self.threads.insert(thread.into()),
                "会话重用"
            );
            body["host_call"] = json!(call);
        }
        let confirmation = controller.as_mut().map(|control| control.receive(&body));
        if let Some(activity) = &activity
            && reserve > 0
            && let Some(tokens) = actual
        {
            activity.settled(action, &body, tokens, start, ended);
        }
        confirmation.transpose()?;
        Ok((!interrupted).then_some(body))
    }
}
