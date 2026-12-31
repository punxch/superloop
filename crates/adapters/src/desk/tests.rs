use super::*;
use store::Store;
use superloop_app::desk::Reply;
use superloop_core::Mode;

mod prompts;

struct Lab {
    s: Store,
    tools: Ready,
    _dir: tempfile::TempDir,
}

fn new() -> Lab {
    new_with_window("window")
}

fn new_with_window(window: &str) -> Lab {
    let dir = tempfile::tempdir().unwrap();
    Lab {
        s: Store::open(&dir.path().join("queue.sqlite3"), window.into()).unwrap(),
        tools: Ready {
            a: true,
            b: true,
            corrupt: vec![],
        },
        _dir: dir,
    }
}
fn order(name: &str) -> Value {
    json!({"name":name,"text":"逐项限幅再求和","mode":"A","steps":[{"limit":13}]})
}
fn submit(name: &str) -> Value {
    json!({"type":"submit","order":order(name)})
}
fn ctrl(key: &str, v: u64, action: &str) -> Value {
    let mut o = json!({"type":"control","action":action,"expected_control_version":v});
    o[if key.starts_with('J') {
        "job_id"
    } else {
        "name"
    }] = json!(key);
    if action.contains("switch") {
        o["next"] = json!("B")
    }
    o
}
fn check(id: &str, pass: bool) {
    assert!(pass, "{id}");
    println!("queue-case {id} pass");
}

impl Lab {
    fn cmd(&mut self, id: &str, op: Value) -> Reply {
        let seq = self.s.book.seq + 1;
        let r=serde_json::from_value(json!({"protocol_version":1,"window":"window","request_id":id,"session":format!("channel{}",seq%2),"op":op})).unwrap();
        self.s
            .accept(&format!("x{seq}.txt"), r, &self.tools)
            .unwrap()
    }
    fn job(&self) -> &superloop_core::State {
        &self.s.book.jobs["J001"].state
    }
    fn claim(&mut self) -> String {
        let mut b = self.s.book.clone();
        let f = b.claim("window", &self.tools).unwrap();
        self.s.commit("claim", json!(f), b).unwrap();
        f.run
    }
    fn verify(&mut self) {
        let mut b = self.s.book.clone();
        let id = b.active.as_ref().unwrap().run.clone();
        b.progress(&id, Phase::Reviewing, None).unwrap();
        b.progress(&id, Phase::Verifying, Some(("contract", "candidate")))
            .unwrap();
        self.s.commit("progress", json!(id), b).unwrap();
    }
    fn done(&mut self, retry: bool) {
        let mut b = self.s.book.clone();
        let f = b.active.clone().unwrap();
        let proof = Proof {
            candidate: "candidate".into(),
            contract: "contract".into(),
            diff: "difference".into(),
            run: f.run.clone(),
            evidence: "evidence".into(),
        };
        let checks = ["public", "private", "repeat", "unchanged"]
            .into_iter()
            .map(|k| {
                (
                    k.into(),
                    if retry && k == "private" {
                        Verdict::Fail
                    } else {
                        Verdict::Pass
                    },
                )
            })
            .collect();
        b.finish(proof, checks, 12, retry).unwrap();
        b.parents(&self.tools);
        self.s.commit("finish", json!(f), b).unwrap();
    }
    fn first(&mut self) {
        let mut o = submit("甲");
        o["order"]["steps"] = json!([{"limit":9,"challenge":true},{"limit":7}]);
        self.cmd("a", o);
        self.claim();
    }
}

#[test]
fn q01() {
    let mut l = new();
    let a = l.cmd("r", submit("甲"));
    check("Q01.submit", a.jobs == ["J001"]);
    let b = l.cmd("r", submit("甲"));
    check("Q01.resend", a == b && l.s.book.jobs.len() == 1);
    l.claim();
    let p = ctrl("J001", 2, "pause");
    let first = l.cmd("p", p.clone());
    check("Q01.pause", l.job().pause && l.job().control == 3);
    check(
        "Q01.repeat",
        l.cmd("p", p.clone()) == first && l.job().control == 3,
    );
    check(
        "Q01.stale",
        l.cmd("p2", p).result == "控制版本冲突" && l.job().control == 3,
    );
    let mut x = submit("甲");
    x["order"]["mode"] = json!("B");
    check(
        "Q01.conflict",
        l.cmd("r", x).result == "请求冲突" && l.cmd("r", submit("甲")) == a,
    );
}

#[test]
fn q02() {
    let mut l = new();
    let mut bad = order("乙");
    bad["steps"][0]["limit"] = json!(0);
    check(
        "Q02.invalid",
        l.cmd("bad", json!({"type":"batch","items":[order("甲"),bad]}))
            .result
            == "整批拒绝"
            && l.s.book.jobs.is_empty(),
    );
    let batch = l.cmd(
        "ok",
        json!({"type":"batch","items":[order("甲"),order("乙")]}),
    );
    check(
        "Q02.batch",
        batch.jobs == ["J001", "J002"] && l.s.book.ready.len() == 2,
    );
    check(
        "Q02.named",
        l.cmd("p", ctrl("甲", 1, "pause")).result == "已暂停" && l.s.book.ready.len() == 1,
    );
    check(
        "Q02.race",
        l.cmd("s", ctrl("J001", 1, "switch")).result == "控制版本冲突"
            && l.job().control == 2
            && l.s.book.jobs["J002"].state.control == 1,
    );
    l.cmd("more", submit("甲"));
    check(
        "Q02.ambiguous",
        l.cmd("same", ctrl("甲", 2, "cancel")).result == "待澄清" && !l.job().cancelled,
    );
}

#[test]
fn q03() {
    let mut l = new();
    l.first();
    l.cmd("pause", ctrl("J001", 2, "pause_and_switch"));
    check(
        "Q03.wait",
        l.job().pause && l.job().next == Some(Mode::B) && l.job().mode == Some(Mode::A),
    );
    l.cmd("b", submit("乙"));
    l.verify();
    l.done(true);
    l.claim();
    check(
        "Q03.retry",
        l.job().attempt == 2
            && l.job().mode == Some(Mode::A)
            && l.job().pause
            && l.job().next == Some(Mode::B),
    );
    l.verify();
    l.done(false);
    check(
        "Q03.pass",
        l.job().phase == Phase::Paused && l.job().accepted == 1 && l.s.book.active.is_none(),
    );
    let mut c = ctrl("J001", l.job().control, "switch");
    c["next"] = json!("A");
    l.cmd("edit", c);
    check(
        "Q03.edit",
        l.job().next == Some(Mode::A) && l.job().phase == Phase::Paused,
    );
    let mut corrupt = l.s.book.clone();
    let o = serde_json::from_value(ctrl("J001", l.job().control, "resume")).unwrap();
    let mut r = ready(&Book::default());
    r.corrupt.push("J001".into());
    corrupt.receive(&o, &r);
    check(
        "Q03.corrupt",
        corrupt.jobs["J001"].state.phase == Phase::Blocked
            && !corrupt.ready.iter().any(|s| s == "J001"),
    );
    l.cmd("resume", ctrl("J001", l.job().control, "resume"));
    check(
        "Q03.resume",
        l.s.book.ready == ["J002", "J001"] && l.job().accepted == 1,
    );
}

fn child() -> Value {
    json!({"type":"append","parent":"J001","project":"units","order":order("子")})
}
#[test]
fn q04() {
    let mut l = new();
    l.cmd("a", submit("甲"));
    l.claim();
    let mut foreign = child();
    foreign["project"] = json!("other");
    check(
        "Q04.foreign",
        l.cmd("bad", foreign).result == "关联被拒" && l.s.book.jobs.len() == 1,
    );
    l.cmd("wait", child());
    let waiting = &l.s.book.jobs["J002"];
    check(
        "Q04.wait",
        waiting.state.phase == Phase::Waiting && waiting.inherited.is_empty(),
    );
    for (id, status) in [
        ("Q04.cancelled", Phase::Cancelled),
        ("Q04.stopped", Phase::Stopped),
    ] {
        let mut b = l.s.book.clone();
        b.jobs.get_mut("J001").unwrap().state.phase = status;
        b.parents(&l.tools);
        let child = &b.jobs["J002"];
        check(
            id,
            child.inherited.is_empty()
                && child.state.phase == Phase::Blocked
                && child.note.contains(if status == Phase::Cancelled {
                    "取消"
                } else {
                    "停止"
                }),
        );
    }
    l.verify();
    l.done(false);
    let parent = &l.s.book.jobs["J001"];
    let child = &l.s.book.jobs["J002"];
    check(
        "Q04.accepted",
        parent.receipt.is_some()
            && child.state.phase == Phase::Queued
            && child.inherited == parent.proofs
            && child.inherited.len() == 1,
    );
    let amend = json!({"type":"change","parent":"J001","project":"units","order":order("子改"),"replace":["limit"]});
    let mut bad = amend.clone();
    bad["replace"] = json!(["path"]);
    assert_eq!(l.cmd("unapproved", bad).result, "关联被拒");
    l.cmd("new", amend);
    check(
        "Q04.change",
        l.s.book.jobs["J003"].replace == ["limit"] && l.s.book.jobs["J003"].inherited.len() == 1,
    );
}

#[test]
fn q05() {
    let mut l = new();
    l.cmd("a", submit("甲"));
    let run = l.claim();
    l.verify();
    let count = l.s.db.total_changes();
    check(
        "Q05.query",
        l.s.view(true).unwrap().contains("验收中") && l.s.db.total_changes() == count,
    );
    check(
        "Q05.append",
        l.cmd("b", submit("乙")).jobs == ["J002"] && l.job().phase == Phase::Verifying,
    );
    let result = l.cmd("c", ctrl("J001", l.job().control, "cancel"));
    check(
        "Q05.accepted",
        result.result == "取消中"
            && l.job().phase == Phase::Cancelling
            && l.s.book.active.is_some(),
    );
    let mut unknown = l.s.book.clone();
    unknown.recovered(&run, false, 4).unwrap();
    check(
        "Q05.unknown_write",
        unknown.frozen
            && unknown.jobs["J001"].state.cancelled
            && unknown.jobs["J001"].state.phase == Phase::Blocked,
    );
    let mut b = l.s.book.clone();
    b.recovered(&run, true, 4).unwrap();
    l.s.commit("finish", json!({}), b).unwrap();
    check(
        "Q05.cancel_first",
        l.job().phase == Phase::Cancelled
            && l.job().accepted == 0
            && l.s.book.jobs["J001"].receipt.is_none()
            && l.s.book.active.is_none(),
    );
    let mut l = new();
    l.cmd("a", submit("甲"));
    l.claim();
    l.verify();
    l.done(false);
    let result = l.cmd("late", ctrl("J001", 1, "cancel"));
    check(
        "Q05.success_first",
        result.receipt.is_some() && result.result.contains("过期") && l.job().success,
    );
    let mut l = new();
    l.first();
    l.verify();
    l.done(false);
    l.cmd("c", ctrl("J001", l.job().control, "cancel"));
    check(
        "Q05.step_first",
        l.job().phase == Phase::Cancelled
            && l.job().accepted == 1
            && l.s.book.jobs["J001"].receipt.is_none(),
    );
}

#[test]
fn two_sessions_resolve_controls_in_commit_order() -> Result<()> {
    for (first, second, accepted, late, phase) in [
        ("pause", "cancel", "已暂停", "控制版本冲突", Phase::Paused),
        ("cancel", "pause", "已取消", "原终态不变", Phase::Cancelled),
    ] {
        let mut l = new();
        let original = l.cmd("add", submit("甲"));
        assert_eq!(l.cmd("add", submit("甲")), original);
        let winner = l.cmd(first, ctrl("J001", 1, first));
        assert_eq!(winner.result, accepted);
        assert_eq!(winner.version, Some(2));
        assert_eq!(l.job().phase, phase);
        let before = json!(l.s.book.jobs);
        assert_eq!(l.cmd(first, ctrl("J001", 1, first)), winner);
        assert_eq!(l.cmd(first, ctrl("J001", 1, second)).result, "请求冲突");
        assert_eq!(l.cmd(second, ctrl("J001", 1, second)).result, late);
        assert_eq!(json!(l.s.book.jobs), before);
        assert!(l.s.book.ready.is_empty() && l.s.book.active.is_none());
        let counts = l.s.db.query_row(
            "SELECT count(*),count(DISTINCT session),sum(request=?1),
             (SELECT count(*) FROM requests),(SELECT count(*) FROM attempts) FROM deliveries",
            [first],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        assert_eq!(counts, (6_i64, 2_i64, 3_i64, 3_i64, 0_i64));
    }
    Ok(())
}

#[test]
fn paused_handoff_requires_resume_and_cannot_replace_a_running_final_step() {
    let mut l = new();
    l.cmd("a", submit("甲"));
    l.cmd("pause", ctrl("J001", 1, "pause"));
    l.cmd("b", submit("乙"));
    l.cmd("switch", ctrl("J001", 2, "switch"));
    assert_eq!(l.job().next, Some(Mode::B));
    assert_eq!(l.job().phase, Phase::Paused);
    assert_eq!(l.s.book.ready, ["J002"]);
    let stale = l.cmd("stale", ctrl("J001", 2, "resume"));
    assert_eq!(stale.result, "控制版本冲突");
    l.cmd("resume", ctrl("J001", 3, "resume"));
    assert_eq!(l.s.book.ready, ["J002", "J001"]);
    l.claim();
    assert!(l.s.book.claim("window", &l.tools).is_none());
    l.verify();
    l.done(false);
    l.claim();
    assert_eq!(l.job().mode, Some(Mode::B));
    assert!(l.job().last_step);
    let mut handoff = ctrl("J001", l.job().control, "pause_and_switch");
    handoff["next"] = json!("A");
    let before = json!(l.s.book.jobs);
    assert_eq!(l.cmd("late", handoff).result, "控制被拒");
    assert_eq!(json!(l.s.book.jobs), before);
}

#[test]
fn paused_scoped_b_keeps_the_active_attempt_and_only_changes_the_next_step() {
    let mut l = new();
    let mut job = submit("乙");
    job["order"]["mode"] = json!("B");
    job["order"]["steps"] = json!([{"limit":9},{"limit":7}]);
    l.cmd("a", job);
    let active = l.claim();
    let pause = l.cmd("p", ctrl("J001", l.job().control, "pause"));
    assert_eq!(pause.result, "已受理，待暂停");
    assert!(l.job().pause && !l.job().cancelled);
    assert_eq!(l.s.book.active.as_ref().unwrap().run, active);
    let mut early = ctrl("J001", l.job().control, "switch");
    early["next"] = json!("A");
    assert_eq!(l.cmd("switch", early).result, "控制被拒");
    assert_eq!(l.job().phase, Phase::Running);
    l.verify();
    l.done(false);
    assert_eq!(l.job().accepted, 1);
    assert_eq!(l.job().phase, Phase::Paused);
    assert_eq!(l.job().mode, None);
    assert_eq!(l.job().next, Some(Mode::B));
    assert!(l.s.book.ready.is_empty());
    let mut switch = ctrl("J001", l.job().control, "switch");
    switch["next"] = json!("A");
    let switched = l.cmd("switch-after-pause", switch);
    assert_eq!(switched.result, "已暂停，下步 A");
    assert_eq!(l.job().next, Some(Mode::A));
    assert_eq!(l.job().phase, Phase::Paused);
    let reply = l.cmd("resume", ctrl("J001", l.job().control, "resume"));
    assert_eq!(reply.result, "排队中，下步 A");
    assert_eq!(l.job().phase, Phase::Queued);
    assert_eq!(l.job().next, Some(Mode::A));
    assert_eq!(l.job().accepted, 1);
}

#[test]
fn late_finish_settles_once_and_cannot_advance_the_next_run() -> Result<()> {
    let mut l = new();
    l.cmd("a", submit("甲"));
    let old = l.claim();
    l.verify();
    l.cmd("b", submit("乙"));
    assert_eq!(
        l.cmd("c", ctrl("J001", l.job().control, "cancel")).result,
        "取消中"
    );
    assert!(l.s.book.claim("window", &l.tools).is_none());
    let late = json!({"run":old,"status":"pass","tokens":7});
    let mut next = l.s.book.clone();
    finish_in(&mut next, &late, l._dir.path())?;
    l.s.commit("finish", late.clone(), next)?;
    assert_eq!(l.job().phase, Phase::Cancelled);
    assert_eq!(l.job().accepted, 0);
    assert_eq!(l.s.book.jobs["J001"].tokens, 7);
    assert!(finish_in(&mut l.s.book, &late, l._dir.path()).is_err());
    let current = l.claim();
    let before = json!(l.s.book);
    assert!(l.s.book.progress(&old, Phase::Reviewing, None).is_err());
    assert!(finish_in(&mut l.s.book, &late, l._dir.path()).is_err());
    assert_eq!(json!(l.s.book), before);
    l.verify();
    l.done(false);
    let reply = l.cmd("late", ctrl("J002", 1, "cancel"));
    assert_eq!(reply.receipt, Some(format!("OK-{current}")));
    assert!(reply.result.contains("过期"));
    assert_eq!(l.s.book.jobs["J001"].tokens, 7);
    let jobs: String = l.s.db.query_row(
        "SELECT group_concat(job) FROM receipts JOIN proofs USING(job)",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(jobs, "J002");
    Ok(())
}

#[test]
fn pilot_keeps_the_single_session_and_control_boundary() {
    for (session, action, allowed) in [
        ("pilot", "pause", true),
        ("channel2", "pause", false),
        ("pilot", "switch", false),
        ("pilot", "pause_and_switch", false),
    ] {
        let request = serde_json::from_value(json!({
            "protocol_version":1,"window":"window","request_id":"cmd","session":session,
            "op":ctrl("J001", 1, action)
        }))
        .unwrap();
        assert_eq!(pilot::allowed(&request), allowed);
    }
}

fn archive() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../archive/phase3-24d")
}

#[test]
#[ignore = "requires local phase3-24d archive"]
fn malformed_desktop_batches_have_a_visible_rejection_without_request_identity() -> Result<()> {
    // Match the original window so a stale-window refusal cannot hide a parser regression.
    let export: Value = serde_json::from_slice(&fs::read(archive().join("queue.json"))?)?;
    let window = field(&export["window"][0], "code")?;
    let mut l = new_with_window(window);
    let mut inbox = Inbox::default();
    let dir = l._dir.path();
    let path = archive().join("malformed");
    inbox.scan(&mut l.s, &path, dir, |_| panic!("unstable"))?;
    assert_eq!(inbox.pending.len(), 2);
    for (t, _) in inbox.pending.values_mut() {
        *t -= Duration::from_secs(1);
    }
    for _ in 0..2 {
        inbox.scan(&mut l.s, &path, dir, |s| {
            fs::write(dir.join("QUEUE.md"), prompts::checked_card(s, true)?)?;
            Ok(())
        })?;
    }
    let card = fs::read_to_string(dir.join("QUEUE.md"))?;
    for file in ["batch.txt", "invalid.txt"] {
        let body = fs::read_to_string(path.join(file))?;
        let prefix = body.trim_end().strip_suffix('}').unwrap();
        assert!(serde_json::from_str::<Request>(prefix)?.valid(window));
        assert!(serde_json::from_str::<Request>(&body).is_err());
        let notice = format!("{file} 文件拒绝，格式错误，未登记请求");
        assert_eq!(card.matches(&notice).count(), 1);
    }
    assert_eq!(l.s.book.seq, 2);
    assert!(l.s.book.jobs.is_empty() && !card.contains("同名"));
    assert_eq!(
        l.s.db
            .query_row("SELECT count(*) FROM requests", [], |r| r.get::<_, i64>(0))?,
        0
    );
    Ok(())
}

#[test]
fn frozen_fields_survive_revision_and_stopped_parents_block_children() {
    let mut l = new();
    l.cmd("a", submit("甲"));
    let change = json!({"type":"change","parent":"J001","project":"units","order":order("子"),"replace":["limit"]});
    for key in ["challenge", "delay"] {
        let mut bad = change.clone();
        bad["order"]["steps"][0][key] = if key == "challenge" {
            json!(true)
        } else {
            json!(1)
        };
        assert_eq!(l.cmd(key, bad).result, "关联被拒");
    }
    let mut bad = change;
    bad["order"]["mode"] = json!("B");
    assert_eq!(l.cmd("mode", bad).result, "关联被拒");
    l.cmd("c", child());
    let mut next = l.s.book.clone();
    next.launches = 10;
    assert!(next.claim("window", &l.tools).is_none());
    next.parents(&l.tools);
    l.s.commit("claim", Value::Null, next).unwrap();
    assert_eq!(l.job().phase, Phase::Stopped);
    let j = &l.s.book.jobs["J002"];
    assert_eq!(j.state.phase, Phase::Blocked);
    assert!(j.inherited.is_empty() && j.note.contains("停止"));
}

#[test]
#[ignore = "requires local phase3-24d archive"]
fn replay_shared_window_in_fresh_store() -> Result<()> {
    let source = archive();
    let export: Value = serde_json::from_slice(&fs::read(source.join("queue.json"))?)?;
    let window = field(&export["window"][0], "code")?;
    let mut lab = new_with_window(window);
    let store = &mut lab.s;
    let mut historical = new_with_window(window);
    for event in export["events"].as_array().unwrap() {
        let kind = field(event, "kind")?;
        let d = &event["detail"];
        let mut next = store.book.clone();
        match kind {
            "request" => {
                let name = field(d, "file")?;
                let req = serde_json::from_slice(&fs::read(source.join("requests").join(name))?)?;
                let reply = store.accept(name, req, &lab.tools)?;
                let mut expected = d["reply"].clone();
                if event["seq"] == 32 {
                    assert_eq!(expected["result"], "整批拒绝");
                    expected["batch_errors"] =
                        json!([{"kind":"item","item":2,"field":"limit","step":1}]);
                }
                assert_eq!(json!(reply), expected);
            }
            "claim" => {
                let flight = next.claim(window, &lab.tools);
                assert_eq!(json!(flight), *d);
                next.parents(&lab.tools);
                store.commit(kind, d.clone(), next)?;
            }
            "progress" => {
                let phase = serde_json::from_value(d["phase"].clone())?;
                let refs = if phase == Phase::Verifying {
                    Some((field(d, "contract")?, field(d, "candidate")?))
                } else {
                    None
                };
                next.progress(field(d, "run")?, phase, refs)?;
                store.commit(kind, d.clone(), next)?;
            }
            "finish" => {
                finish_in(&mut next, d, &source.join("runs"))?;
                next.parents(&lab.tools);
                store.commit(kind, d.clone(), next)?;
            }
            "close" => store.commit(kind, d.clone(), next)?,
            _ => panic!("unknown event {kind}"),
        }
        assert_eq!(
            json!(store.book),
            event["snapshot"],
            "event {}",
            event["seq"]
        );
        let card = prompts::checked_card(store, kind != "close")?;
        let old = fs::read_to_string(source.join(format!("cards/{:04}.md", store.book.seq)))?;
        // Loading the committed reply must keep the original rejection. Only
        // re-evaluating the input in a fresh queue produces the new details.
        historical.s.commit(
            kind,
            d.clone(),
            serde_json::from_value(event["snapshot"].clone())?,
        )?;
        let original = prompts::checked_card(&historical.s, kind != "close")?;
        let without_author = original
            .lines()
            .filter(|line| !line.starts_with("本步指定作者 "))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(without_author, old.trim_end());
        assert_eq!(
            card,
            original.replace(
                "整批拒绝",
                "整批拒绝（第 2 项第 1 步的 limit 应为 3 至 99）"
            )
        );
    }
    assert_eq!(store.book.launches, 5);
    println!("{} committed events replayed", store.book.seq);
    Ok(())
}

#[test]
#[ignore = "requires local phase3-24d archive"]
fn checkpoint_forks_do_not_affect_the_live_archive() -> Result<()> {
    let source = archive();
    let data: Value = serde_json::from_slice(&fs::read(source.join("queue.json"))?)?;
    let snapshot = |n: usize| {
        serde_json::from_value::<Book>(data["events"][n - 1]["snapshot"].clone()).unwrap()
    };
    let mut l = new();
    let mut paused = snapshot(16);
    let proof = &mut paused.jobs.get_mut("J001").unwrap().proofs[0];
    assert!(intact_in(proof, &source.join("runs")));
    proof.diff.push('0');
    assert!(!intact_in(proof, &source.join("runs")));
    let corrupt = ready(&paused);
    assert!(corrupt.corrupt.iter().any(|id| id == "J001"));
    let resume = serde_json::from_value(ctrl("J001", 6, "resume"))?;
    paused.receive(&resume, &corrupt);
    assert_eq!(paused.jobs["J001"].state.phase, Phase::Blocked);
    assert_eq!(paused.ready, ["J002", "J003"]);
    let mut no_bridge = snapshot(16);
    l.tools.b = false;
    no_bridge.receive(&resume, &l.tools);
    assert_eq!(no_bridge.jobs["J001"].state.phase, Phase::Paused);
    assert_eq!(no_bridge.ready, ["J002", "J003"]);
    let mut step_first = snapshot(16);
    let cancel = serde_json::from_value(ctrl("J001", 6, "cancel"))?;
    step_first.receive(&cancel, &l.tools);
    let job = &step_first.jobs["J001"];
    assert_eq!(job.state.phase, Phase::Cancelled);
    assert!(job.receipt.is_none());
    assert_eq!(job.proofs, snapshot(16).jobs["J001"].proofs);
    let mut unknown = snapshot(41);
    let run = unknown.active.as_ref().unwrap().run.clone();
    unknown.recovered(&run, false, 0)?;
    assert!(unknown.frozen && unknown.claim("window", &l.tools).is_none());
    assert_eq!(unknown.jobs["J003"].state.phase, Phase::Blocked);
    assert!(unknown.jobs["J003"].receipt.is_none());
    Ok(())
}

#[test]
fn pure_orders_keep_mode_and_card_reads_do_not_deliver() -> Result<()> {
    // This stops at the in-memory scheduler and its disposable SQLite store. No worker.
    let mut lab = new();
    let request = |session: &str, id: &str, mode: &str| {
        serde_json::from_value(json!({
            "protocol_version":1, "window":"window", "session":session, "request_id":id,
            "op":{"type":"submit","order":{"name":"project_pure", "text":"project/pure",
                  "mode":mode,"steps":[{"limit":6}]}}
        }))
        .unwrap()
    };
    for (id, mode, other, job) in [("a", "A", "B", "J001"), ("b", "B", "A", "J002")] {
        assert!(!pilot::allowed(&request("workbuddy", id, mode)));
        let original = request("pilot", id, mode);
        assert!(pilot::allowed(&original));
        let first = lab.s.accept(&format!("{id}.txt"), original, &lab.tools)?;
        assert_eq!(first.result, "已受理");
        assert_eq!(first.jobs, [job]);
        assert!(first.receipt.is_none());
        let mut again = |m| {
            lab.s.accept(
                &format!("{id}-{m}.txt"),
                request("pilot", id, m),
                &lab.tools,
            )
        };
        assert_eq!(again(mode)?, first);
        assert_eq!(again(other)?.result, "请求冲突");
    }
    assert_eq!(lab.s.book.ready, ["J001", "J002"]);
    assert_eq!(lab.s.book.jobs.len(), 2);
    let queued = pilot::pilot_card(&lab.s, true)?;
    for (id, job, mode, author) in [
        ("a", "J001", Mode::A, "Codex，授权程序写入"),
        ("b", "J002", Mode::B, "CodeBuddy，Codex 主控复核"),
    ] {
        assert!(queued.contains(&format!("{job}「project_pure」 排队中")));
        assert!(queued.contains(&format!("{id} 已受理 {job} v1")));
        if mode == Mode::B {
            let mut unavailable = lab.s.book.clone();
            lab.tools.b = false;
            assert!(unavailable.claim("window", &lab.tools).is_none());
            assert_eq!(unavailable.jobs[job].state.phase, Phase::Paused);
            lab.tools.b = true;
        }
        let run = lab.claim();
        let active = lab.s.book.active.as_ref().unwrap();
        assert_eq!(active.job, job);
        assert_eq!(active.mode, mode);
        let before = (json!(lab.s.book), lab.s.db.total_changes());
        let card = pilot::pilot_card(&lab.s, true)?;
        assert!(card.contains(&format!("本步指定作者 {author}")));
        assert!(card.contains(&format!("{job}「project_pure」 执行中 v2 · 当前 {mode:?} ")));
        assert_eq!(pilot::pilot_card(&lab.s, true)?, card);
        assert_eq!(before, (json!(lab.s.book), lab.s.db.total_changes()));

        lab.verify();
        assert_eq!(
            lab.cmd(&format!("stop{id}"), ctrl(job, 2, "cancel")).result,
            "取消中"
        );
        let late = json!({"run":run,"status":"pass","tokens":0});
        let mut next = lab.s.book.clone();
        finish_in(&mut next, &late, lab._dir.path())?;
        lab.s.commit("finish", late.clone(), next)?;
        assert!(finish_in(&mut lab.s.book, &late, lab._dir.path()).is_err());
        let j = &lab.s.book.jobs[job];
        assert_eq!(j.state.phase, Phase::Cancelled);
        assert!(j.receipt.is_none() && j.proofs.is_empty() && j.tokens == 0);
    }
    let counts: (i64, i64, i64) = lab.s.db.query_row(
        "SELECT (SELECT COUNT(*) FROM attempts), (SELECT COUNT(*) FROM receipts), (SELECT COUNT(*) FROM proofs)",
        [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    assert_eq!(counts, (2, 0, 0));
    Ok(())
}

#[test]
fn worker_signals_completion_after_the_last_progress_event() {
    let (send, release) = mpsc::channel();
    let worker = Worker::start(move |tx| {
        tx.send(json!("last")).unwrap();
        drop(tx);
        release.recv().unwrap();
        Ok(json!("result"))
    });
    assert_eq!(worker.events.recv().unwrap(), "last");
    assert_eq!(worker.events.try_recv(), Err(mpsc::TryRecvError::Empty));
    send.send(()).unwrap();
    assert!(worker.events.recv().is_err());
    assert_eq!(worker.handle.join().unwrap().unwrap(), "result");
    let failed = Worker::start(|_| panic!("worker stopped"));
    assert!(failed.events.recv().is_err());
    assert!(failed.handle.join().is_err());
}

#[test]
fn task_status_only_reports_the_requested_job_and_committed_result() -> Result<()> {
    use crate::pilot::task_status;
    let mut lab = new();
    let mut scoped = submit("private");
    scoped["order"]["mode"] = json!("B");
    lab.cmd("first", scoped);
    lab.cmd("second", submit("private"));
    let view = |l: &Lab| json!({"window":"window","book":l.s.book,"open":true,"card":"private"});
    let read = |l: &Lab, id: &str| task_status(view(l), "window", id);
    assert!(task_status(view(&lab), "other", "J001").is_err());
    for invalid in ["private", "J1", "J001 ", "J003", ""] {
        assert!(read(&lab, invalid).is_err());
    }
    assert_eq!(
        read(&lab, "J001")?,
        json!({
            "window":"window", "seq":2, "open":true, "job_id":"J001", "control_version":1,
            "phase":"Queued", "mode":"B", "author":null, "pause_pending":false,
            "accepted_steps":0, "total_steps":1, "tokens":0, "result_available":false, "receipt":null
        })
    );
    let run = lab.claim();
    let active = read(&lab, "J001")?;
    assert_eq!(active["author"], "CodeBuddy");
    assert_eq!(active["control_version"], 2);
    assert!(!active.to_string().contains("private"));
    assert!(!active.to_string().contains("J002"));
    assert_eq!(read(&lab, "J002")?["author"], Value::Null);
    lab.verify();
    let pending = read(&lab, "J001")?;
    assert_eq!(pending["phase"], "Verifying");
    assert_eq!(pending["result_available"], false);
    assert_eq!(pending["receipt"], Value::Null);
    lab.done(false);
    let before = (view(&lab), lab.s.db.total_changes());
    let delivered = read(&lab, "J001")?;
    assert_eq!(delivered["result_available"], true);
    assert_eq!(delivered["receipt"], format!("OK-{run}"));
    assert_eq!(delivered["author"], Value::Null);
    assert_eq!(read(&lab, "J001")?, delivered);
    assert_eq!(before, (view(&lab), lab.s.db.total_changes()));
    for (id, receipt) in [
        ("J001", Value::Null),
        ("J001", json!("OK-other")),
        ("J002", json!("OK-early")),
    ] {
        let mut invalid = view(&lab);
        invalid["book"]["jobs"][id]["receipt"] = receipt;
        assert!(task_status(invalid, "window", id).is_err());
    }

    let run = lab.claim();
    assert_eq!(read(&lab, "J002")?["author"], "Codex");
    lab.cmd("cancel", ctrl("J002", 2, "cancel"));
    assert_eq!(read(&lab, "J002")?["result_available"], false);
    let mut blocked = lab.s.book.clone();
    blocked.recovered(&run, false, 0)?;
    let isolated = task_status(
        json!({"window":"window","book":blocked,"open":false}),
        "window",
        "J002",
    )?;
    assert_eq!(isolated["phase"], "Blocked");
    assert_eq!(isolated["result_available"], false);
    let late = json!({"run":run,"status":"pass","tokens":7});
    let mut next = lab.s.book.clone();
    finish_in(&mut next, &late, lab._dir.path())?;
    lab.s.commit("finish", late, next)?;
    let cancelled = read(&lab, "J002")?;
    assert_eq!(cancelled["phase"], "Cancelled");
    assert_eq!(cancelled["result_available"], true);
    assert_eq!(cancelled["tokens"], 7);
    assert_eq!(cancelled["receipt"], Value::Null);
    Ok(())
}
