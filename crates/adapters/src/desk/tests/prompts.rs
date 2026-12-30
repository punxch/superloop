// Offline 3.24d protocol tests. Use the real inbox and card renderer with a
// disposable store. Never invoke drive(), publish to the desktop, or run a worker.
use super::*;

const REJECTION: &str = "文件拒绝，格式错误，未登记请求";

/// Both the fresh fixtures and the archived replay exercise this check. Use the
/// committed flight (not the original order or next mode) to locate the author.
pub(super) fn checked_card(s: &Store, open: bool) -> Result<String> {
    let before = (json!(s.book), s.db.total_changes());
    let snapshot: String = s.db.query_row(
        "SELECT snapshot FROM events ORDER BY seq DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(serde_json::from_str::<Value>(&snapshot)?, before.0);
    let card = s.view(open)?;
    assert_eq!(s.view(open)?, card);
    assert_eq!(before, (json!(s.book), s.db.total_changes()));
    assert!(
        card.lines()
            .nth(1)
            .unwrap()
            .starts_with(&format!("窗口 {} · 事件 {} · ", s.window, s.book.seq))
    );
    let lines: Vec<_> = card.lines().collect();
    let authors: Vec<_> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.starts_with("本步指定作者 "))
        .collect();
    if let Some(f) = &s.book.active {
        let author = match f.mode {
            Mode::A => "本步指定作者 Codex，授权程序写入",
            Mode::B => "本步指定作者 CodeBuddy，Codex 主控复核",
        };
        let index = lines
            .iter()
            .position(|l| l.starts_with(&format!("{}「", f.job)))
            .unwrap();
        assert!(lines[index].contains(&format!(
            "当前 {:?} 第{}步 尝试{}",
            f.mode, f.step, f.attempt
        )));
        assert_eq!(authors, [(index + 2, &author)]);
    } else {
        assert!(authors.is_empty());
    }
    Ok(card)
}

fn batch(id: &str, limit: u8) -> Value {
    let mut second = order("乙");
    second["mode"] = json!("B");
    second["steps"][0]["limit"] = json!(limit);
    json!({"protocol_version":1, "session":"fixture", "window":"window","request_id":id,
        "op":{"type":"batch","items":[order("甲"),second]}})
}

// Only the publication destination is replaced. Advance the stable-file timer
// directly so the checks do not depend on scheduler delays.
fn scan(lab: &mut Lab, inbox: &mut Inbox, file: &str, bytes: &[u8]) -> Result<String> {
    let dir = lab._dir.path();
    let input = dir.join("inbox");
    fs::create_dir_all(&input)?;
    fs::create_dir_all(dir.join("requests"))?;
    File::create_new(input.join(file))?.write_all(bytes)?;
    let previous = lab.s.book.seq;
    inbox.scan(&mut lab.s, &input, dir, |_| panic!("unstable submission"))?;
    assert_eq!(lab.s.book.seq, previous);
    inbox.pending.get_mut(file).unwrap().0 -= Duration::from_secs(1);
    let card_path = dir.join(format!("{}.md", previous + 1));
    inbox.scan(&mut lab.s, &input, dir, |s| {
        File::create_new(&card_path)?.write_all(checked_card(s, true)?.as_bytes())?;
        Ok(())
    })?;
    assert_eq!(lab.s.book.seq, previous + 1);
    let changes = lab.s.db.total_changes();
    inbox.scan(&mut lab.s, &input, dir, |_| panic!("duplicate intake"))?;
    assert_eq!(lab.s.db.total_changes(), changes);
    let card = fs::read_to_string(card_path)?;
    assert_eq!(card, checked_card(&lab.s, true)?);
    Ok(card)
}

fn counts(s: &Store) -> Result<[i64; 6]> {
    Ok(s.db.query_row(
        "SELECT (SELECT count(*) FROM requests), (SELECT count(*) FROM deliveries),
         (SELECT count(*) FROM jobs), (SELECT count(*) FROM attempts),
         (SELECT count(*) FROM proofs), (SELECT count(*) FROM receipts)",
        [],
        |r| {
            Ok([
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ])
        },
    )?)
}

#[test]
fn file_rejects_business_refusal_and_atomic_control_are_distinct() -> Result<()> {
    let mut lab = new();
    let mut inbox = Inbox::default();
    // Both archived files had a trailing brace. A bad item in one of them
    // cannot be evaluated until JSON parsing succeeds.
    let mut samples = vec![];
    for (id, limit) in [("syntaxLow", 0), ("syntaxValid", 7)] {
        let mut raw = serde_json::to_vec(&batch(id, limit))?;
        raw.push(b'}');
        samples.push((format!("{id}.txt"), raw));
    }
    let mut stale = batch("wrongWindow", 7);
    stale["window"] = json!("closed");
    samples.push(("old.txt".into(), serde_json::to_vec(&stale)?));
    for (file, bytes) in &samples {
        let card = scan(&mut lab, &mut inbox, file, bytes)?;
        let (kind, detail): (String, String) = lab.s.db.query_row(
            "SELECT kind,detail FROM events ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        assert_eq!(kind, "reject");
        let (code, reason) = if file == "old.txt" {
            ("window", "窗口无效")
        } else {
            ("format", "格式错误")
        };
        assert_eq!(
            serde_json::from_str::<Value>(&detail)?,
            json!({"file":file, "reason":code})
        );
        let notice = format!(
            "事件 {} · {file} 文件拒绝，{reason}，未登记请求",
            lab.s.book.seq
        );
        assert_eq!(card.lines().filter(|line| *line == notice).count(), 1);
        assert!(!card.contains("尚未确认") && !card.contains("逐项限幅再求和"));
        assert!(!lab._dir.path().join("requests").join(file).exists());
        assert_eq!(counts(&lab.s)?, [0; 6]);
    }
    let refused = scan(
        &mut lab,
        &mut inbox,
        "range.txt",
        &serde_json::to_vec(&batch("low", 0))?,
    )?;
    assert!(refused.lines().any(|l| {
        l.starts_with("low 整批拒绝（第 2 项第 1 步的 limit 应为 3 至 99）")
            && l.ends_with(" · range.txt")
    }));
    assert!(lab.s.book.jobs.is_empty() && lab.s.book.ready.is_empty());
    assert_eq!(counts(&lab.s)?, [1, 1, 0, 0, 0, 0]);
    let control = batch("fresh", 7);
    let mut pilot_request: Request = serde_json::from_value(control.clone())?;
    pilot_request.session = "pilot".into();
    assert!(pilot_request.valid("window") && !pilot::allowed(&pilot_request));
    let card = scan(
        &mut lab,
        &mut inbox,
        "accepted.txt",
        &serde_json::to_vec(&control)?,
    )?;
    assert!(card.contains("fresh 整批已受理 J001,J002 v1 · accepted.txt"));
    assert_eq!(card.matches(REJECTION).count(), 2);
    assert_eq!(card.matches("文件拒绝，窗口无效，未登记请求").count(), 1);
    assert_eq!(lab.s.book.ready, ["J001", "J002"]);
    assert_eq!(counts(&lab.s)?, [2, 2, 2, 0, 0, 0]);
    for (id, file, expected, jobs) in [
        ("low", "range.txt", "整批拒绝", json!([])),
        (
            "fresh",
            "accepted.txt",
            "整批已受理",
            json!(["J001", "J002"]),
        ),
    ] {
        let (reply, result, event): (String, String, String) = lab.s.db.query_row(
            "SELECT r.reply,d.result,e.detail FROM requests r JOIN deliveries d ON r.id=d.request
             JOIN events e ON d.seq=e.seq WHERE r.id=?1 AND d.file=?2 AND e.kind='request'",
            [id, file],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let answer = serde_json::from_str::<Value>(&reply)?;
        let detail = serde_json::from_str::<Value>(&event)?;
        assert_eq!(answer, serde_json::from_str::<Value>(&result)?);
        assert_eq!(answer, detail["reply"]);
        assert_eq!(answer["result"], expected);
        assert_eq!(answer["jobs"], jobs);
        assert!(answer["receipt"].is_null());
        assert_eq!(detail["file"], file);
        let archived: Value =
            serde_json::from_slice(&fs::read(lab._dir.path().join("requests").join(file))?)?;
        assert_eq!(archived["request_id"], id);
    }
    // Simulate the two reservations in order. No model, proof, usage or receipt.
    for (index, job) in ["J001", "J002"].into_iter().enumerate() {
        let run = lab.claim();
        let flight = lab.s.book.active.as_ref().unwrap();
        assert_eq!(flight.job, job);
        assert_eq!(json!(flight.mode), control["op"]["items"][index]["mode"]);
        assert_eq!(flight.spec.limit, if index == 0 { 13 } else { 7 });
        checked_card(&lab.s, true)?;
        lab.verify();
        checked_card(&lab.s, true)?;
        assert_eq!(
            lab.cmd(&format!("stop{index}"), ctrl(job, 2, "cancel"))
                .result,
            "取消中"
        );
        checked_card(&lab.s, true)?;
        let mut next = lab.s.book.clone();
        next.recovered(&run, true, 0)?;
        lab.s.commit(
            "finish",
            json!({"run":run,"status":"cancelled","tokens":0}),
            next,
        )?;
        checked_card(&lab.s, true)?;
    }
    assert_eq!(counts(&lab.s)?, [4, 4, 2, 2, 0, 0]);
    assert!(
        lab.s
            .book
            .jobs
            .values()
            .all(|j| j.state.phase == Phase::Cancelled && j.tokens == 0)
    );
    assert!(checked_card(&lab.s, false)?.contains("入口关闭，仅可查询"));
    Ok(())
}

#[test]
fn older_refusals_leave_the_card_but_not_the_ledger() -> Result<()> {
    let mut lab = new();
    let mut inbox = Inbox::default();
    for i in 1..=9 {
        scan(&mut lab, &mut inbox, &format!("syntax{i}.txt"), b"}")?;
    }
    for i in 1..=17 {
        let message = serde_json::to_vec(&batch(&format!("bad{i}"), 0))?;
        scan(&mut lab, &mut inbox, &format!("item{i}.txt"), &message)?;
    }
    let card = checked_card(&lab.s, false)?;
    assert_eq!(card.matches(REJECTION).count(), 8);
    assert_eq!(card.matches("整批拒绝").count(), 16);
    for (prefix, end) in [("syntax", 9), ("item", 17)] {
        for i in 1..=end {
            assert_eq!(card.contains(&format!(" · {prefix}{i}.txt")), i > 1);
        }
    }
    assert_eq!(counts(&lab.s)?, [17, 17, 0, 0, 0, 0]);
    let events: i64 = lab
        .s
        .db
        .query_row("SELECT count(*) FROM events", [], |row| row.get(0))?;
    assert_eq!(events, 26);
    Ok(())
}

#[test]
fn bad_input_never_supplies_its_own_reason() -> Result<()> {
    let mut lab = new();
    let mut inbox = Inbox::default();
    for (file, key, reason) in [
        ("shape.txt", "private_key", "格式错误"),
        ("window.txt", "window", "窗口无效"),
        ("protocol.txt", "protocol_version", "协议版本或标识无效"),
    ] {
        let mut request = batch("example", 6);
        request["op"]["items"][0]["text"] = json!("private_body");
        request[key] = if key == "protocol_version" {
            json!(2)
        } else {
            json!("private_value")
        };
        let card = scan(&mut lab, &mut inbox, file, &serde_json::to_vec(&request)?)?;
        assert!(card.contains(&format!("{file} 文件拒绝，{reason}，未登记请求")));
        let detail: String = lab.s.db.query_row(
            "SELECT detail FROM events ORDER BY seq DESC LIMIT 1",
            [],
            |row| row.get(0),
        )?;
        for text in [card, detail] {
            assert!(!text.contains("private_") && !text.contains("example"));
        }
    }
    assert_eq!(counts(&lab.s)?, [0; 6]);
    Ok(())
}

#[test]
fn batch_diagnostics_follow_the_original_reply_without_echoing_values() -> Result<()> {
    let mut lab = new();
    let mut inbox = Inbox::default();
    let mut req = batch("example", 7);
    let items = &mut req["op"]["items"];
    items[0]["name"] = json!("private_name!");
    items[0]["text"] = json!("private_body\nsecond line");
    items[1]["steps"] = json!([{"limit":5},{"limit":0,"delay":181,"challenge":true}]);
    let bytes = serde_json::to_vec(&req)?;
    let first = scan(&mut lab, &mut inbox, "first.txt", &bytes)?;
    for place in [
        "第 1 项的 name",
        "第 1 项的 text",
        "第 2 项第 2 步的 limit",
        "第 2 项第 2 步的 delay",
        "第 2 项第 2 步的 challenge",
    ] {
        assert!(first.contains(place), "missing diagnostic for {place}");
    }
    let original: String = lab
        .s
        .db
        .query_row("SELECT reply FROM requests", [], |row| row.get(0))?;
    assert!(!first.contains("private_") && !original.contains("private_"));
    assert!(!first.contains("逐项限幅再求和"));
    let answer: Value = serde_json::from_str(&original)?;
    assert_eq!(answer["result"], "整批拒绝");
    assert_eq!(answer["batch_errors"].as_array().unwrap().len(), 5);
    let again = scan(&mut lab, &mut inbox, "again.txt", &bytes)?;
    assert_eq!(again.matches("第 2 项第 2 步的 limit").count(), 2);
    assert_eq!(counts(&lab.s)?, [1, 2, 0, 0, 0, 0]);
    let conflict = scan(
        &mut lab,
        &mut inbox,
        "changed.txt",
        &serde_json::to_vec(&batch("example", 7))?,
    )?;
    assert!(conflict.contains("example 请求冲突"));
    assert_eq!(conflict.matches("第 2 项第 2 步的 limit").count(), 2);
    assert_eq!(counts(&lab.s)?, [1, 3, 0, 0, 0, 0]);
    Ok(())
}

#[test]
fn batch_bounds_and_step_count_reject_before_any_insertion() -> Result<()> {
    let mut lab = new();
    let mut inbox = Inbox::default();
    for (id, count) in [("empty", 0), ("large", 9)] {
        let mut req = batch(id, 5);
        req["op"]["items"] = json!(vec![order("demo"); count]);
        let card = scan(
            &mut lab,
            &mut inbox,
            &format!("{id}.txt"),
            &serde_json::to_vec(&req)?,
        )?;
        assert!(card.contains(&format!("{id} 整批拒绝（items 应包含 1 至 8 项）")));
    }
    let mut invalid = batch("steps", 5);
    invalid["op"]["items"][0]["steps"] = json!([]);
    invalid["op"]["items"][1]["steps"] = json!(vec![json!({"limit":5}); 5]);
    let card = scan(
        &mut lab,
        &mut inbox,
        "steps.txt",
        &serde_json::to_vec(&invalid)?,
    )?;
    for pos in 1..=2 {
        assert!(card.contains(&format!("第 {pos} 项的 steps 应包含 1 至 4 步")));
    }
    assert_eq!(counts(&lab.s)?, [3, 3, 0, 0, 0, 0]);

    // Check the separate window bound without launching any of the accepted jobs.
    for index in 0..4 {
        let len = if index == 3 { 7 } else { 8 };
        let op = json!({"type":"batch", "items":vec![order("demo");len]});
        assert_eq!(lab.cmd(&format!("group{index}"), op).jobs.len(), len);
    }
    let prior = json!(lab.s.book.jobs);
    let card = scan(
        &mut lab,
        &mut inbox,
        "capacity.txt",
        &serde_json::to_vec(&batch("capacity", 5))?,
    )?;
    assert!(card.contains("capacity 整批拒绝（加入整批后将超过窗口上限 32 项）"));
    assert_eq!(json!(lab.s.book.jobs), prior);
    assert_eq!(counts(&lab.s)?, [8, 8, 31, 0, 0, 0]);
    Ok(())
}

#[test]
fn incomplete_input_waits_before_reporting_format_error() -> Result<()> {
    let mut lab = new();
    let mut inbox = Inbox::default();
    let dir = lab._dir.path();
    let input = dir.join("inbox");
    fs::create_dir(&input)?;
    // A known field truncated within its value produces EOF. An unknown key
    // is already a definite format error under deny_unknown_fields.
    fs::write(input.join("partial.txt"), b"{\"window\":\"private_value")?;
    for _ in 0..2 {
        inbox.scan(&mut lab.s, &input, dir, |_| panic!("premature rejection"))?;
        inbox.pending.get_mut("partial.txt").unwrap().0 -= Duration::from_secs(3);
    }
    assert_eq!(lab.s.book.seq, 0);
    inbox.scan(&mut lab.s, &input, dir, |_| Ok(()))?;
    let card = checked_card(&lab.s, true)?;
    assert!(card.contains("partial.txt 文件拒绝，格式错误，未登记请求"));
    assert!(!card.contains("private_value"));
    assert_eq!(counts(&lab.s)?, [0; 6]);
    Ok(())
}

#[test]
fn old_batch_reply_is_not_rewritten_on_duplicate() -> Result<()> {
    let mut lab = new();
    let req: Request = serde_json::from_value(batch("old", 0))?;
    let reply = json!({"result":"整批拒绝","version":null,"jobs":[],"receipt":null});
    let event = json!({"file":"old.txt","session":"fixture","id":"old","first":true,"op":req.op,"reply":reply});
    lab.s.commit("request", event, lab.s.book.clone())?;
    let duplicate = lab.s.accept("same.txt", req, &lab.tools)?;
    assert_eq!(json!(duplicate), reply);
    let card = checked_card(&lab.s, true)?;
    assert_eq!(card.matches("整批拒绝").count(), 2);
    assert!(!card.contains("limit"));
    assert_eq!(counts(&lab.s)?, [1, 2, 0, 0, 0, 0]);
    Ok(())
}
