use super::*;
use rusqlite::{Connection, params};
use superloop_app::desk::Reply;
use superloop_contracts::desk::Request;

pub(crate) struct Store {
    pub db: Connection,
    pub window: String,
    pub book: Book,
}

impl Store {
    pub fn open(path: &Path, window: String) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch("PRAGMA synchronous=FULL;
    CREATE TABLE window(code TEXT PRIMARY KEY, pid INTEGER, opened INTEGER);
    CREATE TABLE requests(id TEXT PRIMARY KEY,payload TEXT,reply TEXT);
    CREATE TABLE events(seq INTEGER PRIMARY KEY,ts INTEGER,kind TEXT,detail TEXT,snapshot TEXT);
    CREATE TABLE jobs(id TEXT PRIMARY KEY,version INTEGER,phase TEXT,state TEXT);
    CREATE TABLE deliveries(file TEXT PRIMARY KEY,seq INTEGER,request TEXT,session TEXT,result TEXT);
    CREATE TABLE proofs(job TEXT,step INTEGER,run TEXT UNIQUE,proof TEXT,PRIMARY KEY(job,step));
    CREATE TABLE receipts(job TEXT PRIMARY KEY,receipt TEXT UNIQUE);
    CREATE TABLE attempts(run TEXT PRIMARY KEY,job TEXT,step INTEGER,mode TEXT,spec TEXT,started INTEGER,finished INTEGER,result TEXT);
    CREATE UNIQUE INDEX single_active ON attempts((1)) WHERE finished IS NULL;")?;
        db.execute(
            "INSERT INTO window VALUES(?1,?2,?3)",
            params![window, std::process::id(), now()],
        )?;
        Ok(Self {
            db,
            window,
            book: Book::default(),
        })
    }

    pub fn commit(&mut self, kind: &str, detail: Value, mut next: Book) -> Result<()> {
        let prior = self.book.seq;
        next.seq = prior + 1;
        let seq = i64::try_from(next.seq)?;
        let tx = self.db.transaction()?;
        ensure!(tx.execute("INSERT INTO events SELECT ?1,?2,?3,?4,?5 WHERE (SELECT coalesce(max(seq),0) FROM events)=?6",
       params![seq,now(),kind,detail.to_string(),serde_json::to_string(&next)?,seq-1])?==1,"队列版本冲突");
        if kind == "request" {
            if detail["first"] == true {
                tx.execute(
                    "INSERT INTO requests VALUES(?1,?2,?3)",
                    params![
                        detail["id"].as_str(),
                        detail["op"].to_string(),
                        detail["reply"].to_string()
                    ],
                )?;
            }
            tx.execute(
                "INSERT INTO deliveries VALUES(?1,?2,?3,?4,?5)",
                params![
                    detail["file"].as_str(),
                    seq,
                    detail["id"].as_str(),
                    detail["session"].as_str(),
                    detail["reply"].to_string()
                ],
            )?;
        }
        if let Some(f) = &next.active
            && self.book.active.is_none()
        {
            tx.execute(
                "INSERT INTO attempts(run,job,step,mode,spec,started) VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    f.run,
                    f.job,
                    i64::try_from(f.step)?,
                    format!("{:?}", f.mode),
                    serde_json::to_string(f)?,
                    seq
                ],
            )?;
        }
        if let Some(f) = &self.book.active
            && next.active.is_none()
        {
            ensure!(
                tx.execute(
                    "UPDATE attempts SET finished=?1,result=?2 WHERE run=?3 AND finished IS NULL",
                    params![seq, detail.to_string(), f.run]
                )? == 1
            );
        }
        for (id, j) in &next.jobs {
            ensure!(
                j.state.accepted as usize == j.proofs.len()
                    && j.receipt.is_some() == j.state.success
            );
            let old = self.book.jobs.get(id);
            let previous = old.map_or(0, |v| v.proofs.len());
            ensure!(
                previous <= j.proofs.len()
                    && old.is_none_or(|v| v.proofs == j.proofs[..previous]
                        && (v.receipt.is_none() || v.receipt == j.receipt))
            );
            let record = serde_json::to_string(j)?;
            if old.map(serde_json::to_string).transpose()?.as_ref() == Some(&record) {
                continue;
            }
            tx.execute("INSERT INTO jobs VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET version=excluded.version,phase=excluded.phase,state=excluded.state",params![id,i64::try_from(j.state.control)?,j.label(),record])?;
            for (n, p) in j.proofs.iter().enumerate().skip(previous) {
                tx.execute(
                    "INSERT INTO proofs VALUES(?1,?2,?3,?4)",
                    params![id, (n + 1) as i64, p.run, serde_json::to_string(p)?],
                )?;
            }
            if let Some(receipt) = &j.receipt
                && old.is_none_or(|v| v.receipt.is_none())
            {
                ensure!(j.proofs.len() == previous + 1 && j.proofs.len() == j.order.steps.len());
                tx.execute("INSERT INTO receipts VALUES(?1,?2)", params![id, receipt])?;
            }
        }
        tx.commit()?;
        self.book = next;
        Ok(())
    }

    pub fn accept(&mut self, file: &str, r: Request, ready: &Ready) -> Result<Reply> {
        use rusqlite::OptionalExtension;
        ensure!(r.valid(&self.window), "收件协议或窗口不符");
        let op = serde_json::to_value(&r.op)?;
        let prior: Option<(String, String)> = self
            .db
            .query_row(
                "SELECT payload,reply FROM requests WHERE id=?1",
                [&r.request_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let first = prior.is_none();
        let mut next = self.book.clone();
        let reply = match prior {
            Some((old, original)) if serde_json::from_str::<Value>(&old)? == op => {
                serde_json::from_str(&original)?
            }
            Some(_) => Reply::empty("请求冲突"),
            None => next.receive(&r.op, ready),
        };
        self.commit("request",json!({"file":file,"id":r.request_id,"session":r.session,"op":op,"first":first,"reply":reply}),next)?;
        Ok(reply)
    }

    pub fn view(&self, open: bool) -> Result<String> {
        use std::fmt::Write;
        let book = &self.book;
        let status = if open && !book.frozen {
            "可派单"
        } else {
            "入口关闭，仅可查询"
        };
        let mut s = format!(
            "# Superloop 3.24d · {status}\n窗口 {} · 事件 {} · 执行位 {} · 队列 {:?}\n",
            self.window,
            book.seq,
            book.active.as_ref().map_or("空闲", |f| f.run.as_str()),
            book.ready
        );
        for (id, j) in &book.jobs {
            let current = &j.state;
            let active = book.active.as_ref().filter(|f| &f.job == id);
            let executing = active
                .map(|f| format!("{:?} 第{}步 尝试{}", f.mode, f.step, f.attempt))
                .unwrap_or_else(|| "无".into());
            let next = if j.receipt.is_some() || current.cancelled {
                "无".into()
            } else {
                current
                    .next
                    .map_or_else(|| "未变".into(), |m| format!("{m:?}"))
            };
            writeln!(
                &mut s,
                "\n{id}「{}」 {}{} v{} · 当前 {} · 下步 {} · 已验收 {}/{} · 回执 {} · 已计量 {} token",
                j.order.name,
                j.label(),
                if current.pause { "，待暂停" } else { "" },
                current.control,
                executing,
                next,
                j.proofs.len(),
                j.order.steps.len(),
                j.receipt.as_deref().unwrap_or("无"),
                j.tokens
            )?;
            writeln!(
                &mut s,
                "{} · 父版 {} · 继承凭证 {} · 范围 {} · 限额 {:?}",
                j.note,
                j.parent.as_deref().unwrap_or("无"),
                j.inherited.len(),
                j.order.text.strip_prefix("project/").unwrap_or("units.py"),
                j.order.steps.iter().map(|s| s.limit).collect::<Vec<_>>()
            )?;
            if let Some(flight) = active {
                let author = match flight.mode {
                    superloop_core::Mode::A => "Codex，授权程序写入",
                    superloop_core::Mode::B => "CodeBuddy，Codex 主控复核",
                };
                writeln!(&mut s, "本步指定作者 {author}")?;
            }
            for p in &j.proofs {
                writeln!(
                    &mut s,
                    "已通过 {} · 候选 {} · 补丁 {}",
                    p.run,
                    &p.candidate[..12],
                    &p.diff[..12]
                )?;
            }
        }
        writeln!(&mut s, "\n## 最近投递结果，原请求答复不代表当前状态")?;
        let mut stmt = self
            .db
            .prepare("SELECT request,result,file FROM deliveries ORDER BY seq DESC LIMIT 16")?;
        for row in stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })? {
            let (id, body, file) = row?;
            let r: Reply = serde_json::from_str(&body)?;
            writeln!(
                &mut s,
                "{id} {r} {} {} · {file}",
                r.jobs.join(","),
                r.version.map_or_else(String::new, |v| format!("v{v}"))
            )?;
        }
        let mut rejected = self.db.prepare(
            "SELECT seq,detail FROM events WHERE kind='reject' ORDER BY seq DESC LIMIT 8",
        )?;
        let mut rows = rejected.query([])?;
        while let Some(row) = rows.next()? {
            let detail: Value = serde_json::from_str(&row.get::<_, String>(1)?)?;
            // Historical events did not record the cause. Preserve their exact
            // card bytes for read-only restore and audit.
            let reason = match detail.get("reason") {
                None => "格式或窗口无效",
                Some(code) => match serde_json::from_value(code.clone())? {
                    FileRejection::Format => "格式错误",
                    FileRejection::Window => "窗口无效",
                    FileRejection::Protocol => "协议版本或标识无效",
                    FileRejection::Policy => "试用入口不允许该请求",
                },
            };
            writeln!(
                &mut s,
                "事件 {} · {} 文件拒绝，{reason}，未登记请求",
                row.get::<_, i64>(0)?,
                field(&detail, "file")?
            )?;
        }
        Ok(s)
    }
}
