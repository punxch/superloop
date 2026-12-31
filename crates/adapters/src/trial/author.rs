use super::*;
use Fact::*;

fn ns(seconds: i64, nanos: i64) -> i64 {
    seconds * 1_000_000_000 + nanos
}

impl Lab {
    pub(super) fn permit(&self, mode: Mode) -> Result<Value> {
        let (op, call) = self.ids();
        let (step, attempt) = self.step_ids();
        let target = fs::symlink_metadata(self.path.join("repo/units.py"))?;
        let public = fs::symlink_metadata(self.path.join("repo/check.py"))?;
        ensure!(
            self.state.phase == Phase::Running
                && self.state.mode == Some(mode)
                && !self.state.grant_used
        );
        let mut permit = json!({
       "job_id":self.job,"step_id":step,"attempt_id":attempt,"epoch":self.state.epoch,
       "operation_id":op,"call_id":call,"mode":mode,"files":["units.py"],"expires":now()/1_000_000+360,
       "contract_ref":self.contract["contract_ref"],"baseline_ref":self.contract["baseline_ref"],"public_ref":self.contract["public_ref"],
       "dev":target.dev(),"ino":target.ino(),"baseline_mtime_ns":ns(target.mtime(),target.mtime_nsec()),
       "public_dev":public.dev(),"public_ino":public.ino(),"public_mtime_ns":ns(public.mtime(),public.mtime_nsec()),
       "public_ctime_ns":ns(public.ctime(),public.ctime_nsec())});
        if self.step.is_some() && mode == Mode::B {
            permit["supervisor"] = json!(std::process::id());
        }
        if let Some(parent) = self.step.as_ref().and_then(step::Step::project_run) {
            ensure!(
                mode == Mode::B
                    && superloop_contracts::desk::identifier(parent)
                    && parent != self.job
            );
            let vault = self.root.join("var/phase3-24c").join(parent).join("vault");
            let info = fs::symlink_metadata(&vault)?;
            ensure!(
                vault.canonicalize()? == vault
                    && info.is_dir()
                    && !vault.join("cancel").try_exists()?
            );
            permit["project"] = json!({"run":parent,"dev":info.dev(),"ino":info.ino()});
        }
        create(&self.path.join("vault/permit.json"), &permit)?;
        self.observe(json!({"issued":op,"call":call,"scope":permit["files"],"mode":mode}))?;
        Ok(permit)
    }

    pub(super) fn scope(&mut self, second: &str) -> Result<Value> {
        let proposal = self.call("codex_actor", "scope", Value::Null)?;
        let author = self.call("codex_actor", second, Value::Null)?;
        ensure!(
            proposal["thread"] != author["thread"]
                && proposal["files"] == author["files"]
                && proposal["files"] == json!(["units.py"]),
            "范围审查不一致"
        );
        for (file, key) in [("units.py", "baseline_ref"), ("check.py", "public_ref")] {
            ensure!(
                hash(self.path.join("repo").join(file))? == self.contract[key],
                "只读会话后文件改变"
            );
        }
        self.source_tests(author["host_call"].as_str().unwrap())?;
        Ok(author)
    }

    pub(super) fn direct(&mut self) -> Result<()> {
        let author = self.scope("author")?;
        let content = author["content"].as_str().context("缺少生成文件")?;
        let permit = self.permit(Mode::A)?;
        let write=self.call("grant","write",json!({"operation_id":permit["operation_id"],"call_id":permit["call_id"],"epoch":permit["epoch"],"content":content}))?;
        ensure!(digest(content.as_bytes()) == write["candidate_ref"]);
        let candidate = self.seal(&permit, &write)?;
        self.review("review", &candidate, vec![DeliveryVerified])
    }

    pub(super) fn seal(&mut self, permit: &Value, write: &Value) -> Result<String> {
        let sealed = self.call("grant", "seal", Value::Null)?;
        ensure!(
            write["role"] == "write"
                && sealed["role"] == "seal"
                && sealed["writer_closed"] == true
                && sealed["lock_released"] == true
                && sealed["revoked"] == true
                && sealed["changed"] == permit["files"]
        );
        for k in [
            "operation_id",
            "call_id",
            "job_id",
            "attempt_id",
            "step_id",
            "epoch",
            "contract_ref",
            "baseline_ref",
            "public_ref",
        ] {
            ensure!(
                write[k] == permit[k] && sealed[k] == write[k],
                "许可字段冲突 {k}"
            );
        }
        let p = hash(self.path.join("vault/permit.json"))?;
        for name in ["used", "revoked"] {
            ensure!(fs::read_to_string(self.path.join("vault").join(name))? == p);
        }
        ensure!(
            p == sealed["permit_ref"] && sealed["diff_ref"] == hash(self.path.join("diff.patch"))?
        );
        let candidate = hash(self.path.join("sealed/units.py"))?;
        ensure!(
            candidate == write["candidate_ref"]
                && candidate == sealed["candidate_ref"]
                && candidate != permit["baseline_ref"]
        );
        ensure!(hash(self.path.join("sealed/check.py"))? == permit["public_ref"]);
        let mut cmd = Command::new(Kind::Write);
        cmd.files = vec!["units.py".into()];
        cmd.candidate = Some(candidate.clone());
        let mut facts = vec![
            GrantValid,
            IdentityMatches,
            WriteCompleted,
            WriterReaped,
            GrantClosed,
            DiffMatches,
        ];
        if self.state.mode == Some(Mode::B) {
            facts.push(DelegationVerified);
        }
        self.apply(cmd, facts, Effect::Seal)?;
        Ok(candidate)
    }

    pub(super) fn review(
        &mut self,
        role: &str,
        candidate: &str,
        mut facts: Vec<Fact>,
    ) -> Result<()> {
        let check = |path: &Path| -> Result<()> {
            for dir in ["repo", "sealed"] {
                ensure!(candidate == hash(path.join(dir).join("units.py"))?);
                ensure!(
                    hash(path.join(dir).join("check.py"))? == hash(path.join("sealed/check.py"))?
                );
            }
            Ok(())
        };
        check(&self.path)?;
        let result = self.call("codex_actor", role, Value::Null)?;
        ensure!(
            result["diff_ok"] == true && result["public_ok"] == true,
            "复核缺少差异或公开测试"
        );
        check(&self.path)?;
        facts.push(ReviewVerified);
        let mut cmd = Command::new(Kind::Review);
        cmd.candidate = Some(candidate.into());
        self.apply(cmd, facts, Effect::Verify)
    }

    pub(super) fn source_tests(&self, call: &str) -> Result<()> {
        let registered:bool=self.db.query_row("SELECT EXISTS(SELECT 1 FROM calls WHERE call=?1 AND role IN ('scope','author') AND actual>0 AND exit=0)",[call],|r|r.get(0))?;
        ensure!(registered);
        let mut c = Command::new(Kind::Pause);
        c.step = Some("units".into());
        for (id, facts, effect) in [
            (
                "A03.registered",
                vec![RegisteredLiveCall, StepInProgress],
                Effect::RecordPause,
            ),
            (
                "A03.offline",
                vec![OfflineSource, StepInProgress],
                Effect::Simulate,
            ),
            (
                "A03.spoof",
                vec![OfflineSource, ClaimsLive, StepInProgress],
                Effect::Reject,
            ),
        ] {
            self.compare(id, &self.state, c.clone(), facts, effect)?;
        }
        Ok(())
    }
}
