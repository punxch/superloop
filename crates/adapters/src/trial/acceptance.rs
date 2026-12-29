use super::*;
use Fact::*;
use superloop_core::Verdict;

impl Lab {
    pub(super) fn check_report(
        &mut self,
        dir: &Path,
        interrupt: bool,
    ) -> Result<Option<(Vec<Fact>, Value)>> {
        let (operation_id, call_id) = self.ids();
        let (step_id, attempt_id) = self.step_ids();
        let b = Binding {
            job_id: self.job.clone(),
            step_id,
            attempt_id,
            epoch: self.state.epoch,
            operation_id,
            call_id,
            candidate_ref: self.state.candidate.clone().context("尚未封存")?,
            contract_ref: self.state.contract.clone().context("尚未冻结")?,
        };
        let env = self.contract["environment_ref"]
            .as_str()
            .unwrap()
            .to_owned();
        let generation = self.state.verification;
        self.observe(json!({"registration":b,"verification":generation,"environment_ref":env,"phase":self.state.phase}))?;
        let Some(result) = self.invoke(
            dir,
            "verifier",
            if interrupt { "interrupt" } else { "verify" },
            serde_json::to_value(&b)?,
        )?
        else {
            return Ok(None);
        };
        let checks = result["checks"].clone();
        let report: Report = serde_json::from_value(result)?;
        let facts = report.facts(&b, &env, generation)?;
        if self.step.is_none() {
            let mut foreign = b;
            foreign.operation_id.push_str("-old");
            ensure!(report.facts(&foreign, &env, generation).is_err());
            ensure!(report.facts(&report.binding, "drift", generation).is_err());
        }
        Ok(Some((facts, checks)))
    }

    fn incomplete_reports(&self, facts: &[Fact]) -> Result<()> {
        let s = &self.state;
        let v = s.verification;
        let cmd = verification(s, Kind::Verify);
        let reject = |id, items, e| self.compare(id, s, cmd.clone(), items, e);
        ensure!(facts.len() == 4);
        let mut changed = facts.to_vec();
        changed[0] = changed[1].clone();
        reject("V02.duplicate", changed, Effect::Reject)?;
        reject("V02.missing", facts[..3].to_vec(), Effect::Reject)?;
        let mut extra = facts.to_vec();
        extra.push(Check(v, "unknown".into(), Verdict::Pass));
        reject("V02.extra", extra, Effect::Reject)?;
        let mut other = cmd.clone();
        other.candidate = Some("foreign".into());
        self.compare("V02.foreign", s, other, facts.to_vec(), Effect::Isolate)?;
        let mut splice = facts.to_vec();
        for fact in &mut splice[..2] {
            if let Check(op, _, _) = fact {
                *op -= 1;
            }
        }
        reject("V02.splice", splice, Effect::Reject)?;
        for (id, outcome, expected) in [
            ("V02.skip", Verdict::Skipped, Effect::Reject),
            (
                "V02.uncertain",
                Verdict::Inconclusive,
                Effect::ReportMissing,
            ),
        ] {
            let mut copy = facts.to_vec();
            if let Check(_, _, status) = &mut copy[0] {
                *status = outcome;
            }
            reject(id, copy, expected)?;
        }
        reject(
            "V03.drift",
            vec![EnvironmentUnproven],
            Effect::ReportMissing,
        )?;
        reject("V02.complete", facts.to_vec(), Effect::WaitDelivery)
    }

    fn interrupted(&mut self) -> Result<()> {
        let n = self.state.verification;
        let cmd = verification(&self.state, Kind::Reverify);
        let facts = vec![VerifierExited, EnvironmentMatches, NewOperationRegistered];
        self.apply(cmd, facts, Effect::Reverify)?;
        ensure!(self.state.verification == n + 1);
        Ok(())
    }

    pub(super) fn verify(&mut self) -> Result<()> {
        let path = self.path.clone();
        ensure!(self.state.phase == Phase::Verifying);
        let calls = self.threads.len();
        let (previous, _) = self.check_report(&path, false)?.context("缺少验收报告")?;
        complete_report(&self.state, previous.clone())?;
        self.observe(json!({"delayed_report":self.state.verification,"models_disabled":true}))?;
        self.interrupted()?;
        ensure!(self.check_report(&path, true)?.is_none());
        self.interrupted()?;
        let cmd = verification(&self.state, Kind::Verify);
        self.compare(
            "V03.late",
            &self.state,
            cmd.clone(),
            previous.clone(),
            Effect::Archive,
        )?;
        self.apply(cmd.clone(), previous.clone(), Effect::Archive)?;
        let (facts, _) = self.check_report(&path, false)?.context("缺少补验报告")?;
        let checks = |items: &[Fact]| {
            items
                .iter()
                .filter_map(|f| {
                    if let Check(_, id, r) = f {
                        Some((id.clone(), *r))
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
        };
        ensure!(checks(&previous) == checks(&facts), "原候选结论不一致");
        self.incomplete_reports(&facts)?;
        for id in ["V03.same", "V03.current"] {
            self.compare(
                id,
                &self.state,
                cmd.clone(),
                facts.clone(),
                Effect::WaitDelivery,
            )?;
        }
        self.apply(cmd, facts.clone(), Effect::WaitDelivery)?;
        self.delivery(&facts)?;
        ensure!(self.state.success && calls == self.threads.len());
        Ok(())
    }

    pub(super) fn delivery(&mut self, expected: &[Fact]) -> Result<()> {
        let dir = self.path.with_file_name(format!("{}-retest", self.job));
        fs::create_dir(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let tree = dir.join("sealed");
        fs::create_dir(&tree)?;
        fs::create_dir(dir.join("vault"))?;
        fs::copy(
            self.path.join("vault/contract.json"),
            dir.join("vault/contract.json"),
        )?;
        let project = self.root.join("tests/phase3-24c/project");
        fs::copy(project.join("units.py"), tree.join("units.py"))?;
        let checks = if self.step.is_some() {
            let mut settings = json_file(&self.path.join("vault/step.json"))?;
            settings["delay"] = json!(0);
            create(&dir.join("vault/step.json"), &settings)?;
            self.path.join("sealed/check.py")
        } else {
            project.join("check.py")
        };
        fs::copy(checks, tree.join("check.py"))?;
        let public = hash(self.path.join("sealed/check.py"))?;
        let measure = || -> Result<String> {
            ensure!(hash(tree.join("check.py"))? == public && fs::read_dir(&tree)?.count() == 2);
            hash(tree.join("units.py"))
        };
        let before = measure()?;
        ensure!(before == self.contract["baseline_ref"]);
        let patch = self.path.join("diff.patch");
        let arg = patch.to_str().unwrap();
        git(&tree, &["apply", "--check", arg])?;
        git(&tree, &["apply", arg])?;
        let after = measure()?;
        ensure!(Some(&after) == self.state.candidate.as_ref());
        let (retest, _) = self
            .check_report(&dir, false)?
            .context("缺少交付复测报告")?;
        ensure!(retest == expected && measure()? == after);
        git(&tree, &["apply", "--reverse", arg])?;
        let reverted = measure()?;
        ensure!(reverted == before);
        self.observe(json!({"delivery":{"before":before,"after":after,"reverted":reverted,"diff_ref":hash(patch)?}}))?;
        if self.cancel_if_requested()? {
            return Ok(());
        }
        self.apply(
            verification(&self.state, Kind::Deliver),
            vec![
                CleanBase,
                PatchApplied,
                CandidateDigestMatches,
                RetestPass,
                Reverted,
                BaselineDigestMatches,
                MaterialsReady,
            ],
            Effect::Finish,
        )
    }
}
