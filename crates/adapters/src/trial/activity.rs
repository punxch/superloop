//! Per-attempt, in-memory view of the current slot. No queue or control handles.
//! An unreadable marker or a dropped observation must never affect execution.
use serde::Deserialize;
use serde_json::Value;
use std::{
    fs::File,
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{Arc, Mutex},
    time::Instant,
};
use superloop_contracts::monitor::{
    Activity, Delivery, DeliveryReason, DeliveryState, Event, MAX_EVENTS, Model, Stage,
};

#[derive(Clone)]
pub(crate) struct Recorder(Arc<Mutex<State>>);

struct State {
    start: Instant,
    part: u8,
    dirty: bool,
    trace: Activity,
}

impl State {
    fn changed(&mut self) {
        self.dirty = true;
        self.trace.revision = Some(self.trace.revision.unwrap_or_default() + 1);
    }

    fn elapsed(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn push(&mut self, stage: Stage, at_ms: u64) {
        if self.trace.events.len() < MAX_EVENTS && self.trace.duration_ms.is_none() {
            self.trace.events.push(Event {
                stage,
                at_ms,
                part: self.part,
                tokens: None,
                model: None,
            });
            self.changed();
        }
    }
}

impl Recorder {
    pub(crate) fn new(run: &str) -> Self {
        Self(Arc::new(Mutex::new(State {
            start: Instant::now(),
            part: 0,
            dirty: true,
            trace: Activity {
                run: run.to_owned(),
                started_ms: super::now() / 1000,
                duration_ms: None,
                parts: 0,
                events: vec![],
                revision: Some(1),
                held_tokens: Some(0),
                failed_tokens: None,
                delivery: None,
            },
        })))
    }

    pub(crate) fn delivery(&self, snapshot: super::delivery::Snapshot) {
        if let Ok(mut v) = self.0.lock()
            && v.trace.duration_ms.is_none()
        {
            use super::delivery::{Reason, State};
            v.trace.delivery = Some(Delivery {
                part: v.part,
                version: snapshot.version,
                review: snapshot.review,
                state: match snapshot.state {
                    State::Pending => DeliveryState::Pending,
                    State::Claimed => DeliveryState::Claimed,
                    State::Delivered => DeliveryState::Delivered,
                    State::Acknowledged => DeliveryState::Acknowledged,
                    State::Disposed => DeliveryState::Disposed,
                    State::Uncertain => DeliveryState::Uncertain,
                },
                reason: snapshot.reason.map(|r| match r {
                    Reason::NoChange => DeliveryReason::NoChange,
                    Reason::AuthorFailed => DeliveryReason::AuthorFailed,
                    Reason::Cancelled => DeliveryReason::Cancelled,
                    Reason::Invalidated => DeliveryReason::Invalidated,
                    Reason::Uncertain => DeliveryReason::Uncertain,
                }),
            });
            v.changed();
        }
    }

    pub(crate) fn dirty(&self) -> bool {
        self.0.try_lock().is_ok_and(|v| v.dirty)
    }

    pub(crate) fn snapshot(
        &self,
        expected: &str,
        delegated: bool,
        active: bool,
    ) -> Option<Activity> {
        let mut v = self.0.lock().ok()?;
        v.dirty = false;
        v.trace
            .valid(expected, delegated, active)
            .then(|| v.trace.clone())
    }

    pub(crate) fn component(&self, part: usize, parts: usize) {
        if let Ok(mut v) = self.0.lock()
            && (1..=2).contains(&parts)
            && (1..=parts).contains(&part)
        {
            v.trace.delivery = None;
            v.part = part as u8;
            v.trace.parts = parts as u8;
            v.changed();
        }
    }

    pub(crate) fn finish(&self) {
        if let Ok(mut v) = self.0.lock()
            && v.trace.duration_ms.is_none()
        {
            v.trace.duration_ms = Some(v.elapsed());
            v.changed();
        }
    }

    pub(super) fn begin(&self, action: &str) {
        use Stage::*;
        let stage = match action {
            "scope" => Scope,
            "author" => Author,
            "write" => Write,
            "delegate" => Dispatch,
            "review" | "rereview" => Review,
            "seal" => Seal,
            "verify" => Verify,
            _ => return,
        };
        if let Ok(mut v) = self.0.lock()
            && v.trace.duration_ms.is_none()
        {
            // Delivery retests on a clean copy are part of the same verification.
            if stage == Verify && v.trace.events.last().is_some_and(|e| e.stage == Verify) {
                return;
            }
            // A resumed candidate is sealed before the separate review. Its
            // public completion card is emitted only after that review passes.
            if stage == Seal && v.trace.delivery.is_some_and(|d| d.review.is_none()) {
                return;
            }
            v.trace.held_tokens = Some(match stage {
                Dispatch => 200_000,
                Scope | Review | Author => 80_000,
                _ => 0,
            });
            let ms = v.elapsed();
            v.push(stage, ms);
        }
    }

    // Only a fixed-size, role-only advisory marker from THIS process's directory.
    // Its timestamps and contents never establish a charge, wake or receipt.
    pub(super) fn sample(&self, dir: &Path) {
        use rustix::fs::{Mode, OFlags, open};
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Marker {
            run: String,
            stage: String,
        }
        let Ok(fd) = open(
            dir.join("flow.json"),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return;
        };
        let file = File::from(fd);
        if !file
            .metadata()
            .is_ok_and(|m| m.is_file() && m.nlink() == 1 && m.len() <= 256)
        {
            return;
        }
        let mut buf = Vec::new();
        if file.take(257).read_to_end(&mut buf).is_err() || buf.len() > 256 {
            return;
        }
        let Ok(mark) = serde_json::from_slice::<Marker>(&buf) else {
            return;
        };
        if dir.file_name().and_then(|s| s.to_str()) != Some(mark.run.as_str()) {
            return;
        }
        use Stage::*;
        if let Ok(mut v) = self.0.lock()
            && let Some(last) = v.trace.events.last()
        {
            let stage = match (last.stage, mark.stage.as_str()) {
                (Dispatch, "edit") => Edit,
                (Dispatch | Edit, "handoff") => Handoff,
                // A marker is a hint, never a verified wake.
                (Dispatch | Edit | Handoff, "review") => Review,
                _ => return,
            };
            let ms = v.elapsed();
            v.push(stage, ms);
        }
    }

    pub(super) fn recovered_writer(&self, sender: &Value, writer: &Value) {
        if let Ok(mut v) = self.0.lock()
            && let (Some(first), Some(author)) = (usage(sender), usage(writer))
            && let Some(last) = v.trace.events.last_mut()
            && last.stage == Stage::Dispatch
            && last.tokens.is_none()
        {
            measure(last, sender, first);
            let ms = v.elapsed();
            v.push(Stage::Edit, ms);
            if let Some(last) = v.trace.events.last_mut() {
                measure(last, writer, author);
            }
            v.push(Stage::Handoff, ms);
            v.trace.held_tokens = Some(0);
        }
    }

    pub(super) fn failed_usage(&self, tokens: u64) {
        if let Ok(mut v) = self.0.lock()
            && v.trace.duration_ms.is_none()
            && v.trace.held_tokens == Some(200_000)
            && (1..=200_000).contains(&tokens)
        {
            v.trace.failed_tokens = Some(tokens);
            v.trace.held_tokens = Some(0);
            v.changed();
        }
    }

    pub(super) fn settled(
        &self,
        action: &str,
        body: &Value,
        actual: u64,
        started_us: u64,
        ended_us: u64,
    ) {
        let Ok(mut v) = self.0.lock() else { return };
        if v.trace.duration_ms.is_some() {
            return;
        }
        if action != "delegate" {
            if let Some(last) = v.trace.events.last_mut()
                && actual > 0
            {
                if action == "rereview" && last.stage == Stage::Review {
                    last.stage = Stage::Wake;
                }
                measure(last, body, actual);
                v.trace.held_tokens = Some(0);
                v.changed();
            }
            return;
        }
        // Replace sampled stages with audited turn boundaries, including stages
        // shorter than the UI polling interval. Do not double count the leader.
        use Stage::*;
        let Some(index) = v
            .trace
            .events
            .iter()
            .rposition(|e| e.stage == Dispatch && e.part == v.part)
        else {
            return;
        };
        if v.trace.events[index].tokens.is_some()
            || body["writer"]["writer_verified"] != true
            || body["writer"]["writer_closed"] != true
            || body["writer"]["exit"] != 0
            || body["bridge"]["outcome"] != "completed"
            || body["bridge"]["invocation_id"]
                .as_str()
                .is_none_or(str::is_empty)
        {
            return;
        }
        let base = v.trace.events[index].at_ms;
        let Some([claimed, exit, wake]) = boundaries(body, started_us, ended_us, base, v.elapsed())
        else {
            return;
        };
        let (Some(first), Some(author), Some(review)) = (
            usage(&body["dispatch"]),
            usage(&body["writer"]),
            usage(&body["review"]),
        ) else {
            return;
        };
        if first
            .checked_add(author)
            .and_then(|n| n.checked_add(review))
            != Some(actual)
        {
            return;
        }
        v.trace.events.truncate(index + 1);
        v.trace.held_tokens = Some(0);
        measure(&mut v.trace.events[index], &body["dispatch"], first);
        for (stage, ms, role, tokens) in [
            (Edit, claimed, "writer", author),
            (Handoff, exit, "", 0),
            (Wake, wake, "review", review),
        ] {
            v.push(stage, ms);
            if tokens > 0
                && let Some(last) = v.trace.events.last_mut()
                && last.stage == stage
            {
                measure(last, &body[role], tokens);
            }
        }
    }
}

fn boundaries(body: &Value, start: u64, end: u64, base: u64, now: u64) -> Option<[u64; 3]> {
    let mut last = start;
    let mut result = [0; 3];
    for (out, t) in result.iter_mut().zip([
        &body["claimed_ns"],
        &body["writer"]["ended_ns"],
        &body["wake_ns"],
    ]) {
        let us = t.as_u64()? / 1000;
        if !(last..=end).contains(&us) {
            return None;
        }
        *out = base.checked_add((us - start) / 1000)?.min(now);
        last = us;
    }
    Some(result)
}

fn usage(turn: &Value) -> Option<u64> {
    let u = &turn["usage"];
    u["input_tokens"]
        .as_u64()?
        .checked_add(u["output_tokens"].as_u64()?)
}

fn measure(event: &mut Event, turn: &Value, tokens: u64) {
    event.tokens = Some(tokens);
    event.model = serde_json::from_value::<Model>(turn["model"].clone())
        .ok()
        .filter(|m| (*m == Model::Flash) == (event.stage == Stage::Edit));
}

#[cfg(test)]
mod tests {
    use super::*;
    use Stage::*;
    use serde_json::json;
    use std::fs;

    fn turn(model: &str, n: u64) -> Value {
        json!({"model":model,"thread":"private-thread","usage":{"input_tokens":n,"output_tokens":1,"cached_input_tokens":1},"text":"author-message"})
    }

    fn result() -> Value {
        let mut body = json!({"dispatch":turn("gpt-6.3-astra",9),"writer":turn("deepseek-v4.1-flash",19),
            "review":turn("gpt-6.3-astra",29),"started_ns":1_000,"claimed_ns":2_000,"wake_ns":7_000,
            "ticket":"private-ticket","invocation_id":"untrusted-invocation","thread":"private-thread"});
        body["writer"]["ended_ns"] = json!(6000);
        body["writer"]["writer_verified"] = json!(true);
        body["writer"]["writer_closed"] = json!(true);
        body["writer"]["exit"] = json!(0);
        body["bridge"] = json!({"outcome":"completed","invocation_id":"private-id"});
        body
    }

    #[test]
    fn flight_projection_keeps_delivery_separate_from_measurement_and_resets_for_next_part() {
        use super::super::delivery;
        let recorder = Recorder::new("flight");
        recorder.component(1, 2);
        recorder.begin("scope");
        recorder.settled("scope", &turn("gpt-5.4", 9), 10, 1, 2);
        recorder.begin("delegate");
        let card = || json!(recorder.snapshot("flight", true, true).unwrap());
        let before = card();
        assert_eq!(before["held_tokens"], 200_000);
        assert!(before["delivery"].is_null());
        recorder.delivery(delivery::Snapshot {
            state: delivery::State::Acknowledged,
            review: Some(true),
            reason: None,
            version: 4,
        });
        recorder.settled("delegate", &result(), 60, 1, 9);
        recorder.begin("seal");
        recorder.begin("verify");
        let first = card();
        assert_eq!(
            first["delivery"],
            json!({"part":1,"state":"acknowledged","review":true,
            "reason":null,"version":4})
        );
        assert_eq!(first["held_tokens"], 0);
        assert_eq!(first, card());
        recorder.component(2, 2);
        recorder.begin("scope");
        let next = card();
        assert!(next["delivery"].is_null());
        assert!(next["revision"].as_u64().unwrap() > first["revision"].as_u64().unwrap());
    }

    #[test]
    fn settled_failure_does_not_count_the_reservation_or_invent_a_successful_turn() {
        let recorder = Recorder::new("flight");
        recorder.begin("scope");
        recorder.settled("scope", &turn("gpt-5.4", 9), 10, 1, 2);
        recorder.begin("delegate");
        recorder.failed_usage(45);
        recorder.failed_usage(45);
        recorder.finish();
        let card = recorder.snapshot("flight", true, false).unwrap();
        assert_eq!(card.measured(), Some(55));
        assert_eq!(card.held_tokens, Some(0));
        assert_eq!(card.events.last().unwrap().stage, Dispatch);
        assert!(card.delivery.is_none());
    }

    #[test]
    fn short_delegation_is_backfilled_once_without_private_fields() {
        let recorder = Recorder::new("parent");
        recorder.begin("scope");
        recorder.settled("scope", &turn("private-path/key", 3), 4, 1, 2);
        recorder.begin("scope");
        recorder.settled("scope", &turn("gpt-6.3-astra", 4), 5, 1, 2);
        recorder.begin("delegate");
        for _ in 0..2 {
            recorder.settled("delegate", &result(), 60, 1, 9);
        }
        recorder.begin("seal");
        recorder.begin("verify");
        let view = recorder.snapshot("parent", true, true).unwrap();
        assert_eq!(
            view.events.iter().map(|e| e.stage).collect::<Vec<_>>(),
            [Scope, Scope, Dispatch, Edit, Handoff, Wake, Seal, Verify]
        );
        assert_eq!(view.measured(), Some(69));
        assert_eq!(view.events[3].model, Some(Model::Flash));
        let wire = serde_json::to_string(&view).unwrap();
        for secret in [
            "author-message",
            "thread",
            "private",
            "ticket",
            "invocation",
            "usage",
            "input_tokens",
        ] {
            assert!(!wire.contains(secret));
        }
        assert!(recorder.snapshot("another", true, true).is_none());
        assert!(recorder.snapshot("parent", false, true).is_none());
        recorder.finish();
        let terminal = recorder.snapshot("parent", true, false).unwrap();
        recorder.begin("delegate");
        recorder.settled("delegate", &result(), 60, 1, 9);
        assert_eq!(recorder.snapshot("parent", true, false).unwrap(), terminal);
        assert!(recorder.snapshot("parent", true, true).is_none());
    }

    #[test]
    fn only_audited_matching_totals_can_create_a_wake() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("run");
        fs::create_dir(&root).unwrap();
        let recorder = Recorder::new("run");
        recorder.begin("scope");
        recorder.begin("delegate");
        let file = root.join("flow.json");
        let stages = || {
            recorder
                .snapshot("run", true, true)
                .unwrap()
                .events
                .into_iter()
                .map(|e| e.stage)
                .collect::<Vec<_>>()
        };
        let marker = json!({"run":"run","stage":"review"});
        let outside = tmp.path().join("decoy");
        fs::write(&outside, marker.to_string()).unwrap();
        std::os::unix::fs::symlink(&outside, &file).unwrap();
        recorder.sample(&root);
        fs::remove_file(&file).unwrap();
        for payload in [
            json!({"run":"other","stage":"review"}),
            json!({"run":"run","stage":"review","text":"secret"}),
            json!("x".repeat(257)),
        ] {
            fs::write(&file, payload.to_string()).unwrap();
            recorder.sample(&root);
        }
        assert_eq!(stages(), [Scope, Dispatch]);
        for phase in ["edit", "edit", "handoff", "review", "review", "edit"] {
            fs::write(&file, json!({"run":"run","stage":phase}).to_string()).unwrap();
            recorder.sample(&root);
        }
        let mut incomplete = result();
        incomplete["writer"]["writer_closed"] = json!(false);
        recorder.settled("delegate", &incomplete, 60, 1, 9);
        recorder.settled("delegate", &result(), 61, 1, 9);
        recorder.settled("delegate", &result(), 60, 1, 6);
        assert_eq!(stages(), [Scope, Dispatch, Edit, Handoff, Review]);
        recorder.settled("delegate", &result(), 60, 1, 9);
        assert_eq!(stages(), [Scope, Dispatch, Edit, Handoff, Wake]);
    }

    #[test]
    fn direct_steps_keep_component_totals_separate_and_bounded() {
        let recorder = Recorder::new("parent");
        for part in 1..=2 {
            recorder.component(part, 2);
            for action in ["scope", "author", "write", "seal", "review", "verify"] {
                recorder.begin(action);
                if matches!(action, "scope" | "author" | "review") {
                    recorder.settled(action, &turn("gpt-5.4", 10), 11, 1, 2);
                }
            }
        }
        let trace = recorder.snapshot("parent", false, true).unwrap();
        assert_eq!(trace.measured(), Some(66));
        assert_eq!(trace.events[6].part, 2);
        assert!(serde_json::to_vec_pretty(&trace).unwrap().len() < 4096);
    }
}
