//! Coordinate the read-only poller and panel without blocking AppKit on volume access.
use crate::monitor::{Snapshot, Status};

pub struct Feed {
    latest: Option<Snapshot>,
    offline: bool,
    generation: u64,
    last_seq: Option<(String, u64)>,
    update_icon: Box<dyn Fn(Option<Status>)>,
}

impl Feed {
    pub fn new(offline: bool, update_icon: impl Fn(Option<Status>) + 'static) -> Self {
        let mut feed = Self {
            latest: None,
            offline,
            generation: 0,
            last_seq: None,
            update_icon: Box::new(update_icon),
        };
        feed.select(offline);
        feed
    }

    pub fn select(&mut self, offline: bool) {
        self.offline = offline;
        self.generation += 1;
        // Discard stale data on either transition, without publishing a simulated status.
        self.latest = None;
        self.last_seq = None;
        (self.update_icon)((!offline).then_some(Status::Loading));
    }

    pub fn read_generation(&self) -> Option<u64> {
        (!self.offline).then_some(self.generation)
    }

    pub fn snapshot(&self) -> Snapshot {
        self.latest.clone().unwrap_or_else(|| Snapshot {
            status: Status::Loading,
            ..Default::default()
        })
    }

    pub fn publish(&mut self, generation: u64, mut snapshot: Snapshot) -> bool {
        if self.read_generation() != Some(generation) {
            return false;
        }
        // Role changes and claims can occur between two queue commits.
        if let Some(previous) = &self.latest
            && previous.window == snapshot.window
            && previous.task == snapshot.task
            && let (Some(old), Some(new)) = (&previous.activity, &snapshot.activity)
            && old.run == new.run
            && old.revision.is_some()
            && (new.started_ms < old.started_ms
                || new.started_ms > old.started_ms && snapshot.seq <= previous.seq
                || new.started_ms == old.started_ms
                    && (new.revision < old.revision || new.revision == old.revision && old != new)
                || new.events.last().map(|e| e.part) < old.events.last().map(|e| e.part)
                || old.delivery.is_some_and(|prior| {
                    new.events.last().is_some_and(|e| e.part == prior.part)
                        && new.delivery.is_none_or(|next| {
                            next.version < prior.version
                                || next.version == prior.version && prior != next
                        })
                }))
        {
            return false;
        }
        // A stale card from this window cannot undo a cancellation or a finish.
        if let Some(id) = &snapshot.window {
            if self
                .last_seq
                .as_ref()
                .is_some_and(|(window, seq)| window == id && *seq > snapshot.seq)
            {
                snapshot = Snapshot::default();
            } else {
                self.last_seq = Some((id.clone(), snapshot.seq));
            }
        }
        if self.latest.as_ref() == Some(&snapshot) {
            return false;
        }
        (self.update_icon)(Some(snapshot.status));
        self.latest = Some(snapshot);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_read_cannot_resurrect_cancelled_work() {
        let mut feed = Feed::new(false, |_| {});
        let generation = feed.read_generation().unwrap();
        let card = |window: &str, seq, status| Snapshot {
            window: Some(window.into()),
            seq,
            status,
            ..Default::default()
        };
        feed.publish(generation, card("first", 4, Status::Cancelled));
        for _ in 0..2 {
            feed.publish(generation, card("first", 3, Status::Busy));
            assert_eq!(feed.snapshot(), Snapshot::default());
        }
        feed.publish(generation, card("second", 1, Status::Waiting));
        assert_eq!(feed.snapshot().status, Status::Waiting);
    }

    #[test]
    fn older_activity_cannot_overwrite_a_new_delivery_at_the_same_queue_position() {
        let mut feed = Feed::new(false, |_| {});
        let generation = feed.read_generation().unwrap();
        let card = |revision| Snapshot {
            window: Some("flight".into()),
            task: Some(("J001".into(), crate::monitor::Mode::B)),
            seq: 3,
            status: Status::Busy,
            activity: Some(
                serde_json::from_value(serde_json::json!({
                    "run":"flight-J001-S1-T1","started_ms":1,"parts":0,"events":[],
                    "revision":revision,"held_tokens":0
                }))
                .unwrap(),
            ),
            ..Default::default()
        };
        assert!(feed.publish(generation, card(7)));
        assert!(!feed.publish(generation, card(6)));
        assert_eq!(feed.snapshot(), card(7));
        // A fresh supervisor starts its activity counter at one. Only a
        // committed queue transition can introduce that new time origin.
        let mut restarted = card(1);
        restarted.activity.as_mut().unwrap().started_ms = 2;
        assert!(!feed.publish(generation, restarted.clone()));
        restarted.seq = 4;
        assert!(feed.publish(generation, restarted.clone()));
        assert!(!feed.publish(generation, card(8)));
        assert_eq!(feed.snapshot(), restarted);
    }

    #[test]
    fn offline_start_does_not_poll_and_late_results_cannot_cross_modes() {
        let mut feed = Feed::new(true, |_| {});
        assert!(feed.read_generation().is_none());
        feed.select(false);
        let read = feed.read_generation().unwrap();
        let real = Snapshot {
            status: Status::Ready,
            ..Default::default()
        };
        assert!(feed.publish(read, real.clone()));
        feed.select(true);
        assert!(!feed.publish(read, Snapshot::default()));
        feed.select(false);
        assert_eq!(feed.snapshot().status, Status::Loading);
        assert!(!feed.publish(read, real.clone()));
        assert!(feed.publish(feed.read_generation().unwrap(), real.clone()));
        assert_eq!(feed.snapshot(), real);
    }
}
