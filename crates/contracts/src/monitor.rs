//! Display-only protocol. No commands, credentials, opaque provider strings or paths.
use serde::{Deserialize, Serialize};

pub const SCHEMA: u8 = 3;
pub const MAX_EVENTS: usize = 24;
pub const MAX_MS: u64 = 86_400_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Model {
    #[serde(rename = "gpt-6.3-astra")]
    Astra,
    #[serde(rename = "gpt-5.4")]
    Gpt54,
    #[serde(rename = "gpt-5.5")]
    Gpt55,
    #[serde(rename = "deepseek-v4.1-flash")]
    Flash,
}

impl Model {
    pub fn label(self) -> &'static str {
        match self {
            Self::Astra => "gpt-6.3-astra",
            Self::Gpt54 => "gpt-5.4",
            Self::Gpt55 => "gpt-5.5",
            Self::Flash => "deepseek-v4.1-flash",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Scope,
    Author,
    Write,
    Dispatch,
    Edit,
    Handoff,
    Wake,
    Review,
    Seal,
    Verify,
}

impl Stage {
    pub fn node(self, delegated: bool) -> usize {
        match self {
            Self::Scope => 0,
            Self::Author | Self::Dispatch => 1,
            Self::Write | Self::Edit | Self::Handoff => 2,
            Self::Wake | Self::Review => 3,
            Self::Seal => {
                if delegated {
                    3
                } else {
                    2
                }
            }
            Self::Verify => 4,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub stage: Stage,
    pub at_ms: u64,
    pub part: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<Model>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Activity {
    pub run: String,
    pub started_ms: u64,
    pub duration_ms: Option<u64>,
    pub parts: u8,
    pub events: Vec<Event>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<Delivery>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    Pending,
    Claimed,
    Delivered,
    Acknowledged,
    Disposed,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryReason {
    NoChange,
    AuthorFailed,
    Cancelled,
    Invalidated,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    pub part: u8,
    pub state: DeliveryState,
    pub version: u64,
    pub review: Option<bool>,
    pub reason: Option<DeliveryReason>,
}

impl Activity {
    pub fn measured(&self) -> Option<u64> {
        self.events
            .iter()
            .filter_map(|e| e.tokens)
            .chain(self.failed_tokens)
            .reduce(|a, b| a.saturating_add(b))
    }

    // The consumer verifies the binding against the selected queue job, independently
    // of the producer. Progress is never evidence of completion or authorization.
    pub fn valid(&self, run: &str, delegated: bool, running: bool) -> bool {
        use Stage::*;
        if self.run != run
            || self.started_ms == 0
            || self.parts > 2
            || self.duration_ms.is_some() == running
            || self.events.len() > MAX_EVENTS
            || self.duration_ms.is_some_and(|ms| ms > MAX_MS)
        {
            return false;
        }
        let mut at = 0;
        let mut part = u8::from(self.parts > 0);
        let mut prior = None;
        let mut tokens = 0;
        let mut delegated_tokens = 0;
        for e in &self.events {
            if e.at_ms < at
                || e.at_ms > self.duration_ms.unwrap_or(MAX_MS)
                || e.part > self.parts
                || e.part < part
                || e.part > part + 1
            {
                return false;
            }
            if e.part != part {
                if prior != Some(Verify) {
                    return false;
                }
                prior = None;
                part = e.part;
                tokens = 0;
                delegated_tokens = 0;
            }
            let allowed = match e.stage {
                Scope => prior.is_none() || prior == Some(Scope),
                Author => !delegated && prior == Some(Scope),
                Write => !delegated && prior == Some(Author),
                Dispatch => delegated && prior == Some(Scope),
                Edit => delegated && prior == Some(Dispatch),
                Handoff => delegated && matches!(prior, Some(Dispatch | Edit)),
                Wake => delegated && prior == Some(Handoff) && e.tokens.is_some(),
                Review if delegated => {
                    matches!(prior, Some(Dispatch | Edit | Handoff))
                        && e.tokens.is_none()
                        && e.model.is_none()
                }
                Review => !delegated && matches!(prior, Some(Seal | Review)),
                Seal => prior == Some(if delegated { Wake } else { Write }),
                Verify => prior == Some(if delegated { Seal } else { Review }),
            };
            if !allowed
                || e.tokens.is_some_and(|n| {
                    n == 0
                        || n > if matches!(e.stage, Dispatch | Edit | Wake) {
                            200_000
                        } else {
                            80_000
                        }
                })
                || (e.tokens.is_some() || e.model.is_some())
                    && matches!(e.stage, Write | Handoff | Seal | Verify)
                || e.model
                    .is_some_and(|m| (m == Model::Flash) != (e.stage == Edit))
            {
                return false;
            }
            tokens += e.tokens.unwrap_or(0);
            if matches!(e.stage, Dispatch | Edit | Wake) {
                delegated_tokens += e.tokens.unwrap_or(0);
            }
            if tokens > 500_000 || delegated_tokens > 200_000 {
                return false;
            }
            at = e.at_ms;
            prior = Some(e.stage);
        }
        if self.revision.is_none() {
            return self.held_tokens.is_none()
                && self.failed_tokens.is_none()
                && self.delivery.is_none();
        }
        if self.revision == Some(0)
            || !matches!(self.held_tokens, Some(0 | 80_000 | 200_000))
            || self.held_tokens == Some(200_000) && (!delegated || delegated_tokens != 0)
            || self.failed_tokens.is_some_and(|n| {
                !delegated
                    || n == 0
                    || n > 200_000
                    || self.held_tokens != Some(0)
                    || delegated_tokens != 0
            })
        {
            return false;
        }
        let Some(d) = self.delivery else { return true };
        use DeliveryState::*;
        if !delegated
            || d.part != part
            || d.version == 0
            || !self
                .events
                .iter()
                .any(|e| e.part == part && e.stage == Dispatch)
            || matches!(prior, Some(Seal | Verify)) && d.review != Some(true)
            || (d.state == Acknowledged) != d.review.is_some()
            || matches!(d.state, Pending | Claimed | Delivered | Acknowledged) && d.reason.is_some()
        {
            return false;
        }
        match d.state {
            Pending => d.version == 1,
            Claimed => d.version >= 2,
            Delivered | Acknowledged => d.version >= 4,
            Disposed => d.reason.is_some_and(|r| r != DeliveryReason::Uncertain),
            Uncertain => d.reason == Some(DeliveryReason::Uncertain),
        }
    }
}
