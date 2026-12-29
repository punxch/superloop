use serde::{Deserialize, Serialize};
use superloop_core::Mode;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub limit: u8,
    #[serde(default)]
    pub challenge: bool,
    #[serde(default)]
    pub delay: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Order {
    pub name: String,
    pub text: String,
    pub mode: Mode,
    pub steps: Vec<Step>,
    #[serde(default)]
    pub hold: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Control {
    Pause,
    PauseAndSwitch,
    Switch,
    Resume,
    Cancel,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Submit {
        order: Order,
    },
    Batch {
        items: Vec<Order>,
    },
    Control {
        action: Control,
        #[serde(default)]
        job_id: Option<String>,
        #[serde(default)]
        name: Option<String>,
        expected_control_version: u64,
        #[serde(default)]
        next: Option<Mode>,
    },
    Append {
        parent: String,
        project: String,
        order: Order,
    },
    Change {
        parent: String,
        project: String,
        order: Order,
        replace: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub protocol_version: u8,
    pub window: String,
    pub request_id: String,
    pub session: String,
    pub op: Action,
}

pub fn identifier(id: &str) -> bool {
    (1..=48).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

impl Request {
    pub fn valid(&self, window: &str) -> bool {
        self.protocol_version == 1
            && self.window == window
            && identifier(&self.request_id)
            && identifier(&self.session)
    }
}

impl Order {
    pub fn valid(&self) -> bool {
        !self.name.trim().is_empty()
            && self.name.chars().count() <= 24
            && self
                .name
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
            && !self.text.trim().is_empty()
            && self.text.len() <= 800
            && !self.text.chars().any(char::is_control)
            && (1..=4).contains(&self.steps.len())
            && self.steps.iter().all(|s| {
                (3..=99).contains(&s.limit)
                    && s.delay <= 180
                    && (!s.challenge || self.mode == Mode::A)
            })
    }
}
