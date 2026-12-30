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

/// Locations are one-based. Never include a submitted name, text or field value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "field", rename_all = "snake_case")]
pub enum InvalidField {
    Name,
    Text,
    Steps,
    Limit { step: usize },
    Delay { step: usize },
    Challenge { step: usize },
}

impl Order {
    pub fn invalid_fields(&self) -> Vec<InvalidField> {
        let mut errors = Vec::new();
        if self.name.trim().is_empty()
            || self.name.chars().count() > 24
            || !self
                .name
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
        {
            errors.push(InvalidField::Name);
        }
        if self.text.trim().is_empty()
            || self.text.len() > 800
            || self.text.chars().any(char::is_control)
        {
            errors.push(InvalidField::Text);
        }
        if !(1..=4).contains(&self.steps.len()) {
            errors.push(InvalidField::Steps);
            return errors;
        }
        for (i, spec) in self.steps.iter().enumerate() {
            let step = i + 1;
            if !(3..=99).contains(&spec.limit) {
                errors.push(InvalidField::Limit { step });
            }
            if spec.delay > 180 {
                errors.push(InvalidField::Delay { step });
            }
            if spec.challenge && self.mode != Mode::A {
                errors.push(InvalidField::Challenge { step });
            }
        }
        errors
    }

    pub fn valid(&self) -> bool {
        self.invalid_fields().is_empty()
    }
}
