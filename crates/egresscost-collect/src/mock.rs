//! A collector driven by a script, for tests.

use crate::collector::{CollectError, Collector, CollectorInfo, Poll};

/// Returns pre-arranged polls in order, then nothing.
#[derive(Debug, Default)]
pub struct MockCollector {
    polls: std::collections::VecDeque<Poll>,
    /// Set to fail the next poll, so callers can be tested against a backend
    /// that breaks partway through rather than only against a happy path.
    pub fail_next: Option<String>,
}

impl MockCollector {
    #[must_use]
    pub fn new(polls: Vec<Poll>) -> Self {
        Self {
            polls: polls.into(),
            fail_next: None,
        }
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.polls.len()
    }
}

impl Collector for MockCollector {
    fn poll(&mut self) -> Result<Poll, CollectError> {
        if let Some(msg) = self.fail_next.take() {
            return Err(CollectError::Kernel(msg));
        }
        Ok(self.polls.pop_front().unwrap_or_default())
    }

    fn info(&self) -> CollectorInfo {
        CollectorInfo {
            kind: "mock",
            detail: format!("{} scripted polls remaining", self.polls.len()),
            exact_bytes: true,
        }
    }
}
