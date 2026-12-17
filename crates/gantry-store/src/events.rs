use dashmap::DashMap;
use gantry_models::{LiveEvent, SubmissionEvent};
use tokio::sync::broadcast;

const DEFAULT_GLOBAL_CAPACITY: usize = 512;
const DEFAULT_SUBMISSION_CAPACITY: usize = 256;

/// In-process real-time pub/sub event hub backed by Tokio broadcast channels.
///
/// Supports:
/// - Global live dashboard stream (`LiveEvent` -> `/api/v4/ws/events`)
/// - Per-submission progress streams (`SubmissionEvent` -> `/api/v4/ws/submission/{sid}`)
pub struct EventHub {
    global: broadcast::Sender<LiveEvent>,
    submissions: DashMap<String, broadcast::Sender<SubmissionEvent>>,
    submission_capacity: usize,
}

impl Default for EventHub {
    fn default() -> Self {
        Self::new()
    }
}

impl EventHub {
    /// Create an `EventHub` with default channel capacities.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_GLOBAL_CAPACITY, DEFAULT_SUBMISSION_CAPACITY)
    }

    /// Create an `EventHub` with custom channel capacities.
    pub fn with_capacity(global_capacity: usize, submission_capacity: usize) -> Self {
        let (global, _) = broadcast::channel(global_capacity.max(1));
        Self {
            global,
            submissions: DashMap::new(),
            submission_capacity: submission_capacity.max(1),
        }
    }

    /// Broadcast a global live event to all connected dashboard subscribers.
    /// Returns the number of active receivers that received the event.
    pub fn publish_live(&self, event: LiveEvent) -> usize {
        self.global.send(event).unwrap_or(0)
    }

    /// Subscribe to global live events.
    pub fn subscribe_live(&self) -> broadcast::Receiver<LiveEvent> {
        self.global.subscribe()
    }

    /// Return the current number of global live event subscribers.
    pub fn live_subscriber_count(&self) -> usize {
        self.global.receiver_count()
    }

    /// Publish an event to a specific submission's channel.
    /// Creates the channel lazily if not already present.
    /// Returns the number of active receivers that received the event.
    pub fn publish_submission(&self, sid: &str, event: SubmissionEvent) -> usize {
        let sender = self
            .submissions
            .entry(sid.to_string())
            .or_insert_with(|| broadcast::channel(self.submission_capacity).0)
            .clone();
        sender.send(event).unwrap_or(0)
    }

    /// Subscribe to real-time events for a specific submission `sid`.
    pub fn subscribe_submission(&self, sid: &str) -> broadcast::Receiver<SubmissionEvent> {
        let sender = self
            .submissions
            .entry(sid.to_string())
            .or_insert_with(|| broadcast::channel(self.submission_capacity).0)
            .clone();
        sender.subscribe()
    }

    /// Remove a submission's broadcast channel once analysis is complete and no longer needed.
    pub fn cleanup_submission(&self, sid: &str) -> bool {
        self.submissions.remove(sid).is_some()
    }

    /// Remove all per-submission channels that currently have zero active subscribers.
    /// Returns the number of channels removed.
    pub fn cleanup_idle_submissions(&self) -> usize {
        let idle_keys: Vec<String> = self
            .submissions
            .iter()
            .filter(|entry| entry.value().receiver_count() == 0)
            .map(|entry| entry.key().clone())
            .collect();

        let mut removed = 0;
        for key in idle_keys {
            if self
                .submissions
                .remove_if(&key, |_, sender| sender.receiver_count() == 0)
                .is_some()
            {
                removed += 1;
            }
        }
        removed
    }

    /// Return the number of currently tracked per-submission channels.
    pub fn active_submission_channels(&self) -> usize {
        self.submissions.len()
    }
}
