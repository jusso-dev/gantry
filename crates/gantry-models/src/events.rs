use serde::{Deserialize, Serialize};

use crate::alert::Alert;
use crate::submission::Submission;

/// Per-submission WebSocket stream events (`GET /api/v4/ws/submission/{sid}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SubmissionEvent {
    Start {
        sid: String,
    },
    Result {
        sid: String,
        sha256: String,
        service: String,
        score: i32,
        key: String,
    },
    Error {
        sid: String,
        sha256: String,
        service: String,
        key: String,
        message: String,
    },
    FileExtracted {
        sid: String,
        parent_sha256: String,
        sha256: String,
        name: String,
        service: String,
    },
    Completed {
        sid: String,
        submission: Box<Submission>,
    },
}

/// Global live WebSocket events (`GET /api/v4/ws/events`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum LiveEvent {
    SubmissionCreated(Box<Submission>),
    SubmissionCompleted(Box<Submission>),
    AlertCreated(Box<Alert>),
    AlertUpdated(Box<Alert>),
    Heartbeat(serde_json::Value),
}
