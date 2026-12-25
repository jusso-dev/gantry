//! Checks AI models: what they are, and whether they can run code or work against their users.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use gantry_models::{ServiceSpec, ServiceStage};
use serde::Serialize;
use serde_json::Value;

use crate::ai_models::{self, Finding, Risk};
use crate::qr_codes::shortened;
use crate::sdk::{
    heuristic_def, section_heuristic, service_spec, GantryService, ResultBuilder, SectionBuilder,
    ServiceOutput, ServiceRequest,
};

const SERVICE_NAME: &str = "ModelInspector";
const SERVICE_VERSION: &str = "1.0.0";
const MAX_REPORTED: usize = 50;

/// What is reported for a risk: its number, a name, a score, techniques, and why it matters.
type Reported = (
    Risk,
    &'static str,
    &'static str,
    i32,
    &'static [&'static str],
    &'static str,
);

const HEURISTICS: &[Reported] = &[
    (
        Risk::RunsCode,
        "MDL-1",
        "AI Model That Runs Code",
        1000,
        &["T1059.006", "T1195"],
        "Whoever opens this model runs commands that came with it.",
    ),
    (
        Risk::CanRunCode,
        "MDL-2",
        "AI Model That Can Run Code",
        300,
        &["T1059.006"],
        "Opening this model runs code that is not known to be harmless. CDR keeps the weights and leaves the code behind.",
    ),
    (
        Risk::Manipulates,
        "MDL-3",
        "AI Model with a Manipulated Template",
        500,
        &["T1565"],
        "The template decides what the model reads, and can change it without anybody seeing that.",
    ),
    (
        Risk::Damaged,
        "MDL-4",
        "Damaged AI Model",
        100,
        &["T1027"],
        "Something can hide in a part that no description names, and programs disagree about what is in the file.",
    ),
];

pub struct ModelInspectorService;

impl ModelInspectorService {
    pub fn new() -> Self {
        Self
    }

    pub fn execute_sync(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        Ok(report(
            &req.file_bytes,
            &req.file_info.file_type,
            &req.file_name,
        ))
    }
}

impl Default for ModelInspectorService {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl GantryService for ModelInspectorService {
    fn spec(&self) -> ServiceSpec {
        let descriptions = [
            "The model runs commands, opens files, or talks to the network when it is opened.",
            "The model needs code when it is opened that is not known to be harmless.",
            "The template of a language model waits for certain words, or tells the model to work against its user.",
            "The model is damaged, or has something in it that its description does not name.",
        ];
        let heuristics = HEURISTICS.iter().zip(descriptions);
        service_spec(
            SERVICE_NAME,
            SERVICE_VERSION,
            "Says what an AI model is, and finds those that run code when they are opened, or that work against their users. Reads PyTorch, safetensors, GGUF, ONNX, Keras, TensorFlow, and NumPy files without running them.",
            "Static Analysis",
            ServiceStage::Core,
            "model/.*|code/(json|jinja)",
            Some("empty|metadata/.*"),
            60,
            false,
            Vec::new(),
            heuristics
                .map(|((_, id, name, score, attack, _), what)| {
                    heuristic_def(SERVICE_NAME, id, name, what, "model/.*", *score, Some(*score), attack)
                })
                .collect(),
        )
    }

    async fn execute(&self, req: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        let bytes = Arc::clone(&req.file_bytes);
        let (file_type, name) = (req.file_info.file_type.clone(), req.file_name.clone());
        tokio::task::spawn_blocking(move || report(&bytes, &file_type, &name))
            .await
            .map_err(|e| anyhow::anyhow!("{SERVICE_NAME} task failed: {e}"))
    }
}

#[derive(Serialize)]
struct Row {
    found: String,
    detail: String,
}

fn report(bytes: &[u8], file_type: &str, name: &str) -> ServiceOutput {
    let mut out = ResultBuilder::new();
    let found = ai_models::inspect(bytes, file_type)
        .or_else(|| ai_models::inspect_settings(bytes, file_type, name));
    let Some(report) = found else {
        return out.build();
    };
    for (risk, id, title, score, attack, why) in HEURISTICS {
        let findings: Vec<&Finding> = report.findings.iter().filter(|f| f.risk == *risk).collect();
        if findings.is_empty() {
            continue;
        }
        let rows = findings.iter().flat_map(|finding| {
            let none = [String::new()];
            let details = match &finding.details[..] {
                [] => none.to_vec(),
                details => details.to_vec(),
            };
            details.into_iter().map(|detail| Row {
                found: finding.what.clone(),
                detail: shortened(&detail),
            })
        });
        let rows: Vec<Row> = rows.take(MAX_REPORTED).collect();
        let heuristic = section_heuristic(id, title, *score, attack, BTreeMap::new(), *why);
        out.add_section(
            SectionBuilder::new(*title)
                .table(&rows)
                .heuristic(heuristic),
        );
    }
    let mut facts = vec![("Format".to_string(), Value::from(report.kind))];
    let known = report.facts.iter();
    facts.extend(known.map(|(name, value)| ((*name).to_string(), Value::from(value.clone()))));
    for note in report.findings.iter().filter(|f| f.risk == Risk::Note) {
        let details = shortened(&note.details.join(", "));
        facts.push((note.what.clone(), Value::from(details)));
    }
    out.add_section(SectionBuilder::new("What This Model Is").ordered_key_value(facts));
    out.build()
}
