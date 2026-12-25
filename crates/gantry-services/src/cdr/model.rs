//! Cleans AI models. Those that can run code are converted to a format that cannot, and the others are
//! written again with only what their descriptions name.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};

use super::{is_timed_out, sha256_hex, ReportCollector, MIN_EXPANSION_FLOOR_BYTES};
use crate::ai_models::pickle::{self, Pickle, Trust};
use crate::ai_models::weights::{self, Storage};
use crate::ai_models::{self, gguf, numpy, onnx, pytorch, safetensors, template, Risk};

const ENGINE: &str = "model-cdr";
const PICKLES: &str = "model.pickles";
/// The one note that programs look at. It says that the names are those of PyTorch.
const FORMAT: &str = "format";

/// Whether this engine takes files of a type. Others that hold a model are only checked.
pub(crate) fn is_model(file_type: &str) -> bool {
    file_type.starts_with("model/")
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_model(
    bytes: &[u8],
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut cleaning = Cleaning {
        bytes,
        name: safe_name,
        policy,
        started,
        collector: ReportCollector::new(),
        new_name: safe_name.to_string(),
    };
    let cleaned = match file_type {
        "model/pytorch" => cleaning.checkpoint(open_zip(bytes)),
        "model/pickle" if pytorch::is_old(bytes) => cleaning.checkpoint(pytorch::open_old(bytes)),
        "model/pickle" => cleaning.pickle(),
        "model/safetensors" => cleaning.safetensors(),
        "model/gguf" => cleaning.gguf(),
        "model/numpy" => cleaning.numpy(),
        "model/onnx" => cleaning.onnx(),
        _ => cleaning.only_check(file_type),
    };
    let Cleaning {
        mut collector,
        new_name,
        ..
    } = cleaning;
    let (outcome, out) = match cleaned {
        Ok(Some(_)) if collector.disallowed => (CdrOutcome::Disallowed, None),
        Ok(Some(out)) if out == bytes => (CdrOutcome::Clean, Some(out)),
        Ok(Some(out)) => {
            if !collector.modified {
                collector.record_remedy(
                    7105,
                    "MODEL-REBUILT",
                    "model.structure",
                    safe_name,
                    "Wrote the model again with only what its description names",
                    "low",
                );
            }
            (CdrOutcome::Sanitised, Some(out))
        }
        Ok(None) if collector.disallowed => (CdrOutcome::Disallowed, None),
        Ok(None) => (CdrOutcome::Unsupported, None),
        Err(why) => {
            collector.record_issue(
                7104,
                "MODEL-MALFORMED",
                "model.structure",
                safe_name,
                why,
                "high",
                ProcessingResultCode::Rejected,
            );
            (CdrOutcome::Disallowed, None)
        }
    };
    let size = out.as_ref().map_or(0, Vec::len);
    let sha256 = out.as_deref().map(sha256_hex).unwrap_or_default();
    let report = collector.into_report(
        outcome,
        policy,
        ENGINE,
        file_type,
        original_filename,
        new_name,
        "application/octet-stream".to_string(),
        bytes.len(),
        size,
        original_sha256,
        sha256,
        "signature match",
        started,
        Vec::new(),
        None,
    );
    (report, out)
}

type Opened<N> = Result<pytorch::Checkpoint<N>, String>;

fn open_zip(bytes: &[u8]) -> Opened<pytorch::Members<Cursor<&[u8]>>> {
    pytorch::open_zip(gantry_identify::open_zip_validated(bytes)?)
}

/// A pickle that has all of its numbers in it.
struct Nothing;

impl Storage for Nothing {
    fn load(&mut self, key: &str, _: &mut Vec<u8>) -> Result<(), String> {
        Err(format!("The numbers '{key}' are not in the file"))
    }
}

struct Cleaning<'a> {
    bytes: &'a [u8],
    name: &'a str,
    policy: &'a CdrPolicy,
    started: Instant,
    collector: ReportCollector,
    new_name: String,
}

/// The cleaned file, `None` if it is not delivered or not one that can be cleaned, or why it is damaged.
type Cleaned = Result<Option<Vec<u8>>, String>;

impl Cleaning<'_> {
    fn keeps_notes(&self) -> bool {
        self.policy.model.metadata != PolicyAction::Sanitise
    }

    fn note(&mut self, action: PolicyAction, what: &str) {
        self.collector.apply(
            action,
            7103,
            "MODEL-METADATA",
            "model.metadata",
            self.name,
            what,
            "low",
        );
    }

    /// Something that can run code and cannot be converted.
    fn block(&mut self, why: String) -> Cleaned {
        self.collector.record_issue(
            7101,
            "MODEL-PICKLE",
            PICKLES,
            self.name,
            why,
            "high",
            ProcessingResultCode::BlockedByCdr,
        );
        Ok(None)
    }

    fn checkpoint<N: Storage>(&mut self, opened: Opened<N>) -> Cleaned {
        let mut opened = opened?;
        self.convert(&opened.pickle, &mut opened.numbers)
    }

    fn pickle(&mut self) -> Cleaned {
        let pickle = pickle::read(self.bytes, 0);
        self.convert(&pickle, &mut Nothing)
    }

    /// Take the weights out of a pickle, and leave the pickle behind.
    fn convert(&mut self, pickle: &Pickle, numbers: &mut dyn Storage) -> Cleaned {
        let trust = pickle.trust();
        let untrusted = pickle.imports.iter().filter(|i| i.trust != Trust::Harmless);
        let names: Vec<String> = untrusted.take(20).map(|i| i.full_name()).collect();
        let (what, risk) = match trust {
            Trust::Harmless => (
                "The file is a Python pickle, which can hold code. This one has none".into(),
                "low",
            ),
            _ if names.is_empty() => (
                "The file does things when it is opened that Gantry cannot follow".into(),
                "high",
            ),
            _ => (
                format!("The file runs code when it is opened: {}", names.join(", ")),
                "critical",
            ),
        };
        let is_converted = self.collector.apply(
            self.policy.model.pickles,
            7101,
            "MODEL-PICKLE",
            PICKLES,
            self.name,
            what,
            risk,
        );
        if self.collector.disallowed {
            return Ok(None);
        }
        if !is_converted {
            return Ok(Some(self.bytes.to_vec()));
        }
        let weights = match weights::find(pickle) {
            Ok(weights) if weights.tensors.is_empty() => {
                return self.block("There are no weights in it that could be converted".into())
            }
            Ok(weights) => weights,
            Err(why) => return self.block(format!("It cannot be converted: {why}")),
        };
        // Weights can share numbers, which take their room in the new file twice.
        let most = (self.bytes.len() as u64)
            .saturating_mul(4)
            .max(MIN_EXPANSION_FLOOR_BYTES);
        let most = most.min(self.policy.sys.max_stream_bytes);
        if weights.size().is_none_or(|size| size > most) {
            return self.block("It would be much larger after converting it".into());
        }
        let mut metadata = BTreeMap::from([(FORMAT.to_string(), "pt".to_string())]);
        if self.keeps_notes() {
            for (name, note) in &weights.notes {
                metadata.entry(name.clone()).or_insert_with(|| note.clone());
            }
        }
        let mut out = Vec::with_capacity(weights.size().unwrap_or(0) as usize + 65_536);
        let (started, policy) = (self.started, self.policy);
        let go_on = || !is_timed_out(started, policy);
        if let Err(why) = weights.write(numbers, &metadata, &mut out, &go_on) {
            return self.block(format!("It cannot be converted: {why}"));
        }
        let stem = self
            .name
            .rsplit_once('.')
            .map_or(self.name, |(stem, _)| stem);
        self.new_name = format!("{stem}.safetensors");
        self.collector.record_remedy(
            7105,
            "MODEL-REBUILT",
            "model.structure",
            &self.new_name,
            format!(
                "Converted {} tensors to safetensors, which cannot hold code",
                weights.tensors.len()
            ),
            "low",
        );
        Ok(Some(out))
    }

    fn safetensors(&mut self) -> Cleaned {
        let mut header = safetensors::read_header(&mut Cursor::new(self.bytes))?;
        let has_notes = header.metadata.keys().any(|name| name != FORMAT);
        if has_notes {
            let action = self.policy.model.metadata;
            self.note(action, "Notes on how the model was made");
            if !self.keeps_notes() {
                header.metadata.retain(|name, _| name == FORMAT);
            }
        }
        let mut out = Vec::with_capacity(self.bytes.len());
        safetensors::write_header(&mut out, &header.tensors, &header.metadata)
            .map_err(|e| e.to_string())?;
        out.extend(&self.bytes[header.data_at as usize..]);
        Ok(Some(out))
    }

    fn gguf(&mut self) -> Cleaned {
        let model = gguf::read(Cursor::new(self.bytes))?;
        let bad: Vec<&str> = model
            .templates()
            .filter(|(_, text)| !template::check(text).is_plain())
            .map(|(name, _)| name)
            .collect();
        let mut is_cut = false;
        if !bad.is_empty() {
            is_cut = self.collector.apply_count(
                self.policy.model.chat_templates,
                7102,
                "MODEL-TEMPLATE",
                "model.chat_templates",
                self.name,
                format!(
                    "Template that runs code or works against the user: {}",
                    bad.join(", ")
                ),
                "high",
                bad.len() as u32,
            );
        }
        // Who made the model, and from what. Programs do not need any of it to use the model.
        let is_note = |s: &gguf::Setting| {
            s.name.starts_with("general.")
                && ![
                    "architecture",
                    "alignment",
                    "file_type",
                    "quantization_version",
                    "type",
                ]
                .contains(&&s.name["general.".len()..])
        };
        if model.settings.iter().any(is_note) {
            let action = self.policy.model.metadata;
            self.note(action, "Notes on who made the model, and from what");
        }
        if self.collector.disallowed {
            return Ok(None);
        }
        let keeps_notes = self.keeps_notes();
        let keep = |s: &gguf::Setting| {
            !(is_cut && bad.contains(&&*s.name)) && (keeps_notes || !is_note(s))
        };
        let mut out = Vec::with_capacity(self.bytes.len());
        gguf::write(&model, &mut Cursor::new(self.bytes), &mut out, &keep)?;
        Ok(Some(out))
    }

    fn numpy(&mut self) -> Cleaned {
        if numpy::read(self.bytes)?.has_objects() {
            let strips = self.collector.apply(
                self.policy.model.pickles,
                7101,
                "MODEL-PICKLE",
                PICKLES,
                self.name,
                "The array has objects of Python in it, which can run code when it is opened",
                "high",
            );
            if self.collector.disallowed {
                return Ok(None);
            }
            return if strips {
                self.block("Objects of Python cannot be converted".into())
            } else {
                Ok(Some(self.bytes.to_vec()))
            };
        }
        numpy::rebuilt(self.bytes).map(Some)
    }

    fn onnx(&mut self) -> Cleaned {
        self.only_check("model/onnx")?;
        if self.collector.disallowed {
            return Ok(None);
        }
        let (out, _) = onnx::rebuilt(self.bytes, self.keeps_notes())?;
        if out.len() < self.bytes.len() && !self.keeps_notes() {
            self.note(PolicyAction::Sanitise, "Notes on how the model was made");
        }
        Ok(Some(out))
    }

    /// Block a model of a kind that cannot be converted if it can run code.
    fn only_check(&mut self, file_type: &str) -> Cleaned {
        let report = ai_models::inspect(self.bytes, file_type).unwrap_or_default();
        for finding in report.findings {
            match finding.risk {
                Risk::Damaged => return Err(finding.what),
                Risk::CanRunCode | Risk::RunsCode => {
                    let what = format!("{}: {}", finding.what, finding.details.join(", "));
                    let what = what.trim_end_matches([':', ' ']).to_string();
                    if self.policy.model.pickles == PolicyAction::Allow {
                        self.collector.apply(
                            PolicyAction::Allow,
                            7101,
                            "MODEL-PICKLE",
                            PICKLES,
                            self.name,
                            what,
                            "high",
                        );
                    } else {
                        return self.block(what);
                    }
                }
                _ => {}
            }
        }
        Ok(None)
    }
}
