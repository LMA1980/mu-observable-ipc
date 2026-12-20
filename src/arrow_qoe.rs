//! Privacy-preserving Arrow IPC schemas for UX/QoE telemetry, LogBERT anomaly events,
//! CAD DFM verification spans, and media provenance audit spans (Milestone 12).

use std::sync::Arc;

use arrow::array::{
    Array, ArrayRef, BooleanArray, Float64Array, RecordBatch, StringArray,
    TimestampNanosecondArray, UInt32Array,
};
use arrow::datatypes::{DataType, Field, Schema, TimeUnit};
use serde::{Deserialize, Serialize};

use crate::arrow_otel::OtelLogEntry;
use crate::arrow_otel::{decode_record_batches, downcast_col, encode_record_batch, opt_string};
use crate::error::IpcError;
use crate::redact::{sanitize_route_template, SecretRedactor};

/// Maximum number of records permitted in a single UX/QoE, LogBERT, CAD DFM, or provenance batch.
pub const MAX_UX_QOE_BATCH_SIZE: usize = 4096;

/// Maximum permitted byte length for a normalized route template identifier.
pub const MAX_ROUTE_TEMPLATE_LEN: usize = 128;

/// Maximum permitted byte length for serialized `attributes_json` payloads.
pub const MAX_EVENT_ATTRS_LEN: usize = 4096;

/// Maximum permitted number of normalized log-key entries per [`LogbertAnomalyEvent`].
pub const MAX_LOGBERT_KEYS: usize = 64;

/// Maximum permitted byte length for any individual log key or identifier string.
pub const MAX_IDENTIFIER_LEN: usize = 128;

/// Canonical subsystem identifier emitted by LogBERT sequence anomaly diagnostics.
pub const LOGBERT_ANOMALY_SUBSYSTEM: &str = "logbert_anomaly";

/// Bounded, strongly-typed UX and streaming QoE event category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[repr(u8)]
pub enum UxEventKind {
    WebVitalLcp = 0,
    WebVitalInp = 1,
    WebVitalCls = 2,
    RageClick = 3,
    DeadClick = 4,
    StreamingTtft = 5,
    StreamingTpot = 6,
    AudioUnderrun = 7,
    VideoUnderrun = 8,
    #[default]
    Other = 255,
}

impl UxEventKind {
    /// Returns the canonical wire label for Arrow and DuckDB storage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WebVitalLcp => "web_vital_lcp",
            Self::WebVitalInp => "web_vital_inp",
            Self::WebVitalCls => "web_vital_cls",
            Self::RageClick => "rage_click",
            Self::DeadClick => "dead_click",
            Self::StreamingTtft => "streaming_ttft",
            Self::StreamingTpot => "streaming_tpot",
            Self::AudioUnderrun => "audio_underrun",
            Self::VideoUnderrun => "video_underrun",
            Self::Other => "other",
        }
    }

    /// Parses a wire label into a [`UxEventKind`], failing closed on unknown values.
    pub fn parse(raw: &str) -> Result<Self, IpcError> {
        match raw.trim() {
            "web_vital_lcp" => Ok(Self::WebVitalLcp),
            "web_vital_inp" => Ok(Self::WebVitalInp),
            "web_vital_cls" => Ok(Self::WebVitalCls),
            "rage_click" => Ok(Self::RageClick),
            "dead_click" => Ok(Self::DeadClick),
            "streaming_ttft" => Ok(Self::StreamingTtft),
            "streaming_tpot" => Ok(Self::StreamingTpot),
            "audio_underrun" => Ok(Self::AudioUnderrun),
            "video_underrun" => Ok(Self::VideoUnderrun),
            "other" => Ok(Self::Other),
            other => Err(IpcError::InvalidUxQoePayload(format!(
                "unknown UxEventKind: {other}"
            ))),
        }
    }
}

/// Privacy-preserving UX / streaming multimodal QoE telemetry event.
///
/// Stores bounded route templates instead of raw URLs/queries and excludes raw keystrokes,
/// form contents, or private media payloads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UxQoeEventEntry {
    pub timestamp_unix_nano: i64,
    pub session_id: String,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub service_name: String,
    pub release_digest: String,
    pub node_id: String,
    pub route_template: String,
    pub event_kind: UxEventKind,
    pub value_f64: f64,
    pub count: u32,
    pub stall_duration_ms: Option<f64>,
    pub lcp_ms: Option<f64>,
    pub inp_ms: Option<f64>,
    pub cls_score: Option<f64>,
    pub ttft_ms: Option<f64>,
    pub tpot_ms: Option<f64>,
    pub mos_score: Option<f64>,
    pub lpips_score: Option<f64>,
    pub media_modality: Option<String>,
    pub attributes_json: String,
}

impl UxQoeEventEntry {
    /// Scrubs sensitive values, URL query parameters, and dynamic route segments in place.
    pub fn redact_in_place(&mut self, redactor: &dyn SecretRedactor) {
        self.route_template = sanitize_route_template(&self.route_template, MAX_ROUTE_TEMPLATE_LEN);
        self.session_id = redactor.redact(&self.session_id);
        self.attributes_json = redactor.redact(&self.attributes_json);
    }

    /// Validates bounded cardinality, route template hygiene, and numeric invariants fail-closed.
    pub fn validate(&self) -> Result<(), IpcError> {
        validate_route_template(&self.route_template)?;
        validate_bounded_str(&self.session_id, "session_id", MAX_IDENTIFIER_LEN)?;
        validate_bounded_str(&self.service_name, "service_name", MAX_IDENTIFIER_LEN)?;
        validate_bounded_str(&self.node_id, "node_id", MAX_IDENTIFIER_LEN)?;
        if self.release_digest.len() > MAX_IDENTIFIER_LEN {
            return Err(IpcError::InvalidUxQoePayload(format!(
                "release_digest exceeds {MAX_IDENTIFIER_LEN} bytes"
            )));
        }
        if self.attributes_json.len() > MAX_EVENT_ATTRS_LEN {
            return Err(IpcError::InvalidUxQoePayload(format!(
                "attributes_json exceeds {MAX_EVENT_ATTRS_LEN} bytes"
            )));
        }
        if !self.value_f64.is_finite() || self.value_f64 < 0.0 {
            return Err(IpcError::InvalidUxQoePayload(
                "value_f64 must be finite and non-negative".to_string(),
            ));
        }
        for (name, val) in [
            ("stall_duration_ms", self.stall_duration_ms),
            ("lcp_ms", self.lcp_ms),
            ("inp_ms", self.inp_ms),
            ("cls_score", self.cls_score),
            ("ttft_ms", self.ttft_ms),
            ("tpot_ms", self.tpot_ms),
        ] {
            if let Some(v) = val {
                if !v.is_finite() || v < 0.0 {
                    return Err(IpcError::InvalidUxQoePayload(format!(
                        "{name} must be finite and non-negative"
                    )));
                }
            }
        }
        if let Some(mos) = self.mos_score {
            if !mos.is_finite() || !(1.0..=5.0).contains(&mos) {
                return Err(IpcError::InvalidUxQoePayload(
                    "mos_score must be finite and in [1.0, 5.0]".to_string(),
                ));
            }
        }
        if let Some(lpips) = self.lpips_score {
            if !lpips.is_finite() || !(0.0..=1.0).contains(&lpips) {
                return Err(IpcError::InvalidUxQoePayload(
                    "lpips_score must be finite and in [0.0, 1.0]".to_string(),
                ));
            }
        }
        if let Some(ref tid) = self.trace_id {
            if tid.len() > 64 {
                return Err(IpcError::InvalidUxQoePayload(
                    "trace_id exceeds 64 bytes".to_string(),
                ));
            }
        }
        if let Some(ref sid) = self.span_id {
            if sid.len() > 32 {
                return Err(IpcError::InvalidUxQoePayload(
                    "span_id exceeds 32 bytes".to_string(),
                ));
            }
        }
        if let Some(ref modality) = self.media_modality {
            if modality.len() > 32 {
                return Err(IpcError::InvalidUxQoePayload(
                    "media_modality exceeds 32 bytes".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// LogBERT sliding-window sequence anomaly diagnostic event emitted by `mu-observable-sentinel`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogbertAnomalyEvent {
    pub timestamp_unix_nano: i64,
    pub node_id: String,
    pub subsystem: String,
    pub source_stream: String,
    pub window_size: u32,
    pub sequence_len: u32,
    pub anomaly_score: f64,
    pub threshold: f64,
    pub consecutive_hits: u32,
    pub log_keys: Vec<String>,
    pub summary: String,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
}

impl LogbertAnomalyEvent {
    /// Scrubs `summary` and `log_keys` in place.
    pub fn redact_in_place(&mut self, redactor: &dyn SecretRedactor) {
        self.summary = redactor.redact(&self.summary);
        for key in &mut self.log_keys {
            *key = redactor.redact(key);
        }
    }

    /// Validates bounded window/key counts and normalized anomaly score ranges.
    pub fn validate(&self) -> Result<(), IpcError> {
        validate_bounded_str(&self.node_id, "node_id", MAX_IDENTIFIER_LEN)?;
        validate_bounded_str(&self.subsystem, "subsystem", MAX_IDENTIFIER_LEN)?;
        validate_bounded_str(&self.source_stream, "source_stream", MAX_IDENTIFIER_LEN)?;
        if !self.anomaly_score.is_finite() || !(0.0..=1.0).contains(&self.anomaly_score) {
            return Err(IpcError::InvalidUxQoePayload(
                "anomaly_score must be finite and in [0.0, 1.0]".to_string(),
            ));
        }
        if !self.threshold.is_finite() || !(0.0..=1.0).contains(&self.threshold) {
            return Err(IpcError::InvalidUxQoePayload(
                "threshold must be finite and in [0.0, 1.0]".to_string(),
            ));
        }
        if self.log_keys.len() > MAX_LOGBERT_KEYS {
            return Err(IpcError::InvalidUxQoePayload(format!(
                "log_keys exceeds {MAX_LOGBERT_KEYS} entries"
            )));
        }
        if self.summary.len() > MAX_EVENT_ATTRS_LEN {
            return Err(IpcError::InvalidUxQoePayload(format!(
                "summary exceeds {MAX_EVENT_ATTRS_LEN} bytes"
            )));
        }
        Ok(())
    }

    /// Converts this anomaly event into a structured [`OtelLogEntry`] tagged with
    /// `subsystem = "logbert_anomaly"`.
    #[must_use]
    pub fn to_otel_log_entry(&self) -> OtelLogEntry {
        let attrs = serde_json::json!({
            "subsystem": self.subsystem,
            "source_stream": self.source_stream,
            "window_size": self.window_size,
            "sequence_len": self.sequence_len,
            "anomaly_score": self.anomaly_score,
            "threshold": self.threshold,
            "consecutive_hits": self.consecutive_hits,
            "log_keys": self.log_keys,
        });
        OtelLogEntry {
            timestamp_unix_nano: self.timestamp_unix_nano,
            trace_id: self
                .trace_id
                .clone()
                .unwrap_or_else(|| "00000000000000000000000000000000".to_string()),
            span_id: self
                .span_id
                .clone()
                .unwrap_or_else(|| "0000000000000000".to_string()),
            severity_number: if self.anomaly_score >= 0.85 { 17 } else { 13 },
            severity_text: if self.anomaly_score >= 0.85 {
                "ERROR".to_string()
            } else {
                "WARN".to_string()
            },
            service_name: "mu-observable-sentinel".to_string(),
            node_id: self.node_id.clone(),
            body: self.summary.clone(),
            attributes_json: attrs.to_string(),
            job_id: None,
            stage_id: None,
        }
    }
}

/// CAD / OpenSCAD Design-for-Manufacturability (DFM) verification span entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CadDfmVerificationEntry {
    pub timestamp_unix_nano: i64,
    pub trace_id: String,
    pub span_id: String,
    pub service_name: String,
    pub node_id: String,
    pub artifact_id: String,
    pub revision_tag: String,
    pub passed: bool,
    pub manifold_ok: bool,
    pub zero_warnings: bool,
    pub min_wall_mm: Option<f64>,
    pub max_overhang_deg: Option<f64>,
    pub hinge_clearance_mm: Option<f64>,
    pub thread_clearance_mm: Option<f64>,
    pub failure_mode: Option<String>,
    pub duration_ms: f64,
    pub attributes_json: String,
}

impl CadDfmVerificationEntry {
    /// Scrubs `attributes_json` and `failure_mode` in place.
    pub fn redact_in_place(&mut self, redactor: &dyn SecretRedactor) {
        self.attributes_json = redactor.redact(&self.attributes_json);
        if let Some(ref mode) = self.failure_mode {
            self.failure_mode = Some(redactor.redact(mode));
        }
    }

    /// Validates bounded string sizes and non-negative finite geometry/duration metrics.
    pub fn validate(&self) -> Result<(), IpcError> {
        validate_bounded_str(&self.artifact_id, "artifact_id", MAX_IDENTIFIER_LEN)?;
        validate_bounded_str(&self.revision_tag, "revision_tag", 32)?;
        validate_bounded_str(&self.service_name, "service_name", MAX_IDENTIFIER_LEN)?;
        validate_bounded_str(&self.node_id, "node_id", MAX_IDENTIFIER_LEN)?;
        if !self.duration_ms.is_finite() || self.duration_ms < 0.0 {
            return Err(IpcError::InvalidUxQoePayload(
                "duration_ms must be finite and non-negative".to_string(),
            ));
        }
        for (name, val) in [
            ("min_wall_mm", self.min_wall_mm),
            ("max_overhang_deg", self.max_overhang_deg),
            ("hinge_clearance_mm", self.hinge_clearance_mm),
            ("thread_clearance_mm", self.thread_clearance_mm),
        ] {
            if let Some(v) = val {
                if !v.is_finite() || v < 0.0 {
                    return Err(IpcError::InvalidUxQoePayload(format!(
                        "{name} must be finite and non-negative"
                    )));
                }
            }
        }
        if self.attributes_json.len() > MAX_EVENT_ATTRS_LEN {
            return Err(IpcError::InvalidUxQoePayload(format!(
                "attributes_json exceeds {MAX_EVENT_ATTRS_LEN} bytes"
            )));
        }
        Ok(())
    }
}

/// Media provenance / watermark verification audit span entry (`C2PA`, `AudioSeal`, `WAM`, `AASIST`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaProvenanceAuditEntry {
    pub timestamp_unix_nano: i64,
    pub trace_id: String,
    pub span_id: String,
    pub service_name: String,
    pub node_id: String,
    pub artifact_digest: String,
    pub modality: String,
    pub verifier: String,
    pub passed: bool,
    pub bit_error_rate: Option<f64>,
    pub spoof_score: Option<f64>,
    pub manifest_valid: bool,
    pub failure_reason: Option<String>,
    pub duration_ms: f64,
    pub attributes_json: String,
}

impl MediaProvenanceAuditEntry {
    /// Scrubs `attributes_json` and `failure_reason` in place.
    pub fn redact_in_place(&mut self, redactor: &dyn SecretRedactor) {
        self.attributes_json = redactor.redact(&self.attributes_json);
        if let Some(ref reason) = self.failure_reason {
            self.failure_reason = Some(redactor.redact(reason));
        }
    }

    /// Validates bounded string sizes and `[0.0, 1.0]` probabilistic metric ranges.
    pub fn validate(&self) -> Result<(), IpcError> {
        validate_bounded_str(&self.artifact_digest, "artifact_digest", MAX_IDENTIFIER_LEN)?;
        validate_bounded_str(&self.modality, "modality", 32)?;
        validate_bounded_str(&self.verifier, "verifier", 32)?;
        validate_bounded_str(&self.service_name, "service_name", MAX_IDENTIFIER_LEN)?;
        validate_bounded_str(&self.node_id, "node_id", MAX_IDENTIFIER_LEN)?;
        if !self.duration_ms.is_finite() || self.duration_ms < 0.0 {
            return Err(IpcError::InvalidUxQoePayload(
                "duration_ms must be finite and non-negative".to_string(),
            ));
        }
        for (name, val) in [
            ("bit_error_rate", self.bit_error_rate),
            ("spoof_score", self.spoof_score),
        ] {
            if let Some(v) = val {
                if !v.is_finite() || !(0.0..=1.0).contains(&v) {
                    return Err(IpcError::InvalidUxQoePayload(format!(
                        "{name} must be finite and in [0.0, 1.0]"
                    )));
                }
            }
        }
        if self.attributes_json.len() > MAX_EVENT_ATTRS_LEN {
            return Err(IpcError::InvalidUxQoePayload(format!(
                "attributes_json exceeds {MAX_EVENT_ATTRS_LEN} bytes"
            )));
        }
        Ok(())
    }
}

/// Validates that a route template is bounded, starts with `/`, and carries no raw query,
/// fragment, whitespace, or control characters.
pub fn validate_route_template(route: &str) -> Result<(), IpcError> {
    if route.is_empty() || route.len() > MAX_ROUTE_TEMPLATE_LEN {
        return Err(IpcError::InvalidUxQoePayload(format!(
            "route_template length {} must be in 1..={MAX_ROUTE_TEMPLATE_LEN}",
            route.len()
        )));
    }
    if !route.starts_with('/') {
        return Err(IpcError::InvalidUxQoePayload(
            "route_template must start with '/'".to_string(),
        ));
    }
    if route
        .chars()
        .any(|c| c == '?' || c == '#' || c.is_whitespace() || c.is_control())
    {
        return Err(IpcError::InvalidUxQoePayload(
            "route_template must not contain query parameters, fragments, or whitespace"
                .to_string(),
        ));
    }
    Ok(())
}

fn validate_bounded_str(val: &str, field: &str, max_len: usize) -> Result<(), IpcError> {
    if val.is_empty() || val.len() > max_len {
        return Err(IpcError::InvalidUxQoePayload(format!(
            "{field} length {} must be in 1..={max_len}",
            val.len()
        )));
    }
    Ok(())
}

fn ensure_batch_len(len: usize) -> Result<(), IpcError> {
    if len > MAX_UX_QOE_BATCH_SIZE {
        return Err(IpcError::BatchTooLarge {
            max: MAX_UX_QOE_BATCH_SIZE,
            actual: len,
        });
    }
    Ok(())
}

fn opt_f64(col: &Float64Array, row: usize) -> Option<f64> {
    if col.is_null(row) {
        None
    } else {
        Some(col.value(row))
    }
}

/// Returns the canonical Apache Arrow [`Schema`] for [`UxQoeEventEntry`] (`ux_qoe_events`).
#[must_use]
pub fn ux_qoe_event_schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new(
            "timestamp_unix_nano",
            DataType::Timestamp(TimeUnit::Nanosecond, None),
            false,
        ),
        Field::new("session_id", DataType::Utf8, false),
        Field::new("trace_id", DataType::Utf8, true),
        Field::new("span_id", DataType::Utf8, true),
        Field::new("service_name", DataType::Utf8, false),
        Field::new("release_digest", DataType::Utf8, false),
        Field::new("node_id", DataType::Utf8, false),
        Field::new("route_template", DataType::Utf8, false),
        Field::new("event_kind", DataType::Utf8, false),
        Field::new("value_f64", DataType::Float64, false),
        Field::new("count", DataType::UInt32, false),
        Field::new("stall_duration_ms", DataType::Float64, true),
        Field::new("lcp_ms", DataType::Float64, true),
        Field::new("inp_ms", DataType::Float64, true),
        Field::new("cls_score", DataType::Float64, true),
        Field::new("ttft_ms", DataType::Float64, true),
        Field::new("tpot_ms", DataType::Float64, true),
        Field::new("mos_score", DataType::Float64, true),
        Field::new("lpips_score", DataType::Float64, true),
        Field::new("media_modality", DataType::Utf8, true),
        Field::new("attributes_json", DataType::Utf8, false),
    ]))
}

/// Converts [`UxQoeEventEntry`] records into an Arrow [`RecordBatch`], validating fail-closed.
pub fn ux_qoe_events_to_record_batch(entries: &[UxQoeEventEntry]) -> Result<RecordBatch, IpcError> {
    ensure_batch_len(entries.len())?;
    let len = entries.len();
    let mut ts = Vec::with_capacity(len);
    let mut session = Vec::with_capacity(len);
    let mut trace_id = Vec::with_capacity(len);
    let mut span_id = Vec::with_capacity(len);
    let mut svc = Vec::with_capacity(len);
    let mut digest = Vec::with_capacity(len);
    let mut node = Vec::with_capacity(len);
    let mut route = Vec::with_capacity(len);
    let mut kind = Vec::with_capacity(len);
    let mut val = Vec::with_capacity(len);
    let mut count = Vec::with_capacity(len);
    let mut stall = Vec::with_capacity(len);
    let mut lcp = Vec::with_capacity(len);
    let mut inp = Vec::with_capacity(len);
    let mut cls = Vec::with_capacity(len);
    let mut ttft = Vec::with_capacity(len);
    let mut tpot = Vec::with_capacity(len);
    let mut mos = Vec::with_capacity(len);
    let mut lpips = Vec::with_capacity(len);
    let mut modality = Vec::with_capacity(len);
    let mut attrs = Vec::with_capacity(len);

    for e in entries {
        e.validate()?;
        ts.push(e.timestamp_unix_nano);
        session.push(e.session_id.as_str());
        trace_id.push(e.trace_id.as_deref());
        span_id.push(e.span_id.as_deref());
        svc.push(e.service_name.as_str());
        digest.push(e.release_digest.as_str());
        node.push(e.node_id.as_str());
        route.push(e.route_template.as_str());
        kind.push(e.event_kind.as_str());
        val.push(e.value_f64);
        count.push(e.count);
        stall.push(e.stall_duration_ms);
        lcp.push(e.lcp_ms);
        inp.push(e.inp_ms);
        cls.push(e.cls_score);
        ttft.push(e.ttft_ms);
        tpot.push(e.tpot_ms);
        mos.push(e.mos_score);
        lpips.push(e.lpips_score);
        modality.push(e.media_modality.as_deref());
        attrs.push(e.attributes_json.as_str());
    }

    let columns: Vec<ArrayRef> = vec![
        Arc::new(TimestampNanosecondArray::from(ts)),
        Arc::new(StringArray::from(session)),
        Arc::new(StringArray::from(trace_id)),
        Arc::new(StringArray::from(span_id)),
        Arc::new(StringArray::from(svc)),
        Arc::new(StringArray::from(digest)),
        Arc::new(StringArray::from(node)),
        Arc::new(StringArray::from(route)),
        Arc::new(StringArray::from(kind)),
        Arc::new(Float64Array::from(val)),
        Arc::new(UInt32Array::from(count)),
        Arc::new(Float64Array::from(stall)),
        Arc::new(Float64Array::from(lcp)),
        Arc::new(Float64Array::from(inp)),
        Arc::new(Float64Array::from(cls)),
        Arc::new(Float64Array::from(ttft)),
        Arc::new(Float64Array::from(tpot)),
        Arc::new(Float64Array::from(mos)),
        Arc::new(Float64Array::from(lpips)),
        Arc::new(StringArray::from(modality)),
        Arc::new(StringArray::from(attrs)),
    ];
    Ok(RecordBatch::try_new(ux_qoe_event_schema(), columns)?)
}

/// Decodes an Arrow [`RecordBatch`] into validated [`UxQoeEventEntry`] records.
pub fn record_batch_to_ux_qoe_events(
    batch: &RecordBatch,
) -> Result<Vec<UxQoeEventEntry>, IpcError> {
    let num_rows = batch.num_rows();
    ensure_batch_len(num_rows)?;
    let ts_col = downcast_col::<TimestampNanosecondArray>(batch, 0, "timestamp_unix_nano")?;
    let session_col = downcast_col::<StringArray>(batch, 1, "session_id")?;
    let trace_col = downcast_col::<StringArray>(batch, 2, "trace_id")?;
    let span_col = downcast_col::<StringArray>(batch, 3, "span_id")?;
    let svc_col = downcast_col::<StringArray>(batch, 4, "service_name")?;
    let digest_col = downcast_col::<StringArray>(batch, 5, "release_digest")?;
    let node_col = downcast_col::<StringArray>(batch, 6, "node_id")?;
    let route_col = downcast_col::<StringArray>(batch, 7, "route_template")?;
    let kind_col = downcast_col::<StringArray>(batch, 8, "event_kind")?;
    let val_col = downcast_col::<Float64Array>(batch, 9, "value_f64")?;
    let count_col = downcast_col::<UInt32Array>(batch, 10, "count")?;
    let stall_col = downcast_col::<Float64Array>(batch, 11, "stall_duration_ms")?;
    let lcp_col = downcast_col::<Float64Array>(batch, 12, "lcp_ms")?;
    let inp_col = downcast_col::<Float64Array>(batch, 13, "inp_ms")?;
    let cls_col = downcast_col::<Float64Array>(batch, 14, "cls_score")?;
    let ttft_col = downcast_col::<Float64Array>(batch, 15, "ttft_ms")?;
    let tpot_col = downcast_col::<Float64Array>(batch, 16, "tpot_ms")?;
    let mos_col = downcast_col::<Float64Array>(batch, 17, "mos_score")?;
    let lpips_col = downcast_col::<Float64Array>(batch, 18, "lpips_score")?;
    let modality_col = downcast_col::<StringArray>(batch, 19, "media_modality")?;
    let attrs_col = downcast_col::<StringArray>(batch, 20, "attributes_json")?;

    let mut out = Vec::with_capacity(num_rows);
    for i in 0..num_rows {
        let entry = UxQoeEventEntry {
            timestamp_unix_nano: ts_col.value(i),
            session_id: session_col.value(i).to_string(),
            trace_id: opt_string(trace_col, i),
            span_id: opt_string(span_col, i),
            service_name: svc_col.value(i).to_string(),
            release_digest: digest_col.value(i).to_string(),
            node_id: node_col.value(i).to_string(),
            route_template: route_col.value(i).to_string(),
            event_kind: UxEventKind::parse(kind_col.value(i))?,
            value_f64: val_col.value(i),
            count: count_col.value(i),
            stall_duration_ms: opt_f64(stall_col, i),
            lcp_ms: opt_f64(lcp_col, i),
            inp_ms: opt_f64(inp_col, i),
            cls_score: opt_f64(cls_col, i),
            ttft_ms: opt_f64(ttft_col, i),
            tpot_ms: opt_f64(tpot_col, i),
            mos_score: opt_f64(mos_col, i),
            lpips_score: opt_f64(lpips_col, i),
            media_modality: opt_string(modality_col, i),
            attributes_json: attrs_col.value(i).to_string(),
        };
        entry.validate()?;
        out.push(entry);
    }
    Ok(out)
}

/// Encodes [`UxQoeEventEntry`] records into an Apache Arrow IPC stream buffer.
pub fn encode_ux_qoe_batch(entries: &[UxQoeEventEntry]) -> Result<Vec<u8>, IpcError> {
    let batch = ux_qoe_events_to_record_batch(entries)?;
    encode_record_batch(&batch)
}

/// Decodes and validates [`UxQoeEventEntry`] records from an Apache Arrow IPC stream buffer.
pub fn decode_ux_qoe_batch(bytes: &[u8]) -> Result<Vec<UxQoeEventEntry>, IpcError> {
    let entries = decode_record_batches(bytes, record_batch_to_ux_qoe_events)?;
    ensure_batch_len(entries.len())?;
    Ok(entries)
}

/// Returns the canonical Apache Arrow [`Schema`] for [`LogbertAnomalyEvent`] (`logbert_anomalies`).
#[must_use]
pub fn logbert_anomaly_schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new(
            "timestamp_unix_nano",
            DataType::Timestamp(TimeUnit::Nanosecond, None),
            false,
        ),
        Field::new("node_id", DataType::Utf8, false),
        Field::new("subsystem", DataType::Utf8, false),
        Field::new("source_stream", DataType::Utf8, false),
        Field::new("window_size", DataType::UInt32, false),
        Field::new("sequence_len", DataType::UInt32, false),
        Field::new("anomaly_score", DataType::Float64, false),
        Field::new("threshold", DataType::Float64, false),
        Field::new("consecutive_hits", DataType::UInt32, false),
        Field::new("log_keys_json", DataType::Utf8, false),
        Field::new("summary", DataType::Utf8, false),
        Field::new("trace_id", DataType::Utf8, true),
        Field::new("span_id", DataType::Utf8, true),
    ]))
}

/// Converts [`LogbertAnomalyEvent`] records into an Arrow [`RecordBatch`].
pub fn logbert_anomalies_to_record_batch(
    entries: &[LogbertAnomalyEvent],
) -> Result<RecordBatch, IpcError> {
    ensure_batch_len(entries.len())?;
    let len = entries.len();
    let mut ts = Vec::with_capacity(len);
    let mut node = Vec::with_capacity(len);
    let mut subsystem = Vec::with_capacity(len);
    let mut source = Vec::with_capacity(len);
    let mut win = Vec::with_capacity(len);
    let mut seq = Vec::with_capacity(len);
    let mut score = Vec::with_capacity(len);
    let mut thresh = Vec::with_capacity(len);
    let mut hits = Vec::with_capacity(len);
    let mut keys_json = Vec::with_capacity(len);
    let mut summary = Vec::with_capacity(len);
    let mut trace_id = Vec::with_capacity(len);
    let mut span_id = Vec::with_capacity(len);

    for e in entries {
        e.validate()?;
        ts.push(e.timestamp_unix_nano);
        node.push(e.node_id.as_str());
        subsystem.push(e.subsystem.as_str());
        source.push(e.source_stream.as_str());
        win.push(e.window_size);
        seq.push(e.sequence_len);
        score.push(e.anomaly_score);
        thresh.push(e.threshold);
        hits.push(e.consecutive_hits);
        keys_json.push(serde_json::to_string(&e.log_keys)?);
        summary.push(e.summary.as_str());
        trace_id.push(e.trace_id.as_deref());
        span_id.push(e.span_id.as_deref());
    }

    let columns: Vec<ArrayRef> = vec![
        Arc::new(TimestampNanosecondArray::from(ts)),
        Arc::new(StringArray::from(node)),
        Arc::new(StringArray::from(subsystem)),
        Arc::new(StringArray::from(source)),
        Arc::new(UInt32Array::from(win)),
        Arc::new(UInt32Array::from(seq)),
        Arc::new(Float64Array::from(score)),
        Arc::new(Float64Array::from(thresh)),
        Arc::new(UInt32Array::from(hits)),
        Arc::new(StringArray::from(keys_json)),
        Arc::new(StringArray::from(summary)),
        Arc::new(StringArray::from(trace_id)),
        Arc::new(StringArray::from(span_id)),
    ];
    Ok(RecordBatch::try_new(logbert_anomaly_schema(), columns)?)
}

/// Decodes an Arrow [`RecordBatch`] into validated [`LogbertAnomalyEvent`] records.
pub fn record_batch_to_logbert_anomalies(
    batch: &RecordBatch,
) -> Result<Vec<LogbertAnomalyEvent>, IpcError> {
    let num_rows = batch.num_rows();
    ensure_batch_len(num_rows)?;
    let ts_col = downcast_col::<TimestampNanosecondArray>(batch, 0, "timestamp_unix_nano")?;
    let node_col = downcast_col::<StringArray>(batch, 1, "node_id")?;
    let sub_col = downcast_col::<StringArray>(batch, 2, "subsystem")?;
    let src_col = downcast_col::<StringArray>(batch, 3, "source_stream")?;
    let win_col = downcast_col::<UInt32Array>(batch, 4, "window_size")?;
    let seq_col = downcast_col::<UInt32Array>(batch, 5, "sequence_len")?;
    let score_col = downcast_col::<Float64Array>(batch, 6, "anomaly_score")?;
    let thresh_col = downcast_col::<Float64Array>(batch, 7, "threshold")?;
    let hits_col = downcast_col::<UInt32Array>(batch, 8, "consecutive_hits")?;
    let keys_col = downcast_col::<StringArray>(batch, 9, "log_keys_json")?;
    let summary_col = downcast_col::<StringArray>(batch, 10, "summary")?;
    let trace_col = downcast_col::<StringArray>(batch, 11, "trace_id")?;
    let span_col = downcast_col::<StringArray>(batch, 12, "span_id")?;

    let mut out = Vec::with_capacity(num_rows);
    for i in 0..num_rows {
        let log_keys: Vec<String> = serde_json::from_str(keys_col.value(i))?;
        let ev = LogbertAnomalyEvent {
            timestamp_unix_nano: ts_col.value(i),
            node_id: node_col.value(i).to_string(),
            subsystem: sub_col.value(i).to_string(),
            source_stream: src_col.value(i).to_string(),
            window_size: win_col.value(i),
            sequence_len: seq_col.value(i),
            anomaly_score: score_col.value(i),
            threshold: thresh_col.value(i),
            consecutive_hits: hits_col.value(i),
            log_keys,
            summary: summary_col.value(i).to_string(),
            trace_id: opt_string(trace_col, i),
            span_id: opt_string(span_col, i),
        };
        ev.validate()?;
        out.push(ev);
    }
    Ok(out)
}

/// Encodes [`LogbertAnomalyEvent`] records into an Arrow IPC stream buffer.
pub fn encode_logbert_anomaly_batch(entries: &[LogbertAnomalyEvent]) -> Result<Vec<u8>, IpcError> {
    let batch = logbert_anomalies_to_record_batch(entries)?;
    encode_record_batch(&batch)
}

/// Decodes and validates [`LogbertAnomalyEvent`] records from an Arrow IPC stream buffer.
pub fn decode_logbert_anomaly_batch(bytes: &[u8]) -> Result<Vec<LogbertAnomalyEvent>, IpcError> {
    let entries = decode_record_batches(bytes, record_batch_to_logbert_anomalies)?;
    ensure_batch_len(entries.len())?;
    Ok(entries)
}

/// Returns the canonical Apache Arrow [`Schema`] for [`CadDfmVerificationEntry`] (`cad_dfm_verifications`).
#[must_use]
pub fn cad_dfm_verification_schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new(
            "timestamp_unix_nano",
            DataType::Timestamp(TimeUnit::Nanosecond, None),
            false,
        ),
        Field::new("trace_id", DataType::Utf8, false),
        Field::new("span_id", DataType::Utf8, false),
        Field::new("service_name", DataType::Utf8, false),
        Field::new("node_id", DataType::Utf8, false),
        Field::new("artifact_id", DataType::Utf8, false),
        Field::new("revision_tag", DataType::Utf8, false),
        Field::new("passed", DataType::Boolean, false),
        Field::new("manifold_ok", DataType::Boolean, false),
        Field::new("zero_warnings", DataType::Boolean, false),
        Field::new("min_wall_mm", DataType::Float64, true),
        Field::new("max_overhang_deg", DataType::Float64, true),
        Field::new("hinge_clearance_mm", DataType::Float64, true),
        Field::new("thread_clearance_mm", DataType::Float64, true),
        Field::new("failure_mode", DataType::Utf8, true),
        Field::new("duration_ms", DataType::Float64, false),
        Field::new("attributes_json", DataType::Utf8, false),
    ]))
}

/// Converts [`CadDfmVerificationEntry`] records into an Arrow [`RecordBatch`].
pub fn cad_dfm_to_record_batch(
    entries: &[CadDfmVerificationEntry],
) -> Result<RecordBatch, IpcError> {
    ensure_batch_len(entries.len())?;
    let len = entries.len();
    let mut ts = Vec::with_capacity(len);
    let mut trace_id = Vec::with_capacity(len);
    let mut span_id = Vec::with_capacity(len);
    let mut svc = Vec::with_capacity(len);
    let mut node = Vec::with_capacity(len);
    let mut artifact = Vec::with_capacity(len);
    let mut rev = Vec::with_capacity(len);
    let mut passed = Vec::with_capacity(len);
    let mut manifold = Vec::with_capacity(len);
    let mut zero_warn = Vec::with_capacity(len);
    let mut min_wall = Vec::with_capacity(len);
    let mut overhang = Vec::with_capacity(len);
    let mut hinge = Vec::with_capacity(len);
    let mut thread = Vec::with_capacity(len);
    let mut fail_mode = Vec::with_capacity(len);
    let mut dur = Vec::with_capacity(len);
    let mut attrs = Vec::with_capacity(len);

    for e in entries {
        e.validate()?;
        ts.push(e.timestamp_unix_nano);
        trace_id.push(e.trace_id.as_str());
        span_id.push(e.span_id.as_str());
        svc.push(e.service_name.as_str());
        node.push(e.node_id.as_str());
        artifact.push(e.artifact_id.as_str());
        rev.push(e.revision_tag.as_str());
        passed.push(e.passed);
        manifold.push(e.manifold_ok);
        zero_warn.push(e.zero_warnings);
        min_wall.push(e.min_wall_mm);
        overhang.push(e.max_overhang_deg);
        hinge.push(e.hinge_clearance_mm);
        thread.push(e.thread_clearance_mm);
        fail_mode.push(e.failure_mode.as_deref());
        dur.push(e.duration_ms);
        attrs.push(e.attributes_json.as_str());
    }

    let columns: Vec<ArrayRef> = vec![
        Arc::new(TimestampNanosecondArray::from(ts)),
        Arc::new(StringArray::from(trace_id)),
        Arc::new(StringArray::from(span_id)),
        Arc::new(StringArray::from(svc)),
        Arc::new(StringArray::from(node)),
        Arc::new(StringArray::from(artifact)),
        Arc::new(StringArray::from(rev)),
        Arc::new(BooleanArray::from(passed)),
        Arc::new(BooleanArray::from(manifold)),
        Arc::new(BooleanArray::from(zero_warn)),
        Arc::new(Float64Array::from(min_wall)),
        Arc::new(Float64Array::from(overhang)),
        Arc::new(Float64Array::from(hinge)),
        Arc::new(Float64Array::from(thread)),
        Arc::new(StringArray::from(fail_mode)),
        Arc::new(Float64Array::from(dur)),
        Arc::new(StringArray::from(attrs)),
    ];
    Ok(RecordBatch::try_new(
        cad_dfm_verification_schema(),
        columns,
    )?)
}

/// Decodes an Arrow [`RecordBatch`] into validated [`CadDfmVerificationEntry`] records.
pub fn record_batch_to_cad_dfm(
    batch: &RecordBatch,
) -> Result<Vec<CadDfmVerificationEntry>, IpcError> {
    let num_rows = batch.num_rows();
    ensure_batch_len(num_rows)?;
    let ts_col = downcast_col::<TimestampNanosecondArray>(batch, 0, "timestamp_unix_nano")?;
    let trace_col = downcast_col::<StringArray>(batch, 1, "trace_id")?;
    let span_col = downcast_col::<StringArray>(batch, 2, "span_id")?;
    let svc_col = downcast_col::<StringArray>(batch, 3, "service_name")?;
    let node_col = downcast_col::<StringArray>(batch, 4, "node_id")?;
    let art_col = downcast_col::<StringArray>(batch, 5, "artifact_id")?;
    let rev_col = downcast_col::<StringArray>(batch, 6, "revision_tag")?;
    let pass_col = downcast_col::<BooleanArray>(batch, 7, "passed")?;
    let mani_col = downcast_col::<BooleanArray>(batch, 8, "manifold_ok")?;
    let warn_col = downcast_col::<BooleanArray>(batch, 9, "zero_warnings")?;
    let wall_col = downcast_col::<Float64Array>(batch, 10, "min_wall_mm")?;
    let over_col = downcast_col::<Float64Array>(batch, 11, "max_overhang_deg")?;
    let hinge_col = downcast_col::<Float64Array>(batch, 12, "hinge_clearance_mm")?;
    let thread_col = downcast_col::<Float64Array>(batch, 13, "thread_clearance_mm")?;
    let mode_col = downcast_col::<StringArray>(batch, 14, "failure_mode")?;
    let dur_col = downcast_col::<Float64Array>(batch, 15, "duration_ms")?;
    let attrs_col = downcast_col::<StringArray>(batch, 16, "attributes_json")?;

    let mut out = Vec::with_capacity(num_rows);
    for i in 0..num_rows {
        let entry = CadDfmVerificationEntry {
            timestamp_unix_nano: ts_col.value(i),
            trace_id: trace_col.value(i).to_string(),
            span_id: span_col.value(i).to_string(),
            service_name: svc_col.value(i).to_string(),
            node_id: node_col.value(i).to_string(),
            artifact_id: art_col.value(i).to_string(),
            revision_tag: rev_col.value(i).to_string(),
            passed: pass_col.value(i),
            manifold_ok: mani_col.value(i),
            zero_warnings: warn_col.value(i),
            min_wall_mm: opt_f64(wall_col, i),
            max_overhang_deg: opt_f64(over_col, i),
            hinge_clearance_mm: opt_f64(hinge_col, i),
            thread_clearance_mm: opt_f64(thread_col, i),
            failure_mode: opt_string(mode_col, i),
            duration_ms: dur_col.value(i),
            attributes_json: attrs_col.value(i).to_string(),
        };
        entry.validate()?;
        out.push(entry);
    }
    Ok(out)
}

/// Encodes [`CadDfmVerificationEntry`] records into an Arrow IPC stream buffer.
pub fn encode_cad_dfm_batch(entries: &[CadDfmVerificationEntry]) -> Result<Vec<u8>, IpcError> {
    let batch = cad_dfm_to_record_batch(entries)?;
    encode_record_batch(&batch)
}

/// Decodes and validates [`CadDfmVerificationEntry`] records from an Arrow IPC stream buffer.
pub fn decode_cad_dfm_batch(bytes: &[u8]) -> Result<Vec<CadDfmVerificationEntry>, IpcError> {
    let entries = decode_record_batches(bytes, record_batch_to_cad_dfm)?;
    ensure_batch_len(entries.len())?;
    Ok(entries)
}

/// Returns the canonical Apache Arrow [`Schema`] for [`MediaProvenanceAuditEntry`] (`media_provenance_audits`).
#[must_use]
pub fn media_provenance_audit_schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new(
            "timestamp_unix_nano",
            DataType::Timestamp(TimeUnit::Nanosecond, None),
            false,
        ),
        Field::new("trace_id", DataType::Utf8, false),
        Field::new("span_id", DataType::Utf8, false),
        Field::new("service_name", DataType::Utf8, false),
        Field::new("node_id", DataType::Utf8, false),
        Field::new("artifact_digest", DataType::Utf8, false),
        Field::new("modality", DataType::Utf8, false),
        Field::new("verifier", DataType::Utf8, false),
        Field::new("passed", DataType::Boolean, false),
        Field::new("bit_error_rate", DataType::Float64, true),
        Field::new("spoof_score", DataType::Float64, true),
        Field::new("manifest_valid", DataType::Boolean, false),
        Field::new("failure_reason", DataType::Utf8, true),
        Field::new("duration_ms", DataType::Float64, false),
        Field::new("attributes_json", DataType::Utf8, false),
    ]))
}

/// Converts [`MediaProvenanceAuditEntry`] records into an Arrow [`RecordBatch`].
pub fn media_provenance_to_record_batch(
    entries: &[MediaProvenanceAuditEntry],
) -> Result<RecordBatch, IpcError> {
    ensure_batch_len(entries.len())?;
    let len = entries.len();
    let mut ts = Vec::with_capacity(len);
    let mut trace_id = Vec::with_capacity(len);
    let mut span_id = Vec::with_capacity(len);
    let mut svc = Vec::with_capacity(len);
    let mut node = Vec::with_capacity(len);
    let mut digest = Vec::with_capacity(len);
    let mut modality = Vec::with_capacity(len);
    let mut verifier = Vec::with_capacity(len);
    let mut passed = Vec::with_capacity(len);
    let mut ber = Vec::with_capacity(len);
    let mut spoof = Vec::with_capacity(len);
    let mut manifest = Vec::with_capacity(len);
    let mut reason = Vec::with_capacity(len);
    let mut dur = Vec::with_capacity(len);
    let mut attrs = Vec::with_capacity(len);

    for e in entries {
        e.validate()?;
        ts.push(e.timestamp_unix_nano);
        trace_id.push(e.trace_id.as_str());
        span_id.push(e.span_id.as_str());
        svc.push(e.service_name.as_str());
        node.push(e.node_id.as_str());
        digest.push(e.artifact_digest.as_str());
        modality.push(e.modality.as_str());
        verifier.push(e.verifier.as_str());
        passed.push(e.passed);
        ber.push(e.bit_error_rate);
        spoof.push(e.spoof_score);
        manifest.push(e.manifest_valid);
        reason.push(e.failure_reason.as_deref());
        dur.push(e.duration_ms);
        attrs.push(e.attributes_json.as_str());
    }

    let columns: Vec<ArrayRef> = vec![
        Arc::new(TimestampNanosecondArray::from(ts)),
        Arc::new(StringArray::from(trace_id)),
        Arc::new(StringArray::from(span_id)),
        Arc::new(StringArray::from(svc)),
        Arc::new(StringArray::from(node)),
        Arc::new(StringArray::from(digest)),
        Arc::new(StringArray::from(modality)),
        Arc::new(StringArray::from(verifier)),
        Arc::new(BooleanArray::from(passed)),
        Arc::new(Float64Array::from(ber)),
        Arc::new(Float64Array::from(spoof)),
        Arc::new(BooleanArray::from(manifest)),
        Arc::new(StringArray::from(reason)),
        Arc::new(Float64Array::from(dur)),
        Arc::new(StringArray::from(attrs)),
    ];
    Ok(RecordBatch::try_new(
        media_provenance_audit_schema(),
        columns,
    )?)
}

/// Decodes an Arrow [`RecordBatch`] into validated [`MediaProvenanceAuditEntry`] records.
pub fn record_batch_to_media_provenance(
    batch: &RecordBatch,
) -> Result<Vec<MediaProvenanceAuditEntry>, IpcError> {
    let num_rows = batch.num_rows();
    ensure_batch_len(num_rows)?;
    let ts_col = downcast_col::<TimestampNanosecondArray>(batch, 0, "timestamp_unix_nano")?;
    let trace_col = downcast_col::<StringArray>(batch, 1, "trace_id")?;
    let span_col = downcast_col::<StringArray>(batch, 2, "span_id")?;
    let svc_col = downcast_col::<StringArray>(batch, 3, "service_name")?;
    let node_col = downcast_col::<StringArray>(batch, 4, "node_id")?;
    let digest_col = downcast_col::<StringArray>(batch, 5, "artifact_digest")?;
    let mod_col = downcast_col::<StringArray>(batch, 6, "modality")?;
    let ver_col = downcast_col::<StringArray>(batch, 7, "verifier")?;
    let pass_col = downcast_col::<BooleanArray>(batch, 8, "passed")?;
    let ber_col = downcast_col::<Float64Array>(batch, 9, "bit_error_rate")?;
    let spoof_col = downcast_col::<Float64Array>(batch, 10, "spoof_score")?;
    let man_col = downcast_col::<BooleanArray>(batch, 11, "manifest_valid")?;
    let reason_col = downcast_col::<StringArray>(batch, 12, "failure_reason")?;
    let dur_col = downcast_col::<Float64Array>(batch, 13, "duration_ms")?;
    let attrs_col = downcast_col::<StringArray>(batch, 14, "attributes_json")?;

    let mut out = Vec::with_capacity(num_rows);
    for i in 0..num_rows {
        let entry = MediaProvenanceAuditEntry {
            timestamp_unix_nano: ts_col.value(i),
            trace_id: trace_col.value(i).to_string(),
            span_id: span_col.value(i).to_string(),
            service_name: svc_col.value(i).to_string(),
            node_id: node_col.value(i).to_string(),
            artifact_digest: digest_col.value(i).to_string(),
            modality: mod_col.value(i).to_string(),
            verifier: ver_col.value(i).to_string(),
            passed: pass_col.value(i),
            bit_error_rate: opt_f64(ber_col, i),
            spoof_score: opt_f64(spoof_col, i),
            manifest_valid: man_col.value(i),
            failure_reason: opt_string(reason_col, i),
            duration_ms: dur_col.value(i),
            attributes_json: attrs_col.value(i).to_string(),
        };
        entry.validate()?;
        out.push(entry);
    }
    Ok(out)
}

/// Encodes [`MediaProvenanceAuditEntry`] records into an Arrow IPC stream buffer.
pub fn encode_media_provenance_batch(
    entries: &[MediaProvenanceAuditEntry],
) -> Result<Vec<u8>, IpcError> {
    let batch = media_provenance_to_record_batch(entries)?;
    encode_record_batch(&batch)
}

/// Decodes and validates [`MediaProvenanceAuditEntry`] records from an Arrow IPC stream buffer.
pub fn decode_media_provenance_batch(
    bytes: &[u8],
) -> Result<Vec<MediaProvenanceAuditEntry>, IpcError> {
    let entries = decode_record_batches(bytes, record_batch_to_media_provenance)?;
    ensure_batch_len(entries.len())?;
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::DeterministicSecretRedactor;

    fn sample_ux_event() -> UxQoeEventEntry {
        UxQoeEventEntry {
            timestamp_unix_nano: 1_700_000_200_000_000_000,
            session_id: "sess-hash-01".to_string(),
            trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".to_string()),
            span_id: Some("00f067aa0ba902b7".to_string()),
            service_name: "mu-console".to_string(),
            release_digest: "sha256:aabbccdd".to_string(),
            node_id: "node-a".to_string(),
            route_template: "/jobs/:id".to_string(),
            event_kind: UxEventKind::WebVitalInp,
            value_f64: 142.5,
            count: 1,
            stall_duration_ms: None,
            lcp_ms: Some(1200.0),
            inp_ms: Some(142.5),
            cls_score: Some(0.04),
            ttft_ms: Some(210.0),
            tpot_ms: Some(22.5),
            mos_score: Some(4.2),
            lpips_score: Some(0.11),
            media_modality: Some("audio".to_string()),
            attributes_json: r#"{"viewport":"mobile"}"#.to_string(),
        }
    }

    #[test]
    fn test_ux_qoe_arrow_roundtrip_and_redaction() {
        let redactor = DeterministicSecretRedactor::new();
        let mut ev = sample_ux_event();
        ev.route_template = "/jobs/998877?token=secret123#frag".to_string();
        ev.attributes_json =
            r#"{"url":"https://example.org/watch?api_key=leak999","token":"ghp_abc123"}"#
                .to_string();
        ev.redact_in_place(&redactor);
        assert_eq!(ev.route_template, "/jobs/:id");
        assert!(!ev.attributes_json.contains("leak999"));
        assert!(!ev.attributes_json.contains("ghp_abc123"));

        let bytes = encode_ux_qoe_batch(std::slice::from_ref(&ev)).expect("encode ux qoe");
        let decoded = decode_ux_qoe_batch(&bytes).expect("decode ux qoe");
        assert_eq!(decoded, vec![ev]);
    }

    #[test]
    fn test_ux_qoe_rejects_raw_query_and_oversized_batch() {
        let mut bad = sample_ux_event();
        bad.route_template = "/jobs?token=abc".to_string();
        assert!(encode_ux_qoe_batch(&[bad]).is_err());

        let mut bad_mos = sample_ux_event();
        bad_mos.mos_score = Some(5.5);
        assert!(encode_ux_qoe_batch(&[bad_mos]).is_err());

        let oversized = vec![sample_ux_event(); MAX_UX_QOE_BATCH_SIZE + 1];
        assert!(matches!(
            encode_ux_qoe_batch(&oversized),
            Err(IpcError::BatchTooLarge { .. })
        ));
    }

    #[test]
    fn test_logbert_anomaly_arrow_roundtrip() {
        let ev = LogbertAnomalyEvent {
            timestamp_unix_nano: 1_700_000_210_000_000_000,
            node_id: "node-a".to_string(),
            subsystem: LOGBERT_ANOMALY_SUBSYSTEM.to_string(),
            source_stream: "kmsg".to_string(),
            window_size: 16,
            sequence_len: 16,
            anomaly_score: 0.92,
            threshold: 0.75,
            consecutive_hits: 3,
            log_keys: vec!["kmsg.oom_kill".to_string(), "psi.memory_stall".to_string()],
            summary: "anomalous kernel sequence detected".to_string(),
            trace_id: None,
            span_id: None,
        };
        let bytes = encode_logbert_anomaly_batch(std::slice::from_ref(&ev)).expect("encode");
        let decoded = decode_logbert_anomaly_batch(&bytes).expect("decode");
        assert_eq!(decoded, vec![ev.clone()]);
        let log = ev.to_otel_log_entry();
        assert!(log.attributes_json.contains(LOGBERT_ANOMALY_SUBSYSTEM));
        assert_eq!(log.severity_number, 17);
    }

    #[test]
    fn test_cad_dfm_and_provenance_arrow_roundtrips() {
        let dfm = CadDfmVerificationEntry {
            timestamp_unix_nano: 1_700_000_220_000_000_000,
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
            span_id: "1122334455667788".to_string(),
            service_name: "mu-bench".to_string(),
            node_id: "node-a".to_string(),
            artifact_id: "bracket-rail".to_string(),
            revision_tag: "v02".to_string(),
            passed: false,
            manifold_ok: true,
            zero_warnings: true,
            min_wall_mm: Some(0.8),
            max_overhang_deg: Some(52.0),
            hinge_clearance_mm: Some(0.25),
            thread_clearance_mm: Some(0.20),
            failure_mode: Some("thin_wall".to_string()),
            duration_ms: 48.3,
            attributes_json: "{}".to_string(),
        };
        let dfm_bytes = encode_cad_dfm_batch(std::slice::from_ref(&dfm)).expect("encode dfm");
        assert_eq!(
            decode_cad_dfm_batch(&dfm_bytes).expect("decode dfm"),
            vec![dfm]
        );

        let prov = MediaProvenanceAuditEntry {
            timestamp_unix_nano: 1_700_000_230_000_000_000,
            trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
            span_id: "8877665544332211".to_string(),
            service_name: "jero-manager".to_string(),
            node_id: "worker-riscv64".to_string(),
            artifact_digest: "sha256:0123456789abcdef".to_string(),
            modality: "audio".to_string(),
            verifier: "audioseal".to_string(),
            passed: true,
            bit_error_rate: Some(0.01),
            spoof_score: Some(0.04),
            manifest_valid: true,
            failure_reason: None,
            duration_ms: 19.7,
            attributes_json: "{}".to_string(),
        };
        let prov_bytes =
            encode_media_provenance_batch(std::slice::from_ref(&prov)).expect("encode prov");
        assert_eq!(
            decode_media_provenance_batch(&prov_bytes).expect("decode prov"),
            vec![prov]
        );
    }
}
