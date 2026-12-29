//! The FRS-1 scan and redact engine.
//!
//! Everything this crate does reduces to one function: given a string, produce
//! the set of spans that must not survive, then rewrite the string once.
//!
//! Two decisions are worth knowing about. Overlap resolution is maximum-weight
//! interval scheduling rather than first-match, so a value that is both an
//! OpenRouter key and a high-entropy string is masked the same way regardless of
//! what else is on the line. And limits fail closed: oversized input is an error
//! rather than partially redacted text, because a caller cannot tell partially
//! redacted output from clean output.

use std::collections::HashSet;
use std::sync::Arc;

use crate::json_text::{end_of_json_number, is_json_number, json_number_at, ArrayPositions};
use crate::fold::normalize_key_name;
use crate::keywords::is_sensitive_key_name;
use crate::ml::secret_probability;
use crate::pack::{core_pack, make_terms_detector, Detector, Pack};
use crate::transforms::{pseudonymize, surrogate};
use crate::{Error, Finding, Mode, Options};

/// Maximum UTF-16 code units in a single scanned string, unless overridden.
pub const DEFAULT_MAX_INPUT_LENGTH: usize = 16 * 1024 * 1024;
/// Maximum findings per scanned string, unless overridden.
pub const DEFAULT_MAX_FINDINGS: usize = 50_000;

/// How far the learned model may move a base confidence score, up or down.
const REFINE_STRENGTH: f64 = 0.4;

/// Invisible characters an attacker can splice through a secret to defeat a
/// naive matcher. Stripped before matching; see [`normalised_view`].
/// Invisible characters stripped before matching (SPEC §4 step 1): General_Category
/// Cf plus U+034F and U+180E.
fn invisible() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"[\p{Cf}\x{034F}\x{180E}]").expect("invisible class"))
}

fn is_invisible(ch: char) -> bool {
    let mut buf = [0u8; 4];
    invisible().is_match(ch.encode_utf8(&mut buf))
}

pub(crate) struct Hit<'a> {
    pub(crate) detector: &'a Detector,
    /// Byte offsets into the original string.
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) value: String,
    pub(crate) confidence: f64,
    pub(crate) weight: f64,
}

/// One compiled set of options, reusable everywhere.
///
/// Building a policy resolves the detector list, the replacement function and
/// the key and allow tests once. Reuse it: one policy shared across your logger,
/// your HTTP layer and your prompt path is what makes "sensitive" mean the same
/// thing in all three.
pub struct Policy {
    options: Options,
    pack: Arc<Pack>,
    terms: Option<Detector>,
    selected: Vec<usize>,
    allow: HashSet<String>,
    key_names: Option<HashSet<String>>,
    max_input_length: usize,
    max_findings: usize,
}

impl Policy {
    /// Compile options into a reusable policy.
    pub fn compile(options: Options) -> Result<Policy, Error> {
        let pack = match &options.pack {
            Some(pack) => Arc::clone(pack),
            None => core_pack()?,
        };

        let mut selected = Vec::new();
        for (index, detector) in pack.detectors.iter().enumerate() {
            let chosen = if !options.only.is_empty() {
                options.only.iter().any(|selector| detector.matches_selector(selector))
            } else {
                (detector.default_on
                    || options.enable.iter().any(|selector| detector.matches_selector(selector)))
                    && !options.disable.iter().any(|selector| detector.matches_selector(selector))
            };
            if chosen {
                selected.push(index);
            }
        }

        let terms = make_terms_detector(&options.terms, options.terms_case_sensitive)?;

        // Reject an unusable mode at compile time rather than on the first value.
        match options.mode {
            Mode::Hash | Mode::Pseudonym | Mode::Surrogate if options.transform_secret.is_empty() => {
                return Err(Error::MissingSecret)
            }
            _ => {}
        }

        Ok(Policy {
            allow: options.allow.iter().cloned().collect(),
            key_names: if options.key_names.is_empty() {
                None
            } else {
                Some(options.key_names.iter().map(|name| normalize_key_name(name)).collect())
            },
            max_input_length: if options.max_input_length > 0 {
                options.max_input_length
            } else {
                DEFAULT_MAX_INPUT_LENGTH
            },
            max_findings: if options.max_findings > 0 { options.max_findings } else { DEFAULT_MAX_FINDINGS },
            options,
            pack,
            terms,
            selected,
        })
    }

    pub(crate) fn options(&self) -> &Options {
        &self.options
    }

    /// The detectors this policy runs, in evaluation order.
    pub fn detectors(&self) -> Vec<&Detector> {
        let mut out: Vec<&Detector> = Vec::with_capacity(self.selected.len() + 1);
        if let Some(terms) = &self.terms {
            out.push(terms);
        }
        for index in &self.selected {
            out.push(&self.pack.detectors[*index]);
        }
        out
    }

    pub(crate) fn allows(&self, value: &str) -> bool {
        self.allow.contains(value)
    }

    pub(crate) fn is_sensitive_key(&self, name: &str) -> bool {
        if self.options.disable_key_redaction {
            return false;
        }
        match &self.key_names {
            Some(names) => names.contains(&normalize_key_name(name)),
            None => is_sensitive_key_name(name),
        }
    }

    /// Replace a matched value according to the configured mode.
    pub(crate) fn replace(&self, value: &str, detector: &Detector) -> String {
        if let Some(mask) = &self.options.mask {
            return mask.clone();
        }
        if self.options.mode != Mode::Mask {
            // Only the secret of a match that carries context: the key name,
            // scheme and quotes stay, so `{"api_key":"k"}` stays JSON (SPEC §7).
            if let Some((prefix, suffix)) = detector.kept(value) {
                let secret = &value[prefix.len()..value.len() - suffix.len()];
                return format!("{prefix}{}{suffix}", self.replace_secret(secret, detector));
            }
        }
        self.replace_secret(value, detector)
    }

    fn replace_secret(&self, value: &str, detector: &Detector) -> String {
        match self.options.mode {
            Mode::Mask => detector.mask.apply(value),
            Mode::Label => format!("[REDACTED:{}]", detector.id),
            Mode::Hash => format!(
                "{}_{}",
                detector.id,
                crate::crypto::hmac_fingerprint(&self.options.transform_secret, value, 16)
            ),
            Mode::Pseudonym => pseudonymize(value, &self.options.transform_secret),
            Mode::Surrogate => surrogate(value, &detector.id, &self.options.transform_secret),
        }
    }

    /// The replacement for a value found under a sensitive field name.
    pub(crate) fn replace_field(&self, value: &str) -> String {
        if let Some(mask) = &self.options.mask {
            return mask.clone();
        }
        match self.options.mode {
            Mode::Mask => "***".to_string(),
            Mode::Label => "[REDACTED:sensitive_key]".to_string(),
            Mode::Hash => format!(
                "sensitive_key_{}",
                crate::crypto::hmac_fingerprint(&self.options.transform_secret, value, 16)
            ),
            Mode::Pseudonym => pseudonymize(value, &self.options.transform_secret),
            Mode::Surrogate => surrogate(value, "sensitive_key", &self.options.transform_secret),
        }
    }

    fn score_confidence(&self, detector: &Detector, text: &str, start: usize, end: usize) -> f64 {
        let mut score = detector.confidence;
        if detector.context_positive.is_some() || detector.context_negative.is_some() {
            let window = slice_around(text, start, end, detector.context_window);
            if let Some(positive) = &detector.context_positive {
                if positive.is_match(window) {
                    score += 0.06;
                }
            }
            if let Some(negative) = &detector.context_negative {
                if negative.is_match(window) {
                    score -= 0.25;
                }
            }
        }
        if self.options.refine_confidence && detector.refine {
            if let Some(model) = &self.pack.model {
                let window = slice_around(text, start, end, 64);
                score += (secret_probability(&text[start..end], window, model) - 0.5) * REFINE_STRENGTH;
            }
        }
        score.clamp(0.0, 1.0)
    }

    pub(crate) fn scan_hits<'a>(&'a self, text: &str) -> Result<Vec<Hit<'a>>, Error> {
        // Every character takes at least as many UTF-8 bytes as UTF-16 units, so
        // only a string longer in bytes than the limit needs counting.
        if text.len() > self.max_input_length {
            let length: usize = text.chars().map(char::len_utf16).sum();
            if length > self.max_input_length {
                return Err(Error::Limit(format!(
                    "input length {length} exceeds the configured limit of {}",
                    self.max_input_length
                )));
            }
        }

        let (normalised, source) = normalised_view(text);
        let subject: &str = normalised.as_ref();

        let detectors = self.detectors();
        let mut hits: Vec<Hit<'a>> = Vec::new();
        for detector in detectors {
            if detector.prefilter.as_ref().is_some_and(|prefilter| !prefilter.is_match(subject)) {
                continue;
            }

            for (ns, ne) in spans(detector, subject) {
                if ne <= ns {
                    continue;
                }
                // A span may not start with the letter of a backslash escape (SPEC 3.1).
                let escaped = starts_in_escape(subject, ns, ne);
                let ns = if escaped { ns + 1 } else { ns };
                if !boundary_ok(detector, subject, ns, ne, escaped) {
                    continue;
                }
                let normalised_value = &subject[ns..ne];
                if detector.reject.iter().any(|pattern| pattern.is_match(normalised_value)) {
                    continue;
                }
                if !detector.validators.iter().all(|validator| validator.accepts(normalised_value)) {
                    continue;
                }

                let (start, end) = match &source {
                    Some(map) => (map[ns], map[ne - 1] + 1),
                    None => (ns, ne),
                };
                let end = match detector.has_context() {
                    true => end_of_json_number(text, start, end, |value| {
                        detector.kept(value).map(|(prefix, _)| prefix.len())
                    }),
                    false => end,
                };
                let value = &text[start..end];
                if self.allows(value) || (value != normalised_value && self.allows(normalised_value)) {
                    continue;
                }

                let confidence = self.score_confidence(detector, text, start, end);
                if confidence < self.options.min_confidence {
                    continue;
                }

                hits.push(Hit {
                    detector,
                    start,
                    end,
                    value: value.to_string(),
                    confidence,
                    weight: detector.risk.weight()
                        + 10.0 * detector.priority as f64
                        + confidence
                        + (end - start) as f64 / 1_000_000.0,
                });
                if hits.len() > self.max_findings {
                    return Err(Error::Limit(format!(
                        "finding count exceeds the configured limit of {}",
                        self.max_findings
                    )));
                }
            }
        }

        if hits.len() < 2 {
            return Ok(hits);
        }
        Ok(select_non_overlapping(hits))
    }

    /// Redact one string in a single pass. Replacements are never rescanned, so
    /// a mask can never itself be masked.
    pub fn redact_str(&self, text: &str) -> Result<String, Error> {
        let hits = self.scan_hits(text)?;
        if hits.is_empty() {
            return Ok(text.to_string());
        }
        let mut arrays = ArrayPositions::new(text);
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for (index, hit) in hits.iter().enumerate() {
            let replaced = self.replace(&hit.value, hit.detector);
            // A mask in place of a bare number would break the JSON around it, so
            // it becomes a string, sign and fraction included. Findings that end
            // in anything but a digit are no number.
            if hit.value.ends_with(|last: char| last.is_ascii_digit()) {
                let prefix = hit.detector.kept(&hit.value).map_or("", |(prefix, _)| prefix);
                let at = hit.start + prefix.len();
                let next = hits.get(index + 1).map_or(text.len(), |next| next.start);
                let number = match replaced.strip_prefix(prefix) {
                    Some(masked) => json_number_at(text, at, Some(&mut arrays)).map(|number| (number, masked)),
                    None => None,
                };
                if let Some((number, masked)) = number {
                    if cursor <= number.start && hit.end <= number.end && number.end <= next {
                        let value = [&text[number.start..at], masked, &text[hit.end..number.end]].concat();
                        let quote = if is_json_number(&value) { "" } else { number.quote };
                        out.push_str(&text[cursor..hit.start.min(number.start)]);
                        for part in [prefix, quote, &value, quote] {
                            out.push_str(part);
                        }
                        cursor = number.end;
                        continue;
                    }
                }
            }
            out.push_str(&text[cursor..hit.start]);
            out.push_str(&replaced);
            cursor = hit.end;
        }
        out.push_str(&text[cursor..]);
        Ok(out)
    }

    /// List what would be redacted in one string, and why.
    pub fn scan_str(&self, text: &str) -> Result<Vec<Finding>, Error> {
        let hits = self.scan_hits(text)?;
        let mut findings = Vec::with_capacity(hits.len());
        for hit in hits {
            let (line, column) = locate(text, hit.start);
            findings.push(Finding {
                detector: hit.detector.id.clone(),
                label: hit.detector.label.clone(),
                why: hit.detector.why.clone(),
                risk: hit.detector.risk.as_str().to_string(),
                confidence: hit.confidence,
                start: Some(text[..hit.start].chars().count()),
                end: Some(text[..hit.end].chars().count()),
                line: Some(line),
                column: Some(column),
                path: None,
                value: if self.options.include_values { Some(hit.value.clone()) } else { None },
            });
        }
        Ok(findings)
    }
}

impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policy")
            .field("pack", &self.pack.id)
            .field("detectors", &(self.selected.len() + usize::from(self.terms.is_some())))
            .field("mode", &self.options.mode)
            .finish()
    }
}

/// The byte spans of the captured group of every match in `subject`.
fn spans(detector: &Detector, subject: &str) -> Vec<(usize, usize)> {
    if let Some(terms) = &detector.terms {
        return terms.find_all(subject);
    }
    detector
        .regex
        .captures_iter(subject)
        .filter_map(|captures| captures.get(detector.capture).map(|matched| (matched.start(), matched.end())))
        .collect()
}

/// Whether the span starts with the letter of an unescaped backslash escape
/// (`\n`, `\t`, `\r`, `\b`, `\f`) glued to a word character; the span then
/// starts one byte later (SPEC 3.1).
fn starts_in_escape(subject: &str, start: usize, end: usize) -> bool {
    let bytes = subject.as_bytes();
    if start == 0 || end - start < 2 || bytes[start - 1] != b'\\' {
        return false;
    }
    if !matches!(bytes[start], b'b' | b'f' | b'n' | b'r' | b't') {
        return false;
    }
    let next = bytes[start + 1];
    if !(next == b'_' || next.is_ascii_alphanumeric()) {
        return false;
    }
    let slashes = bytes[..start].iter().rev().take_while(|&&b| b == b'\\').count();
    slashes % 2 == 1
}

fn boundary_ok(detector: &Detector, subject: &str, start: usize, end: usize, after_escape: bool) -> bool {
    let bytes = subject.as_bytes();
    if let Some(before) = &detector.before {
        if start > 0 && !after_escape && before.contains(bytes[start - 1]) {
            return false;
        }
    }
    if let Some(after) = &detector.after {
        if end < bytes.len() && after.contains(bytes[end]) {
            return false;
        }
    }
    true
}

/// Strip zero-width characters, keeping a map from each byte of the stripped
/// text back to its byte offset in the original.
fn normalised_view(text: &str) -> (std::borrow::Cow<'_, str>, Option<Vec<usize>>) {
    if !invisible().is_match(text) {
        return (std::borrow::Cow::Borrowed(text), None);
    }
    let mut stripped = String::with_capacity(text.len());
    let mut source = Vec::with_capacity(text.len() + 1);
    for (offset, ch) in text.char_indices() {
        if is_invisible(ch) {
            continue;
        }
        stripped.push(ch);
        for byte in 0..ch.len_utf8() {
            source.push(offset + byte);
        }
    }
    source.push(text.len());
    (std::borrow::Cow::Owned(stripped), Some(source))
}

/// A window of `radius` characters either side of a span, clipped at the ends of
/// the input (SPEC §6).
fn slice_around(text: &str, start: usize, end: usize, radius: usize) -> &str {
    let low = text[..start].char_indices().rev().take(radius).last().map_or(start, |(index, _)| index);
    let high = text[end..].char_indices().nth(radius).map_or(text.len(), |(index, _)| end + index);
    &text[low..high]
}

/// One-based line and column, counted in characters.
fn locate(text: &str, offset: usize) -> (usize, usize) {
    let head = &text[..offset];
    let line = 1 + head.matches('\n').count();
    let line_start = head.rfind('\n').map(|index| index + 1).unwrap_or(0);
    (line, text[line_start..offset].chars().count() + 1)
}

/// Keep the maximum-weight set of non-overlapping spans. First-match-wins would
/// make masking depend on detector order, so the same secret could be masked
/// differently depending on what else was nearby.
fn select_non_overlapping<'a>(hits: Vec<Hit<'a>>) -> Vec<Hit<'a>> {
    let mut ordered = hits;
    ordered.sort_by(|a, b| a.end.cmp(&b.end).then(a.start.cmp(&b.start)));

    let count = ordered.len();
    let mut previous = vec![-1i64; count];
    for index in 0..count {
        let (mut low, mut high, mut found) = (0i64, index as i64 - 1, -1i64);
        while low <= high {
            let mid = (low + high) / 2;
            if ordered[mid as usize].end <= ordered[index].start {
                found = mid;
                low = mid + 1;
            } else {
                high = mid - 1;
            }
        }
        previous[index] = found;
    }

    let mut best = vec![0f64; count + 1];
    for index in 1..=count {
        let include = ordered[index - 1].weight + best[(previous[index - 1] + 1) as usize];
        best[index] = best[index - 1].max(include);
    }

    let mut keep = vec![false; count];
    let mut index = count;
    while index > 0 {
        let include = ordered[index - 1].weight + best[(previous[index - 1] + 1) as usize];
        if include > best[index - 1] {
            keep[index - 1] = true;
            index = (previous[index - 1] + 1) as usize;
        } else {
            index -= 1;
        }
    }

    let mut selected: Vec<Hit<'a>> = ordered
        .into_iter()
        .zip(keep)
        .filter_map(|(hit, kept)| if kept { Some(hit) } else { None })
        .collect();
    selected.sort_by(|a, b| a.start.cmp(&b.start).then(a.end.cmp(&b.end)));
    selected
}
