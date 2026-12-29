//! JSON held in text: a log line, a request body, a file.
//!
//! A mask is not a JSON number, so where one takes the place of a number it needs
//! quotes, or the text around it stops being JSON (SPEC §7).

use crate::vault::is_json_document;

pub(crate) struct JsonNumber {
    pub start: usize,
    pub end: usize,
    /// The quote that opens and closes a string here: `"`, or `\"` in JSON inside a string.
    pub quote: &'static str,
}

/// No JSON number worth masking is longer; it bounds the look back from each finding.
const LONGEST_NUMBER: usize = 64;

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

fn is_number_byte(byte: u8) -> bool {
    byte.is_ascii_digit() || matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E')
}

fn skip_digits(bytes: &[u8], mut at: usize) -> usize {
    while bytes.get(at).is_some_and(u8::is_ascii_digit) {
        at += 1;
    }
    at
}

/// Where the number that starts at `start` ends, or `start` when none does.
fn number_end(bytes: &[u8], start: usize) -> usize {
    let digits = if bytes.get(start) == Some(&b'-') { start + 1 } else { start };
    let mut end = skip_digits(bytes, digits);
    if end == digits {
        return start;
    }
    if bytes.get(end) == Some(&b'.') {
        let fraction = skip_digits(bytes, end + 1);
        if fraction > end + 1 {
            end = fraction;
        }
    }
    if matches!(bytes.get(end), Some(b'e' | b'E')) {
        let sign = matches!(bytes.get(end + 1), Some(b'+' | b'-'));
        let digits = end + 1 + usize::from(sign);
        let exponent = skip_digits(bytes, digits);
        if exponent > digits {
            end = exponent;
        }
    }
    end
}

/// The last position before `end` whose byte `skip` does not accept.
fn back_over(bytes: &[u8], end: usize, skip: impl Fn(u8) -> bool) -> Option<usize> {
    bytes[..end].iter().rposition(|&byte| !skip(byte))
}

/// The bare number that holds position `at`, when it is the value of a JSON member
/// (`"pan": 4111…` before `,`, `}` or `]`) or the first element of an array that
/// is. With `arrays`, any array element counts, when the position is in one.
pub(crate) fn json_number_at(text: &str, at: usize, arrays: Option<&mut ArrayPositions>) -> Option<JsonNumber> {
    let bytes = text.as_bytes();
    let mut start = at;
    while start > 0 && is_number_byte(bytes[start - 1]) {
        if at - start >= LONGEST_NUMBER {
            return None;
        }
        start -= 1;
    }
    let end = number_end(bytes, start);
    if end <= at {
        return None;
    }
    let next = bytes[end..].iter().find(|&&byte| !is_space(byte))?;
    if !matches!(next, b',' | b'}' | b']') {
        return None;
    }
    let previous = back_over(bytes, start, is_space)?;
    if let Some(colon) = back_over(bytes, start, |byte| byte == b'[' || is_space(byte)) {
        if bytes[colon] == b':' {
            let name_end = back_over(bytes, colon, is_space)?;
            if bytes[name_end] != b'"' {
                return None;
            }
            return match bytes[..name_end] {
                [.., b'\\', b'\\'] => None,
                [.., b'\\'] => Some(JsonNumber { start, end, quote: "\\\"" }),
                _ => Some(JsonNumber { start, end, quote: "\"" }),
            };
        }
    }
    if matches!(bytes[previous], b'[' | b',') && arrays.is_some_and(|arrays| arrays.holds(start)) {
        return Some(JsonNumber { start, end, quote: "\"" });
    }
    None
}

/// Whether a position is outside the strings of a text that is a JSON document.
/// Ask from left to right; the text is parsed at most once, and only when a number
/// after `[` or `,` was found.
pub(crate) struct ArrayPositions<'t> {
    text: &'t str,
    document: Option<bool>,
    scanned: usize,
    in_string: bool,
}

impl<'t> ArrayPositions<'t> {
    pub fn new(text: &'t str) -> Self {
        ArrayPositions { text, document: None, scanned: 0, in_string: false }
    }

    fn holds(&mut self, start: usize) -> bool {
        let text = self.text;
        if !*self.document.get_or_insert_with(|| is_json_document(text)) {
            return false;
        }
        let bytes = text.as_bytes();
        while self.scanned < start {
            if bytes[self.scanned] == b'"' {
                self.in_string = !self.in_string;
            } else if self.in_string && bytes[self.scanned] == b'\\' {
                self.scanned += 1;
            }
            self.scanned += 1;
        }
        !self.in_string
    }
}

/// Whether `text` can stand in JSON without quotes, as a surrogate number can.
pub(crate) fn is_json_number(text: &str) -> bool {
    let bytes = text.as_bytes();
    let digits = bytes.strip_prefix(b"-").unwrap_or(bytes);
    let leading_zero = digits.len() > 1 && digits[0] == b'0' && digits[1].is_ascii_digit();
    !leading_zero && !bytes.is_empty() && number_end(bytes, 0) == bytes.len()
}

/// An unquoted value runs up to white space, a quote or a comma, so in
/// `{"password":12345678}` it takes the bracket along. Where what comes before the
/// brackets is the number of a JSON member, the finding ends with it.
/// `prefix_len` gives the length of the context in front of the secret.
pub(crate) fn end_of_json_number(
    text: &str,
    start: usize,
    end: usize,
    prefix_len: impl Fn(&str) -> Option<usize>,
) -> usize {
    let bytes = text.as_bytes();
    // JSON inside a string: the quote that closes the string came along too.
    let brackets = if bytes[end - 1] == b'"' { end - 1 } else { end };
    let mut cut = brackets;
    while cut > start && matches!(bytes[cut - 1], b'}' | b']') {
        cut -= 1;
    }
    if cut == brackets {
        return end;
    }
    let Some(prefix) = prefix_len(&text[start..cut]) else { return end };
    let at = start + prefix;
    match json_number_at(text, at, None) {
        Some(number) if number.start == at && number.end == cut => cut,
        _ => end,
    }
}
