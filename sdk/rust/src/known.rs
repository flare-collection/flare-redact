//! Known values (SPEC §11): once the detectors have run over an input, every
//! string of the result is scanned again for the originals the vault holds.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;

use crate::vault::{hex4, is_json_document, json_escape};

/// One string to look for: an original in the form it is searched for, or a
/// placeholder, which stays as it is.
#[derive(Default)]
struct Key {
    text: String,
    placeholder: String,
    original: bool,
    /// Whether the original starts and ends with a word character. Its escaped
    /// form can end in another one: a newline ends in the letter `n`.
    word_start: bool,
    word_end: bool,
    links: Links,
}

/// How a key relates to the keys it starts with, as positions in `Index::keys`.
#[derive(Clone, Copy, Default)]
struct Links {
    /// The longest other key that this one starts with.
    prefix: Option<usize>,
    /// How many keys lead up to this one through `prefix`, itself not included.
    depth: usize,
    /// A key further up that line, so a search along it takes logarithmic time.
    jump: Option<usize>,
    /// The longest one up the line that does not end inside a word of this one.
    open: Option<usize>,
    /// The longest one up the line that is a placeholder.
    token: Option<usize>,
}

/// The keys by first byte, each list in ascending order. Every key that matches
/// at a position of a text is the last one that does not sort after the rest of
/// the text, or up its line of prefixes, so the cost hardly grows with the
/// number of stored values, whatever they look like.
#[derive(Default)]
struct Index {
    keys: Vec<Key>,
    by_first: HashMap<u8, Vec<usize>>,
}

/// Finds the values of a vault in a text.
#[derive(Default)]
pub(crate) struct KnownValues {
    plain: Index,
    /// The same keys, with the originals JSON-escaped.
    escaped: Index,
    /// Entries of the vault that are not filed yet.
    added: Vec<(String, String)>,
    /// Whether there is an original to look for.
    searched: bool,
}

/// Whether an original is looked for in other text. Short values, and short
/// plain words such as `secret`, turn up in ordinary text; the upper limit
/// bounds the work a hostile value can cause.
fn is_searchable(original: &str) -> bool {
    static LETTERS_ONLY: OnceLock<Regex> = OnceLock::new();
    match original.chars().count() {
        8..=8192 => true,
        6 | 7 => !LETTERS_ONLY
            .get_or_init(|| Regex::new(r"^[\p{L}\p{M}]+$").expect("static pattern"))
            .is_match(original),
        _ => false,
    }
}

impl KnownValues {
    /// Take in a new entry of the vault; `file_added` files it.
    pub(crate) fn add(&mut self, placeholder: &str, original: &str) {
        self.searched = self.searched || is_searchable(original);
        self.added.push((placeholder.to_string(), original.to_string()));
    }

    /// File the entries added since the last call. Needed before `hide`.
    pub(crate) fn file_added(&mut self) {
        let (mut plain, mut escaped) = (Vec::new(), Vec::new());
        for (placeholder, original) in self.added.drain(..) {
            if !placeholder.is_empty() {
                for keys in [&mut plain, &mut escaped] {
                    keys.push(Key { text: placeholder.clone(), ..Key::default() });
                }
            }
            if is_searchable(&original) {
                let bytes = original.as_bytes();
                let (word_start, word_end) = (is_word_at(bytes, 0), is_word_at(bytes, bytes.len() - 1));
                for (keys, text) in [(&mut plain, original.clone()), (&mut escaped, json_escape(&original))] {
                    let placeholder = placeholder.clone();
                    keys.push(Key { text, placeholder, original: true, word_start, word_end, ..Key::default() });
                }
            }
        }
        self.plain.insert_all(plain);
        self.escaped.insert_all(escaped);
    }

    /// Whether `hide` can change a text.
    pub(crate) fn is_searched(&self) -> bool {
        self.searched
    }

    /// Replace each occurrence of a stored original in `text` with its
    /// placeholder. A placeholder already there is stepped over whole, so text
    /// inside one is never replaced.
    pub(crate) fn hide(&self, text: &str) -> String {
        if !self.searched {
            return text.to_string();
        }
        let in_json = is_json_document(text);
        let index = if in_json { &self.escaped } else { &self.plain };
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        // In a JSON document an original stands inside a string, where a number
        // cannot be, and never starts right after a backslash that starts an escape.
        let (mut in_string, mut in_escape) = (false, false);
        let mut at = 0usize;
        while at < text.len() {
            let mut length = 1usize;
            if let Some(key) = index.find(text, at, !in_json || in_string && !in_escape) {
                length = key.text.len();
                if key.original {
                    out.push_str(&text[cursor..at]);
                    out.push_str(&key.placeholder);
                    cursor = at + length;
                }
            }
            for byte in &text.as_bytes()[at..at + length] {
                match byte {
                    _ if in_escape => in_escape = false,
                    b'\\' => in_escape = true,
                    b'"' => in_string = !in_string,
                    _ => {}
                }
            }
            at += length;
        }
        out.push_str(&text[cursor..]);
        out
    }
}

impl Index {
    fn insert_all(&mut self, mut added: Vec<Key>) {
        added.sort_by(|a, b| a.text.cmp(&b.text));
        let mut added = added.into_iter().peekable();
        while let Some(first) = added.peek().map(|key| key.text.as_bytes()[0]) {
            let mut listed = self.by_first.remove(&first).unwrap_or_default();
            // Where the keys to link stand, in ascending order.
            let mut fresh = Vec::new();
            while let Some(key) = added.next_if(|key| key.text.as_bytes()[0] == first) {
                self.insert(&mut listed, &mut fresh, key);
            }
            self.link_fresh(&listed, &fresh);
            self.by_first.insert(first, listed);
        }
    }

    fn insert(&mut self, listed: &mut Vec<usize>, fresh: &mut Vec<usize>, key: Key) {
        let at = self.count_not_after(listed, key.text.as_bytes());
        if let Some(before) = at.checked_sub(1) {
            let same = &mut self.keys[listed[before]];
            if same.text == key.text {
                // An original that reads like a placeholder: the placeholder stays.
                if same.original && !key.original {
                    same.original = false;
                    if fresh.last() != Some(&before) {
                        fresh.push(before);
                    }
                }
                return;
            }
        }
        listed.insert(at, self.keys.len());
        self.keys.push(key);
        fresh.push(at);
    }

    /// Link the keys at the positions in `fresh` and the longer keys that start
    /// with one of them, each once.
    fn link_fresh(&mut self, listed: &[usize], fresh: &[usize]) {
        let mut fresh = fresh.iter().copied().peekable();
        while let Some(start) = fresh.peek().copied() {
            // The fresh keys that the current one starts with, each with the end of
            // its range.
            let mut around: Vec<(usize, usize)> = Vec::new();
            for at in start..self.end_of_start(listed, start) {
                let id = listed[at];
                while around.last().is_some_and(|(_, end)| *end <= at) {
                    around.pop();
                }
                if fresh.next_if_eq(&at).is_some() {
                    let prefix = self.longest_start(&listed[..at], self.keys[id].text.as_bytes());
                    self.link(id, prefix);
                    around.push((id, self.end_of_start(listed, at)));
                    continue;
                }
                let nearest = around.last().map(|(id, _)| *id);
                let length = |id: Option<usize>| id.map_or(0, |id| self.keys[id].text.len());
                let prefix = self.keys[id].links.prefix;
                let prefix = if length(prefix) > length(nearest) { prefix } else { nearest };
                self.link(id, prefix);
            }
        }
    }

    /// Where the keys that start with the one at `at` end: they stand right after
    /// it.
    fn end_of_start(&self, listed: &[usize], at: usize) -> usize {
        let start = &self.keys[listed[at]].text;
        at + 1 + listed[at + 1..].partition_point(|key| self.keys[*key].text.starts_with(start))
    }

    /// Set what follows from `prefix`, whose own links must be set already.
    fn link(&mut self, id: usize, prefix: Option<usize>) {
        let mut links = Links { prefix, ..Links::default() };
        if let Some(near) = prefix {
            let before = &self.keys[near];
            links.depth = before.links.depth + 1;
            links.jump = prefix;
            if let Some(far) = before.links.jump {
                let far_links = self.keys[far].links;
                if let Some(beyond) = far_links.jump {
                    let steps = far_links.depth - self.keys[beyond].links.depth;
                    if before.links.depth - far_links.depth == steps {
                        links.jump = Some(beyond);
                    }
                }
            }
            links.open = prefix;
            links.token = prefix;
            if before.original {
                links.token = before.links.token;
                if before.word_end && is_word_at(self.keys[id].text.as_bytes(), before.text.len()) {
                    links.open = before.links.open;
                }
            }
        }
        self.keys[id].links = links;
    }

    /// How many of the sorted keys do not sort after `text`.
    fn count_not_after(&self, listed: &[usize], text: &[u8]) -> usize {
        listed.partition_point(|key| self.keys[*key].text.as_bytes() <= text)
    }

    /// The longest key that `text` starts with, given the sorted keys that do not
    /// sort after `text`.
    fn longest_start(&self, listed: &[usize], text: &[u8]) -> Option<usize> {
        let last = *listed.last()?;
        let key = &self.keys[last];
        if text.starts_with(key.text.as_bytes()) {
            return Some(last);
        }
        let mut next = key.links.prefix?;
        let common = common_start(key.text.as_bytes(), text);
        while self.keys[next].text.len() > common {
            let links = self.keys[next].links;
            next = links.jump.filter(|jump| self.keys[*jump].text.len() > common).or(links.prefix)?;
        }
        Some(next)
    }

    /// The longest key that stands in `text` at `at`. An original must not be cut
    /// out of a longer word or number, and stands only where originals are
    /// allowed. All originals that match at one position begin with the same
    /// character, so when one cannot start there, none can.
    fn find(&self, text: &str, at: usize, allowed: bool) -> Option<&Key> {
        let bytes = text.as_bytes();
        let rest = &bytes[at..];
        let listed = self.by_first.get(&rest[0])?;
        let key = &self.keys[self.longest_start(&listed[..self.count_not_after(listed, rest)], rest)?];
        let found = if !key.original {
            return Some(key);
        } else if !allowed || key.word_start && at > 0 && is_word_at(bytes, at - 1) && !ends_in_escape(&text[..at]) {
            key.links.token
        } else if key.word_end && is_word_at(bytes, at + key.text.len()) {
            key.links.open
        } else {
            return Some(key);
        };
        found.map(|id| &self.keys[id])
    }
}

fn common_start(a: &[u8], b: &[u8]) -> usize {
    const BLOCK: usize = 64; // compared at once, so a long value stays cheap
    let blocks = a.chunks_exact(BLOCK).zip(b.chunks_exact(BLOCK)).take_while(|(a, b)| a == b).count() * BLOCK;
    blocks + a[blocks..].iter().zip(&b[blocks..]).take_while(|(a, b)| a == b).count()
}

/// Whether an ASCII letter, a digit or `_` stands at `at`. Other letters do not
/// count: Chinese, Japanese, Korean and Thai text puts a value right next to its
/// own words.
fn is_word_at(text: &[u8], at: usize) -> bool {
    text.get(at).is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

fn trailing_backslashes(text: &[u8]) -> usize {
    text.iter().rev().take_while(|byte| **byte == b'\\').count()
}

/// Whether `text` ends in a JSON escape such as `\n` or `\u0020`: its backslash
/// has an even number of backslashes before it.
fn ends_in_escape(text: &str) -> bool {
    let opened = |end: usize| trailing_backslashes(&text.as_bytes()[..end]) % 2 == 1;
    if text.ends_with(['b', 'f', 'n', 'r', 't']) && opened(text.len() - 1) {
        return true;
    }
    text.len().checked_sub(5).is_some_and(|at| text.as_bytes()[at] == b'u' && hex4(text, at + 1).is_some() && opened(at))
}

/// How long the placeholders of a vault are, by the byte they start with, and
/// which bytes they end with: enough to skip nearly every other text.
#[derive(Default)]
pub(crate) struct PlaceholderSizes {
    /// Longest first.
    lengths: HashMap<u8, Vec<usize>>,
    ends: HashSet<u8>,
}

impl PlaceholderSizes {
    pub(crate) fn add(&mut self, placeholder: &str) {
        let (Some(first), Some(last)) = (placeholder.bytes().next(), placeholder.bytes().next_back()) else {
            return;
        };
        self.ends.insert(last);
        let lengths = self.lengths.entry(first).or_default();
        if let Err(at) = lengths.binary_search_by(|length| placeholder.len().cmp(length)) {
            lengths.insert(at, placeholder.len());
        }
    }

    /// Cut `text` at the placeholders in it: every second part, from the second
    /// on, is one, and the parts around them can be empty.
    pub(crate) fn split<'t>(&self, text: &'t str, held: &HashMap<String, String>) -> Vec<&'t str> {
        let mut parts = Vec::new();
        let mut cursor = 0usize;
        let mut at = 0usize;
        while at < text.len() {
            let lengths = self.lengths.get(&text.as_bytes()[at]).map_or(&[][..], Vec::as_slice);
            let ended = |length: &&usize| text.as_bytes().get(at + **length - 1).is_some_and(|end| self.ends.contains(end));
            let found = lengths
                .iter()
                .filter(ended)
                .find(|length| text.get(at..at + **length).is_some_and(|part| held.contains_key(part)));
            let Some(length) = found else {
                at += 1;
                continue;
            };
            parts.extend([&text[cursor..at], &text[at..at + length]]);
            at += length;
            cursor = at;
        }
        parts.push(&text[cursor..]);
        parts
    }
}
