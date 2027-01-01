//! The language of a user's e-mails: a language tag (RFC 5646), and which of the languages a service has
//! best matches what a client asks for (RFC 4647 section 3.4).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The longest tag taken, in characters: RFC 5646 section 4.4.1 has a limit "allow for language tags of at
/// least 35 characters". A longer one is refused, never cut.
const LONGEST: usize = 35;

/// A language tag, well-formed (RFC 5646 section 2.1) and written as section 2.1.1 recommends: `en`, `el`,
/// `pt-BR`, `zh-Hant`. Section 2.1's `grandfathered` tags, all but a few deprecated, and those of private
/// use alone (`x-...`) are refused.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Language {
    // Zeros after the tag. Kept inline, so that `audit::Origin` stays `Copy`.
    text: [u8; LONGEST],
}

impl Language {
    /// English, which every service has texts in.
    pub const ENGLISH: Self = Self::known(b"en");
    /// Greek.
    pub const GREEK: Self = Self::known(b"el");

    const fn known(tag: &[u8; 2]) -> Self {
        let mut text = [0; LONGEST];
        (text[0], text[1]) = (tag[0], tag[1]);
        Self { text }
    }

    /// The tag.
    pub fn as_str(&self) -> &str {
        let length = self.text.iter().position(|byte| *byte == 0).unwrap_or(LONGEST);
        // Made of ASCII alone.
        std::str::from_utf8(&self.text[..length]).unwrap_or_default()
    }

    /// The one of `has` that best matches a language range: RFC 4647 section 3.4's lookup, which cuts the
    /// range from its end until it is one of them, so that `el-CY` finds `el`, and `el` never finds
    /// `el-CY`. None when none matches, and for the range `*`, which says nothing of which.
    pub fn lookup(range: &str, has: &[Self]) -> Option<Self> {
        let mut range = range;
        loop {
            if let Some(found) = has.iter().find(|tag| tag.as_str().eq_ignore_ascii_case(range)) {
                return Some(*found);
            }
            range = range.rsplit_once('-')?.0;
            // "Single letter or digit subtags ... are removed at the same time as their closest trailing
            // subtag."
            if let Some((rest, last)) = range.rsplit_once('-')
                && last.len() == 1
            {
                range = rest;
            }
        }
    }

    /// The one of `has` that an `Accept-Language` header asks for (RFC 9110 section 12.5.4): its ranges by
    /// their weight, the first written first where two weigh the same, each looked up. A weight of 0 is
    /// "not acceptable" (section 12.4.2), so that language is not answered. A range with a malformed
    /// weight is passed over.
    pub fn accepted(header: &str, has: &[Self]) -> Option<Self> {
        let mut ranges: Vec<(&str, u16)> = header
            .split(',')
            .filter_map(|element| {
                let (range, weight) = element.split_once(';').unwrap_or((element, "q=1"));
                let (name, value) = weight.split_once('=')?;
                let named_q = name.trim().eq_ignore_ascii_case("q");
                Some((range.trim(), thousandths(value.trim()).filter(|_| named_q)?))
            })
            .collect();
        let refused = |tag: &Self| {
            let mut ranges = ranges.iter();
            ranges.any(|(range, weight)| *weight == 0 && tag.as_str().eq_ignore_ascii_case(range))
        };
        let has: Vec<Self> = has.iter().filter(|tag| !refused(tag)).copied().collect();
        ranges.retain(|(_, weight)| *weight > 0);
        ranges.sort_by_key(|(_, weight)| std::cmp::Reverse(*weight));
        ranges.iter().find_map(|(range, _)| Self::lookup(range, &has))
    }
}

/// A `qvalue` in thousandths: `0` or `1`, and three digits at most after the point (RFC 9110 section
/// 12.4.2).
fn thousandths(qvalue: &str) -> Option<u16> {
    let (whole, part) = qvalue.split_once('.').unwrap_or((qvalue, ""));
    if part.len() > 3 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let part: u16 = format!("{part:0<3}").parse().ok()?;
    match whole {
        "0" => Some(part),
        "1" if part == 0 => Some(1000),
        _ => None,
    }
}

/// Whether the subtags are a `langtag` of RFC 5646 section 2.1, each told by its length, its place and what
/// it is made of.
fn is_langtag(tag: &str) -> bool {
    let alpha = |subtag: &str| subtag.bytes().all(|byte| byte.is_ascii_alphabetic());
    let digits = |subtag: &str| subtag.bytes().all(|byte| byte.is_ascii_digit());
    let mut subtags = tag.split('-').peekable();
    let language = subtags.next().unwrap_or_default();
    if !(2..=8).contains(&language.len()) || !alpha(language) {
        return false;
    }
    if language.len() < 4 {
        for _ in 0..3 {
            subtags.next_if(|subtag| subtag.len() == 3 && alpha(subtag));
        }
    }
    let _script = subtags.next_if(|subtag| subtag.len() == 4 && alpha(subtag));
    let region = |subtag: &&str| (subtag.len() == 2 && alpha(subtag)) || (subtag.len() == 3 && digits(subtag));
    let _region = subtags.next_if(region);
    let variant = |subtag: &&str| {
        (5..=8).contains(&subtag.len())
            || (subtag.len() == 4 && subtag.starts_with(|first: char| first.is_ascii_digit()))
    };
    while subtags.next_if(variant).is_some() {}
    // Extensions, then what is of private use: each a single character and what it introduces.
    while let Some(singleton) = subtags.next() {
        let private = singleton.eq_ignore_ascii_case("x");
        let least = if private { 1 } else { 2 };
        let mut introduced = 0;
        while subtags.next_if(|subtag| (least..=8).contains(&subtag.len())).is_some() {
            introduced += 1;
        }
        if singleton.len() != 1 || introduced == 0 || (private && subtags.peek().is_some()) {
            return false;
        }
    }
    true
}

impl FromStr for Language {
    type Err = String;

    fn from_str(tag: &str) -> Result<Self, String> {
        let plain = tag.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        if tag.len() > LONGEST || !plain || !is_langtag(tag) {
            return Err(format!("{tag:?} is not a language tag, such as en or pt-BR"));
        }
        // Section 2.1.1: all in lower case but, before any single character and not first, a subtag of two
        // letters (a region) and one of four (a script).
        let mut text = [0; LONGEST];
        text[..tag.len()].copy_from_slice(tag.to_ascii_lowercase().as_bytes());
        let (mut start, mut single) = (0, false);
        for subtag in tag.split('-') {
            let written = &mut text[start..start + subtag.len()];
            match subtag.len() {
                1 => single = true,
                2 if start > 0 && !single => written.make_ascii_uppercase(),
                4 if start > 0 && !single => written[..1].make_ascii_uppercase(),
                _ => {}
            }
            start += subtag.len() + 1;
        }
        Ok(Self { text })
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Language {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Language {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        String::deserialize(from)?.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
#[path = "tests/language.rs"]
mod tests;
