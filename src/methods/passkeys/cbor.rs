//! CBOR (RFC 8949) as an authenticator writes it: in the CTAP2 canonical form, which has one encoding for a
//! value (CTAP 2.1 section 8). A decoder SHOULD refuse any other, and a map with a key given twice (WebAuthn
//! section 2.4), and this one does.
//!
//! It reads anyone's bytes, before a sign-in. It makes nothing of them but borrows: a length that is given is
//! only held against the bytes that are there, and what is nested is followed [`LEVELS`] deep, no further.

/// How deep maps and arrays may be in one another (CTAP 2.1 section 8: "at most four (4) levels").
const LEVELS: u8 = 4;

/// Bytes, read from the first on. Each question is answered with None if what it asks for is not what
/// comes next, in canonical form, whole. After a None nothing more is to be read.
pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl<'a> Reader<'a> {
    /// So many bytes, as they are.
    pub(super) fn take(&mut self, length: u64) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(usize::try_from(length).ok()?)?;
        self.0 = rest;
        Some(taken)
    }

    /// The same, of a length known here.
    pub(super) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (taken, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*taken)
    }

    /// The head of an item (RFC 8949 section 3): its major type, and its argument, which is a value, a length or a
    /// number of items.
    fn head(&mut self) -> Option<(u8, u64)> {
        let [first] = self.array()?;
        let (major, info) = (first >> 5, first & 0b1_1111);
        let (argument, least) = match info {
            0..=23 => (info.into(), 0),
            24 => (u8::from_be_bytes(self.array()?).into(), 24),
            25 => (u16::from_be_bytes(self.array()?).into(), 1 << 8),
            26 => (u32::from_be_bytes(self.array()?).into(), 1 << 16),
            27 => (u64::from_be_bytes(self.array()?), 1 << 32),
            // 28 to 30 mean nothing, and 31 is a length left open, which the canonical form has not.
            _ => return None,
        };
        let canonical = match major {
            // false, true, null and undefined; and a floating-point number, whose size is a part of its value.
            7 => matches!(info, 20..=23 | 25..=27),
            // As small as possible.
            _ => argument >= least,
        };
        canonical.then_some((major, argument))
    }

    /// An integer.
    pub(super) fn integer(&mut self) -> Option<i64> {
        let (major, argument) = self.head()?;
        let argument = i64::try_from(argument).ok()?;
        match major {
            0 => Some(argument),
            // Minus one, minus the argument: all its bits turned.
            1 => Some(!argument),
            _ => None,
        }
    }

    /// This integer.
    pub(super) fn is(&mut self, expected: i64) -> Option<()> {
        (self.integer()? == expected).then_some(())
    }

    /// A byte string.
    pub(super) fn bytes(&mut self) -> Option<&'a [u8]> {
        match self.head()? {
            (2, length) => self.take(length),
            _ => None,
        }
    }

    /// A text string.
    pub(super) fn text(&mut self) -> Option<&'a str> {
        match self.head()? {
            (3, length) => str::from_utf8(self.take(length)?).ok(),
            _ => None,
        }
    }

    /// This text.
    pub(super) fn says(&mut self, expected: &str) -> Option<()> {
        (self.text()? == expected).then_some(())
    }

    /// The start of a map: how many members it has. Whoever asks for each by its key, in their one order, and
    /// for no other, needs no more to know that none is there twice.
    pub(super) fn map(&mut self) -> Option<u64> {
        match self.head()? {
            (5, members) => Some(members),
            _ => None,
        }
    }

    /// The end of the bytes.
    pub(super) fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }

    /// An item of any kind, whole: its bytes.
    pub(super) fn item(&mut self) -> Option<&'a [u8]> {
        self.nested(LEVELS)
    }

    /// The same, with so many levels left. What is inside a level is one byte or more, or not there: a number
    /// of items larger than the bytes ends with them.
    fn nested(&mut self, levels: u8) -> Option<&'a [u8]> {
        let start = self.0;
        match self.head()? {
            (0 | 1 | 7, _) => {}
            (2, length) => {
                self.take(length)?;
            }
            (3, length) => {
                str::from_utf8(self.take(length)?).ok()?;
            }
            (4, items) => {
                let levels = levels.checked_sub(1)?;
                for _ in 0..items {
                    self.nested(levels)?;
                }
            }
            (5, members) => {
                let levels = levels.checked_sub(1)?;
                let mut last = None;
                for _ in 0..members {
                    let key = self.nested(levels)?;
                    // The keys' order: by their major type, then the shorter first, then byte by byte. One
                    // given twice is not after itself.
                    let place = Some((key.first()? >> 5, key.len(), key));
                    if place <= last {
                        return None;
                    }
                    last = place;
                    self.nested(levels)?;
                }
            }
            // A tag: the canonical form has none.
            _ => return None,
        }
        start.get(..start.len().checked_sub(self.0.len())?)
    }
}

#[cfg(test)]
#[path = "tests/cbor.rs"]
mod tests;
