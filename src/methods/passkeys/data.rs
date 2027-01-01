//! Authenticator data (WebAuthn section 6.1): what a device says, and signs, of each ceremony.

use super::cbor::Reader;

/// Bit 0 of the flags: the user was present (UP).
pub(super) const PRESENT: u8 = 1;
/// Bit 2: the device verified the user (UV).
pub(super) const VERIFIED: u8 = 1 << 2;
/// Bit 3: the passkey may be backed up (BE), for as long as it lives.
pub(super) const ELIGIBLE: u8 = 1 << 3;
/// Bit 4: it is backed up now (BS).
pub(super) const BACKED_UP: u8 = 1 << 4;
/// Bit 6: the credential's data follows (AT).
const CREATED: u8 = 1 << 6;
/// Bit 7: extensions' outputs follow (ED). Bits 1 and 5 are kept for later: no step has a server look at them.
const EXTENDED: u8 = 1 << 7;

/// What the device said.
pub(super) struct Data<'a> {
    /// The SHA-256 of the site's id the passkey is bound to.
    pub(super) rp_id_hash: [u8; 32],
    flags: u8,
    /// The signature counter.
    pub(super) sign_count: u32,
    /// A new credential.
    pub(super) made: Option<Made<'a>>,
}

/// A credential's data (section 6.5.1), but for its AAGUID: the model of its device, which means nothing with
/// no attestation.
pub(super) struct Made<'a> {
    /// The credential's id.
    pub(super) id: &'a [u8],
    /// Its public key, a COSE_Key.
    pub(super) public_key: &'a [u8],
}

impl<'a> Data<'a> {
    /// Reads all of it, and nothing after it.
    pub(super) fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut data = Reader(bytes);
        let rp_id_hash = data.array()?;
        let [flags] = data.array()?;
        let sign_count = u32::from_be_bytes(data.array()?);
        let mut made = None;
        if flags & CREATED != 0 {
            let _aaguid: [u8; 16] = data.array()?;
            let length = u16::from_be_bytes(data.array()?);
            made = Some(Made {
                id: data.take(length.into())?,
                public_key: data.item()?,
            });
        }
        if flags & EXTENDED != 0 {
            // A map, which is read to its end and let go: this site acts on no extension.
            Reader(data.item()?).map()?;
        }
        data.end()?;
        Some(Self {
            rp_id_hash,
            flags,
            sign_count,
            made,
        })
    }

    /// Whether a flag is set.
    pub(super) fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

#[cfg(test)]
#[path = "tests/data.rs"]
mod tests;
