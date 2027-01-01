//! The two ceremonies, on the server's side: a registration (WebAuthn Level 3 section 7.1) and a sign-in
//! (section 7.2), each of their steps by its number.
//!
//! The steps that are not here:
//! - the page's: `navigator.credentials` called, and what it gives sent on (7.1 steps 2 and 3, 7.2 steps 2 and
//!   3). An answer of the other kind lacks what this one has, and is refused as a request;
//! - the outputs of extensions (7.1 steps 4 and 28, 7.2 steps 4 and 23): the site acts on none, so a client's
//!   are not read, and a device's are read to their end and let go;
//! - anything made of a passkey being backed up (7.1 steps 18 and 19): no policy looks at it;
//! - the trust in who made a device (7.1 steps 23 and 24): no attestation is asked for, so none will do, and
//!   one by the passkey itself is worth no more;
//! - the credentials a sign-in names (7.2 step 5), since it names none;
//! - the store's: that a credential is nobody's yet, and keeping it (7.1 steps 26 and 29), and the record after a
//!   sign-in, in the step that makes the session (7.2 step 24).
//!
//! An answer is refused with the reason the audit log gives. Who sent it is told the same for each.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::cbor::Reader;
use super::data::{BACKED_UP, Data, ELIGIBLE, PRESENT, VERIFIED};
use super::key::{OFFERED, PublicKey, verified};
use super::store::{Found, Listed, Record};
use crate::core::model::User;

/// Section 7.1 step 25: "Credential IDs larger than this many bytes SHOULD cause the RP to fail".
const LONGEST_ID: usize = 1023;

/// Why an answer is refused, for the audit log.
pub(super) type Why = &'static str;

/// An answer that can't be read, or that says what no right one does.
const INVALID: Why = "invalid_answer";

/// Base64Url, as JSON has them: in base64url with no padding, nor anything else (section 3), so that they are
/// written in one way.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Base64Url(pub Vec<u8>);

impl TryFrom<String> for Base64Url {
    type Error = base64::DecodeError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        URL_SAFE_NO_PAD.decode(text).map(Self)
    }
}

/// What `navigator.credentials` gave, as `PublicKeyCredential.toJSON()` makes it (section 5.1): a public key's,
/// its `id` and `rawId` the same. What else it has is not read.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "Sent<R>", bound = "R: Deserialize<'de>")]
pub struct Credential<R> {
    /// The credential's id.
    pub id: Vec<u8>,
    /// What the device answered: an [`Attestation`] or an [`Assertion`].
    pub response: R,
}

/// The same as it is sent.
#[derive(Deserialize)]
struct Sent<R> {
    id: Base64Url,
    #[serde(rename = "rawId")]
    raw_id: Base64Url,
    #[serde(rename = "type")]
    kind: String,
    response: R,
}

impl<R> TryFrom<Sent<R>> for Credential<R> {
    type Error = &'static str;

    fn try_from(sent: Sent<R>) -> Result<Self, Self::Error> {
        if sent.kind != "public-key" || sent.id != sent.raw_id {
            return Err("no public key credential of one id");
        }
        Ok(Self {
            id: sent.raw_id.0,
            response: sent.response,
        })
    }
}

/// The answer to a registration (section 5.2.1).
#[derive(Debug, Clone, Deserialize)]
pub struct Attestation {
    /// What the browser says of the page, in JSON.
    #[serde(rename = "clientDataJSON")]
    pub client_data: Base64Url,
    /// What the device says, with the passkey it made, in CBOR.
    #[serde(rename = "attestationObject")]
    pub object: Base64Url,
}

/// The answer to a sign-in (section 5.2.2).
#[derive(Debug, Clone, Deserialize)]
pub struct Assertion {
    /// What the browser says of the page, in JSON.
    #[serde(rename = "clientDataJSON")]
    pub client_data: Base64Url,
    /// What the device says.
    #[serde(rename = "authenticatorData")]
    pub authenticator_data: Base64Url,
    /// The passkey's signature of both.
    pub signature: Base64Url,
    /// The user the device keeps the passkey for.
    #[serde(rename = "userHandle")]
    pub user_handle: Option<Base64Url>,
}

/// What a browser says of the page (section 5.8.1), as far as it is looked at.
#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    ceremony: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin")]
    cross_origin: Option<bool>,
    #[serde(rename = "topOrigin")]
    top_origin: Option<String>,
}

/// The site, as a passkey and a browser know it.
pub(super) struct Site {
    /// Its id (section 4, RP ID).
    pub(super) rp_id: String,
    /// The name a device shows.
    pub(super) name: String,
    /// The origins it is served at, as a browser writes one (RFC 6454 section 6.2).
    pub(super) origins: Vec<String>,
    /// The origins of the pages that may frame a sign-in.
    pub(super) framed_by: Vec<String>,
    /// How long a ceremony may take, in milliseconds.
    pub(super) timeout: u128,
}

impl Site {
    /// Section 7.1 step 1: what a registration asks for. A credential the device keeps, since a sign-in names nobody
    /// ("required": "the client MUST return an error" if there can be none, section 5.4.6); the user verified; and
    /// no attestation. The passkeys the user has are excluded, so one device is not added twice. The user
    /// handle is the user's id, 16 random bytes that say nothing personal (section 14.6.1).
    pub(super) fn creation(&self, user: &User, held: &[Listed], challenge: &[u8]) -> Value {
        let offered = OFFERED.map(|algorithm| json!({"type": "public-key", "alg": algorithm}));
        let exclude = held
            .iter()
            .map(|passkey| json!({"type": "public-key", "id": passkey.credential_id}));
        json!({"publicKey": {
            "rp": {"id": self.rp_id, "name": self.name},
            "user": {"id": URL_SAFE_NO_PAD.encode(user.id), "name": user.email, "displayName": user.email},
            "challenge": URL_SAFE_NO_PAD.encode(challenge),
            "pubKeyCredParams": offered,
            "timeout": self.timeout,
            "excludeCredentials": exclude.collect::<Vec<_>>(),
            "authenticatorSelection": {
                "residentKey": "required", "requireResidentKey": true, "userVerification": "required"
            },
            "attestation": "none",
            // The device is asked to use the passkey only for a user it verified (CTAP 2.1 section 12.1), and the
            // browser to say whether the device keeps it (section 10.1.3).
            "extensions": {
                "credentialProtectionPolicy": "userVerificationRequired",
                "enforceCredentialProtectionPolicy": false, "credProps": true
            }
        }})
    }

    /// Section 7.2 step 1: what a sign-in asks for, by any of the site's passkeys a device keeps, its user verified.
    pub(super) fn request(&self, challenge: &[u8]) -> Value {
        json!({"publicKey": {
            "challenge": URL_SAFE_NO_PAD.encode(challenge),
            "timeout": self.timeout,
            "rpId": self.rp_id,
            "allowCredentials": [],
            "userVerification": "required"
        }})
    }

    /// Section 7.1: the record of the passkey an answer to this challenge made, its id the answer's.
    pub(super) fn registered(&self, sent: &Credential<Attestation>, challenge: &[u8]) -> Result<Record, Why> {
        // Steps 5 to 11. A passkey is made in a frame of no other origin's page, whatever is named.
        let client_data = &sent.response.client_data.0;
        self.page(client_data, "webauthn.create", challenge, &[])?;
        // Step 12.
        let hash = Sha256::digest(client_data);
        // Step 13.
        let (format, statement, bytes) = object(&sent.response.object.0).ok_or(INVALID)?;
        let data = Data::read(bytes).ok_or(INVALID)?;
        // Steps 14 to 17.
        self.device(&data)?;
        // Step 20: a key is read if its algorithm is offered.
        let made = data.made.as_ref().ok_or(INVALID)?;
        let key = PublicKey::read(made.public_key).ok_or(INVALID)?;
        // Steps 21 and 22: the formats there may be with no attestation asked for (section 5.1.3).
        let right = match format {
            "none" => Reader(statement).map() == Some(0),
            "packed" => self_attested(&key, statement, &[bytes, &hash].concat()).is_some(),
            _ => false,
        };
        if !right {
            return Err(INVALID);
        }
        // Step 25.
        if made.id.len() > LONGEST_ID {
            return Err("credential_id_too_long");
        }
        // An id is 16 bytes or more (section 4), and by none no passkey is found again.
        if made.id.is_empty() || made.id != sent.id {
            return Err(INVALID);
        }
        // Step 27, but for what is the same for all: the type, and a user the device verified (`uvInitialized`).
        Ok(Record {
            public_key: made.public_key.to_vec(),
            sign_count: data.sign_count,
            backup_eligible: data.has(ELIGIBLE),
            backup_state: data.has(BACKED_UP),
        })
    }

    /// Section 7.2: what the device says in an answer to this challenge, by the passkey found for the answer's id. If
    /// none was, it is checked as fully, and refused. What is kept is compared once the signature is right:
    /// who can't sign would learn of it, by an answer that comes sooner (section 14.6.2).
    pub(super) fn signed_in<'a>(
        &self,
        sent: &'a Credential<Assertion>,
        challenge: &[u8],
        found: Option<&Found>,
    ) -> Result<Data<'a>, Why> {
        // Step 7.
        let answer = &sent.response;
        // Steps 8 to 14.
        self.page(&answer.client_data.0, "webauthn.get", challenge, &self.framed_by)?;
        let data = Data::read(&answer.authenticator_data.0).ok_or(INVALID)?;
        // Steps 15 to 18.
        self.device(&data)?;
        // Section 6.1: "For assertion signatures, the AT flag MUST NOT be set".
        if data.made.is_some() {
            return Err(INVALID);
        }
        // Steps 20 and 21.
        let hash = Sha256::digest(&answer.client_data.0);
        let signed = [&answer.authenticator_data.0[..], &hash].concat();
        let own = found.and_then(|found| PublicKey::read(&found.record.public_key));
        let right = verified(own.as_ref(), &signed, &answer.signature.0);
        let found = found.ok_or("unknown_credential")?;
        if !right {
            return Err("bad_signature");
        }
        // Step 6: with no user named before, the answer names one, who must be the passkey's owner.
        if answer.user_handle.as_ref().map(|handle| &handle.0[..]) != Some(found.user.id.as_bytes()) {
            return Err("other_user_handle");
        }
        // Step 19: whether a passkey may be backed up never changes.
        if data.has(ELIGIBLE) != found.record.backup_eligible {
            return Err(INVALID);
        }
        // Step 22. A device that keeps no counter says zero, always.
        if data.sign_count <= found.record.sign_count && (data.sign_count, found.record.sign_count) != (0, 0) {
            return Err("counter_backwards");
        }
        Ok(data)
    }

    /// Whether the browser made an answer to this challenge on a page where it may: section 7.1 steps 5 to 11 and
    /// section 7.2 steps 8 to 14, which ask the same.
    fn page(&self, sent: &[u8], ceremony: &str, challenge: &[u8], framed_by: &[String]) -> Result<(), Why> {
        // 7.1 step 5, 7.2 step 8: "UTF-8 decode", which takes a byte order mark away, and has U+FFFD for what is
        // no text.
        let text = String::from_utf8_lossy(sent.strip_prefix(b"\xef\xbb\xbf").unwrap_or(sent));
        // 7.1 step 6, 7.2 step 9. serde would read the members from an array too.
        if !text.trim_start().starts_with('{') {
            return Err(INVALID);
        }
        let client: ClientData = serde_json::from_str(&text).map_err(|_| INVALID)?;
        // 7.1 step 7, 7.2 step 10.
        if client.ceremony != ceremony {
            return Err("wrong_ceremony");
        }
        // 7.1 step 8, 7.2 step 11.
        if client.challenge != URL_SAFE_NO_PAD.encode(challenge) {
            return Err("wrong_challenge");
        }
        // 7.1 step 9, 7.2 step 12: "exactly equal some element of a list of allowed origins" (section 13.4.9).
        if !self.origins.contains(&client.origin) {
            return Err("wrong_origin");
        }
        // 7.1 steps 10 and 11, 7.2 steps 13 and 14: in no frame of another origin, or in one whose outermost
        // page is of an origin named. A browser that says it is in such a frame, and not whose, can't be held
        // to the names: that is a no.
        let allowed = match &client.top_origin {
            Some(page) => framed_by.contains(page),
            None => client.cross_origin != Some(true),
        };
        if allowed { Ok(()) } else { Err("wrong_origin") }
    }

    /// Whether the device made an answer for this site, with its user: section 7.1 steps 14 to 17 and section 7.2
    /// steps 15 to 18, which ask the same.
    fn device(&self, data: &Data) -> Result<(), Why> {
        // 7.1 step 14, 7.2 step 15.
        if data.rp_id_hash != *Sha256::digest(&self.rp_id) {
            return Err("wrong_rp_id");
        }
        // 7.1 step 15, no registration being "conditional", and 7.2 step 16.
        if !data.has(PRESENT) {
            return Err("user_not_present");
        }
        // 7.1 step 16, 7.2 step 17: always required, since only a user the device verified is two factors.
        if !data.has(VERIFIED) {
            return Err("user_not_verified");
        }
        // 7.1 step 17, 7.2 step 18.
        if data.has(BACKED_UP) && !data.has(ELIGIBLE) {
            return Err(INVALID);
        }
        Ok(())
    }
}

/// An attestation object (section 6.5.4): its format, its statement, and the authenticator data. Its three members
/// and no other, in the canonical order.
fn object(bytes: &[u8]) -> Option<(&str, &[u8], &[u8])> {
    let mut object = Reader(bytes);
    if object.map()? != 3 {
        return None;
    }
    object.says("fmt")?;
    let format = object.text()?;
    object.says("attStmt")?;
    let statement = object.item()?;
    object.says("authData")?;
    let data = object.bytes()?;
    object.end()?;
    Some((format, statement, data))
}

/// Section 8.2, without `x5c`: whether a statement is the passkey's own signature, by the algorithm of its key.
fn self_attested(key: &PublicKey, statement: &[u8], signed: &[u8]) -> Option<()> {
    let mut statement = Reader(statement);
    if statement.map()? != 2 {
        return None;
    }
    statement.says("alg")?;
    statement.is(key.algorithm())?;
    statement.says("sig")?;
    key.signed(signed, statement.bytes()?).then_some(())
}

#[cfg(test)]
#[path = "tests/ceremonies.rs"]
mod tests;
