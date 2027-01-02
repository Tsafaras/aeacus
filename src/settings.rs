//! Every setting in one file, `aeacus.toml`: a section for each part, read with one call. It is the host's to
//! call; the crate reads no file by itself. A host with a configuration of its own nests the same types in it
//! instead, since each implements `serde::Deserialize`.

use std::path::Path;

use serde::Deserialize;

use crate::core::config::AuthConfig;
use crate::core::emails::Emails;
#[cfg(feature = "clients")]
use crate::methods::clients::ClientSettings;
use crate::methods::email_code::EmailCodeSettings;
use crate::methods::magic_link::MagicLinkSettings;
#[cfg(feature = "oidc")]
use crate::methods::oidc::OidcSettings;
#[cfg(feature = "passkeys")]
use crate::methods::passkeys::PasskeySettings;
#[cfg(feature = "totp")]
use crate::methods::totp::TotpSettings;

/// The name of the file [`Settings::load`] reads.
pub const FILE: &str = "aeacus.toml";

/// What the file says: a section to a field, by its name. One it does not have is an error, and so is one of
/// a feature that is not on. A section turns no method on: the host names its methods, and gives each its
/// settings from here. What is read is checked where the service or the method is made.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// What every way to sign in shares.
    pub auth: AuthConfig,
    /// What the e-mails say. A relative path in it starts at the file's folder.
    #[serde(default)]
    pub emails: Emails,
    /// E-mailed codes.
    #[serde(default)]
    pub email_code: EmailCodeSettings,
    /// Magic links.
    #[serde(default)]
    pub magic_link: MagicLinkSettings,
    /// Passkeys: None without the section, since the host must name its site.
    #[cfg(feature = "passkeys")]
    pub passkeys: Option<PasskeySettings>,
    /// The second step: None without the section, since the host must name its issuer.
    #[cfg(feature = "totp")]
    pub totp: Option<TotpSettings>,
    /// Providers, but for the providers themselves, which hold client secrets and are added in code.
    #[cfg(feature = "oidc")]
    #[serde(default = "OidcSettings::unnamed")]
    pub oidc: OidcSettings,
    /// Users' clients: no scopes without the section.
    #[cfg(feature = "clients")]
    #[serde(default = "ClientSettings::unnamed")]
    pub clients: ClientSettings,
}

impl Settings {
    /// Reads `aeacus.toml` in the folder the process runs in.
    pub fn load() -> Result<Self, String> {
        Self::read(FILE)
    }

    /// Reads another file.
    pub fn read(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let mut settings: Self = toml::from_str(&text).map_err(|error| {
            // The line by its number, never as it is written, as the error's own text has it: a secret put
            // there by mistake would reach the log.
            let before = error.span().and_then(|span| text.get(..span.start));
            let line = before.map_or(1, |before| before.matches('\n').count() + 1);
            format!("{}:{line}: {}", path.display(), error.message())
        })?;
        settings.emails.folder = path.parent().unwrap_or(Path::new("")).to_owned();
        Ok(settings)
    }
}
