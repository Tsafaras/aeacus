//! A back end of the host's told over HTTPS that a session ended: OpenID Connect Back-Channel Logout
//! 1.0 section 2.5, the logout token POSTed to the URL the back end listens at.

use std::time::Duration;

use async_trait::async_trait;
use reqwest::StatusCode;
use reqwest::header::CONTENT_TYPE;
use url::Url;

use crate::core::ports::{LogoutReceiver, Undelivered};
use crate::core::secret::Secret;

/// How long a receiver is waited for.
const TIMEOUT: Duration = Duration::from_secs(10);

/// A [`LogoutReceiver`] told over HTTPS: a back end's back-channel logout URI.
pub struct HttpLogoutReceiver {
    uri: String,
    client: reqwest::Client,
}

impl HttpLogoutReceiver {
    /// A receiver at `uri`: HTTPS, and no fragment (section 2.2: it "MUST NOT include a fragment
    /// component"; `https` is its SHOULD, and the only scheme taken here). `roots`: the root
    /// certificates (PEM) to trust in place of the system's, for a back end with a private one.
    pub fn new(uri: &str, roots: Option<&str>) -> Result<Self, String> {
        let url = Url::parse(uri).map_err(|_| "the logout receiver's URL is not one".to_owned())?;
        if url.scheme() != "https" || url.host_str().is_none() {
            return Err("the logout receiver's URL must be an https URL".to_owned());
        }
        if url.fragment().is_some() {
            return Err("the logout receiver's URL must have no fragment".to_owned());
        }
        // As a call to a provider is made: HTTPS only, no redirect followed, and a timeout.
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(TIMEOUT)
            .connect_timeout(TIMEOUT);
        if let Some(pem) = roots {
            let roots = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
                .map_err(|_| "the logout receiver's root certificates are not PEM".to_owned())?;
            builder = builder.tls_certs_only(roots);
        }
        let client = builder
            .build()
            .map_err(|error| format!("the HTTP client for the logout receiver: {error}"))?;
        Ok(Self {
            uri: uri.to_owned(),
            client,
        })
    }
}

#[async_trait]
impl LogoutReceiver for HttpLogoutReceiver {
    fn name(&self) -> &str {
        &self.uri
    }

    /// Section 2.5: "an HTTP POST to the RP's back-channel logout URI", the body a form with
    /// `logout_token`. Section 2.8: 200 says it succeeded (and 204 is to be taken for the same), 400
    /// that the request was invalid or the logout failed, which sending it again would not mend. Any
    /// other answer, or none, may pass: it is sent again later.
    async fn ended(&self, logout_token: &Secret<String>) -> Result<(), Undelivered> {
        // A JWT is base64url and dots: nothing of it needs encoding in a form.
        let request = self
            .client
            .post(&self.uri)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!("logout_token={}", logout_token.expose()));
        let sent = crate::calls::send(request).await;
        match sent.map(|answer| answer.status()) {
            Ok(StatusCode::OK | StatusCode::NO_CONTENT) => Ok(()),
            Ok(StatusCode::BAD_REQUEST) => Err(Undelivered::Refused("answered 400".to_owned())),
            Ok(status) => Err(Undelivered::Later(format!("answered {}", status.as_u16()))),
            // Without its URL: a query of the host's may hold a secret.
            Err(error) => Err(Undelivered::Later(error.without_url().to_string())),
        }
    }
}
