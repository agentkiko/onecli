//! Bitwarden Secrets Manager over HTTPS: the machine account token, the keys
//! derived from it, and the three calls a source needs (sign in, the two
//! lists that show what the token reaches, one secret by id).
//!
//! Written from the public description of the protocol, with no Bitwarden
//! SDK. The primitives are `ring` (HKDF, HMAC) and `aws-lc-rs` (AES-CBC).
//!
//! Nothing here returns or logs the service's own text: a failure is a
//! [`SourceError`] and one fixed word ([`SmError`]).

use std::net::IpAddr;
use std::time::Duration;

use anyhow::{bail, Context};
use aws_lc_rs::cipher::{DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey, AES_256};
use base64::engine::{general_purpose, DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use crypto::Secret;
use reqwest::{RequestBuilder, StatusCode};
use ring::{hkdf, hmac};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::source_ref::is_uuid;
use crate::SourceError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long one call may take, its body included.
const CALL_TIMEOUT: Duration = Duration::from_secs(8);
/// How long a sign-in may take, its scope checks included.
pub(crate) const SIGN_IN_BUDGET: Duration = Duration::from_secs(20);
/// The largest answer to a sign-in or to the read of one secret.
const MAX_ONE: usize = 64 * 1024;
/// The largest list.
const MAX_LIST: usize = 4 * 1024 * 1024;
/// The longest machine account token.
const MAX_TOKEN: usize = 4096;

const TOKEN_SALT: &[u8] = b"bitwarden-accesstoken";
const TOKEN_INFO: &[u8] = b"sm-access-token";

/// Standard alphabet, padding optional: tokens circulate with and without.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Why a call gave nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SmError {
    /// The service no longer takes this session's bearer token (401 on a
    /// read). A new sign-in may.
    SessionRefused,
    /// Anything else, with the fixed word the log gives as its reason.
    Failed(SourceError, &'static str),
}

fn rejected(why: &'static str) -> SmError {
    SmError::Failed(SourceError::Rejected, why)
}

fn unavailable(why: &'static str) -> SmError {
    SmError::Failed(SourceError::Unavailable, why)
}

// ── Keys ────────────────────────────────────────────────────────────────

/// A 64-byte key: AES-256 for the text, then HMAC-SHA256 over it. Wiped on
/// drop. No `Debug`.
pub(crate) struct SymmetricKey(Zeroizing<[u8; 64]>);

/// The output length HKDF is asked for.
struct Len64;

impl hkdf::KeyType for Len64 {
    fn len(&self) -> usize {
        64
    }
}

impl SymmetricKey {
    /// The key a machine account token's 16 random bytes stand for.
    fn from_token_seed(seed: &[u8; 16]) -> Option<Self> {
        let mut key = Zeroizing::new([0u8; 64]);
        hkdf::Salt::new(hkdf::HKDF_SHA256, TOKEN_SALT)
            .extract(seed)
            .expand(&[TOKEN_INFO], Len64)
            .and_then(|okm| okm.fill(key.as_mut_slice()))
            .ok()?;
        Some(Self(key))
    }

    fn from_base64(text: &str) -> Option<Self> {
        let bytes = Zeroizing::new(BASE64.decode(text).ok()?);
        let mut key = Zeroizing::new([0u8; 64]);
        if bytes.len() != key.len() {
            return None;
        }
        key.copy_from_slice(&bytes);
        Some(Self(key))
    }

    /// Open `2.<iv>|<ciphertext>|<mac>`. The MAC is checked first, in
    /// constant time, and every other encryption type is refused. The error
    /// is the fixed word for what was wrong.
    fn open(&self, sealed: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let body = sealed.strip_prefix("2.").ok_or("unknown_encryption_type")?;
        let mut parts = body.split('|').map(|part| BASE64.decode(part));
        let (Some(Ok(iv)), Some(Ok(ciphertext)), Some(Ok(mac)), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("bad_encrypted_text");
        };
        let iv: [u8; 16] = iv.try_into().map_err(|_| "bad_encrypted_text")?;

        let (enc_key, mac_key) = self.0.split_at(32);
        let mut signed = iv.to_vec();
        signed.extend_from_slice(&ciphertext);
        hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, mac_key), &signed, &mac)
            .map_err(|_| "bad_mac")?;

        let mut buffer = Zeroizing::new(ciphertext);
        let length = UnboundCipherKey::new(&AES_256, enc_key)
            .and_then(PaddedBlockDecryptingKey::cbc_pkcs7)
            .and_then(|key| key.decrypt(&mut buffer, DecryptionContext::Iv128(iv.into())))
            .map_err(|_| "bad_encrypted_text")?
            .len();
        buffer.truncate(length);
        Ok(buffer)
    }

    /// [`Self::open`] for text.
    fn open_text(&self, sealed: &str) -> Result<Secret, &'static str> {
        let plain = self.open(sealed)?;
        std::str::from_utf8(&plain)
            .map(Secret::new)
            .map_err(|_| "not_text")
    }
}

/// A machine account token, taken apart:
/// `0.<client id>.<client secret>:<base64 of 16 bytes>`. No `Debug`.
pub(crate) struct AccessToken {
    client_id: String,
    client_secret: Secret,
    key: SymmetricKey,
}

impl AccessToken {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        if text.len() > MAX_TOKEN {
            return None;
        }
        let (left, seed) = text.split_once(':')?;
        let mut parts = left.split('.');
        let (Some("0"), Some(id), Some(secret), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        // An id in upper case is the same id: lower case is what is sent.
        let id = id.to_ascii_lowercase();
        if !is_uuid(&id) || secret.is_empty() || !secret.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let seed = Zeroizing::new(BASE64.decode(seed).ok()?);
        let seed = Zeroizing::new(<[u8; 16]>::try_from(seed.as_slice()).ok()?);
        Some(Self {
            client_id: id,
            client_secret: Secret::new(secret),
            key: SymmetricKey::from_token_seed(&seed)?,
        })
    }
}

// ── Servers ─────────────────────────────────────────────────────────────

/// The Bitwarden region a token belongs to, as the person connecting says.
/// There is no default, and no other region is tried after a failure: that
/// would show the token to a server nobody chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Region {
    Eu,
    Us,
    /// The server the gateway's own setting names ([`Servers::Loopback`]).
    SelfHosted,
}

/// Which servers this gateway talks to. Never named by a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Servers {
    /// Bitwarden's own, by region.
    Cloud,
    /// A server on this machine's loopback, for tests.
    Loopback(String),
}

impl Servers {
    /// From `BITWARDEN_SM_SERVER_URL`: unset for Bitwarden's own servers,
    /// or `http(s)://<loopback address>[:port]`. Nothing else is accepted.
    pub(crate) fn from_setting(url: Option<&str>) -> anyhow::Result<Self> {
        let Some(url) = url.map(str::trim).filter(|url| !url.is_empty()) else {
            return Ok(Self::Cloud);
        };
        // The value is not repeated: it may hold a password.
        let parsed =
            reqwest::Url::parse(url).context("BITWARDEN_SM_SERVER_URL is not a valid URL")?;
        let loopback = parsed.host_str().is_some_and(|host| {
            host.trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        });
        let plain = parsed.path() == "/"
            && parsed.query().is_none()
            && parsed.fragment().is_none()
            && parsed.username().is_empty()
            && parsed.password().is_none();
        if !loopback || !plain || !matches!(parsed.scheme(), "http" | "https") {
            bail!(
                "BITWARDEN_SM_SERVER_URL must be http(s)://<loopback address>[:port]: \
                 other servers are not supported"
            );
        }
        Ok(Self::Loopback(parsed.as_str().trim_end_matches('/').into()))
    }

    /// The identity and API addresses of `region`, or `None` when this
    /// gateway has no such region.
    fn addresses(&self, region: Region) -> Option<(String, String)> {
        let cloud = |tld: &str| {
            Some((
                format!("https://identity.bitwarden.{tld}"),
                format!("https://api.bitwarden.{tld}"),
            ))
        };
        match (self, region) {
            (Self::Cloud, Region::Eu) => cloud("eu"),
            (Self::Cloud, Region::Us) => cloud("com"),
            (Self::Loopback(base), Region::SelfHosted) => {
                Some((format!("{base}/identity"), format!("{base}/api")))
            }
            _ => None,
        }
    }
}

// ── Answers ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct SignInAnswer {
    access_token: Secret,
    encrypted_payload: String,
}

#[derive(Deserialize)]
struct Claims {
    organization: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Payload {
    encryption_key: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProjectList {
    data: Vec<Project>,
    #[serde(default)]
    continuation_token: Option<String>,
}

#[derive(Deserialize)]
struct Project {
    id: String,
    read: bool,
    write: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecretList {
    secrets: Vec<ListedSecret>,
    #[serde(default)]
    continuation_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListedSecret {
    organization_id: String,
    projects: Vec<ProjectId>,
    write: bool,
}

#[derive(Deserialize)]
struct ProjectId {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecretAnswer {
    id: String,
    organization_id: String,
    projects: Vec<ProjectId>,
    value: String,
}

/// Whether `projects` is `project` and nothing else.
fn only(projects: &[ProjectId], project: &str) -> bool {
    matches!(projects, [one] if one.id == project)
}

/// The organization a bearer token is for. The token came over TLS from the
/// identity server itself, so its signature is not checked here: the API
/// checks it on every call.
fn organization_of(jwt: &str) -> Option<String> {
    let claims = jwt.split('.').nth(1)?;
    let claims = general_purpose::URL_SAFE_NO_PAD
        .decode(claims.trim_end_matches('='))
        .ok()?;
    let claims: Claims = serde_json::from_slice(&claims).ok()?;
    is_uuid(&claims.organization).then_some(claims.organization)
}

// ── Calls ───────────────────────────────────────────────────────────────

/// A signed-in session of one machine account: only ever in memory. No
/// `Debug`.
pub(crate) struct SignedIn {
    bearer: Secret,
    organization: String,
    key: SymmetricKey,
    /// Taken before the sign-in was sent, so a slow answer never makes the
    /// session look younger than it is.
    pub(crate) at: Instant,
}

/// One region's server. Cheap to clone.
#[derive(Clone)]
pub(crate) struct SmApi {
    http: reqwest::Client,
    identity: String,
    api: String,
}

/// The client every call goes through: TLS always checked, no redirect
/// followed, no proxy taken from the environment, and plain HTTP only to a
/// loopback server.
pub(crate) fn http_client(servers: &Servers) -> anyhow::Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent("onecli-gateway")
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(matches!(servers, Servers::Cloud))
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(CALL_TIMEOUT)
        .build()
        .context("building the Bitwarden Secrets Manager client")
}

impl SmApi {
    pub(crate) fn new(http: &reqwest::Client, servers: &Servers, region: Region) -> Option<Self> {
        let (identity, api) = servers.addresses(region)?;
        Some(Self {
            http: http.clone(),
            identity,
            api,
        })
    }

    /// Sign in, then check the token reaches `project` and nothing else,
    /// read-only, all within [`SIGN_IN_BUDGET`].
    pub(crate) async fn sign_in(
        &self,
        token: &AccessToken,
        project: &str,
    ) -> Result<SignedIn, SmError> {
        let work = async {
            let session = self.open_session(token).await?;
            self.check_scope(&session, project).await?;
            Ok(session)
        };
        tokio::time::timeout(SIGN_IN_BUDGET, work)
            .await
            .unwrap_or(Err(unavailable("timed_out")))
    }

    async fn open_session(&self, token: &AccessToken) -> Result<SignedIn, SmError> {
        let at = Instant::now();
        let request = self
            .http
            .post(format!("{}/connect/token", self.identity))
            .form(&[
                ("grant_type", "client_credentials"),
                ("scope", "api.secrets"),
                ("client_id", token.client_id.as_str()),
                ("client_secret", token.client_secret.expose()),
            ]);
        let answer: SignInAnswer = match call(request, MAX_ONE).await {
            // `invalid_client` is a 400: revoked, expired and another
            // region's token look the same from here.
            Err(Refusal::Status(400 | 401 | 403)) => {
                return Err(rejected("sign_in_refused_check_token_and_region"))
            }
            // Not a secret that is missing: the source itself did not answer.
            Err(Refusal::Status(404)) => return Err(unavailable("unexpected_status")),
            Err(refusal) => return Err(refusal.into()),
            Ok(answer) => answer,
        };
        let organization = organization_of(answer.access_token.expose())
            .ok_or_else(|| unavailable("bad_sign_in_answer"))?;
        let payload = token
            .key
            .open(&answer.encrypted_payload)
            .map_err(|why| match why {
                // Bitwarden knows the token, and its key half (after the
                // `:`) is another: mistyped, or cut and pasted wrong.
                "bad_mac" => rejected("bad_mac_check_token"),
                why => unavailable(why),
            })?;
        let payload: Payload =
            serde_json::from_slice(&payload).map_err(|_| unavailable("bad_sign_in_answer"))?;
        let key = SymmetricKey::from_base64(&payload.encryption_key)
            .ok_or_else(|| unavailable("bad_sign_in_answer"))?;
        Ok(SignedIn {
            bearer: answer.access_token,
            organization,
            key,
            at,
        })
    }

    /// The token must read exactly `project`, write nothing, and see no
    /// secret outside it (one shared with the machine account directly).
    async fn check_scope(&self, session: &SignedIn, project: &str) -> Result<(), SmError> {
        let base = format!("{}/organizations/{}", self.api, session.organization);
        let listed: ProjectList = self
            .get(session, format!("{base}/projects"), MAX_LIST)
            .await
            .map_err(after_sign_in)?;
        let [only_project] = listed.data.as_slice() else {
            return Err(rejected(if listed.data.is_empty() {
                "scope_missing_project"
            } else {
                "scope_extra_project"
            }));
        };
        if only_project.id != project {
            return Err(rejected("scope_other_project"));
        }
        if !only_project.read {
            return Err(rejected("scope_no_read"));
        }
        if only_project.write {
            return Err(rejected("scope_write"));
        }

        let secrets: SecretList = self
            .get(session, format!("{base}/secrets"), MAX_LIST)
            .await
            .map_err(after_sign_in)?;
        if listed.continuation_token.is_some() || secrets.continuation_token.is_some() {
            // More than was shown: what is not seen cannot be cleared.
            return Err(rejected("scope_partial_list"));
        }
        for secret in &secrets.secrets {
            if secret.organization_id != session.organization || !only(&secret.projects, project) {
                return Err(rejected("scope_shared_secret"));
            }
            if secret.write {
                return Err(rejected("scope_write"));
            }
        }
        Ok(())
    }

    /// The value of secret `id`, only when it is still in `project` alone.
    /// One that does not open is that secret's problem, not the source's:
    /// the sign-in's own key did open, so the other secrets still read.
    pub(crate) async fn read(
        &self,
        session: &SignedIn,
        id: &str,
        project: &str,
    ) -> Result<Secret, SmError> {
        let answer: SecretAnswer = self
            .get(session, format!("{}/secrets/{id}", self.api), MAX_ONE)
            .await?;
        if answer.id != id || answer.organization_id != session.organization {
            return Err(unavailable("another_secret_answered"));
        }
        if !only(&answer.projects, project) {
            return Err(SmError::Failed(SourceError::NotFound, "scope_secret_moved"));
        }
        session
            .key
            .open_text(&answer.value)
            .map_err(|why| SmError::Failed(SourceError::NotFound, why))
    }

    async fn get<T: DeserializeOwned>(
        &self,
        session: &SignedIn,
        url: String,
        limit: usize,
    ) -> Result<T, SmError> {
        let request = self.http.get(url).bearer_auth(session.bearer.expose());
        call(request, limit).await.map_err(SmError::from)
    }
}

/// A refused bearer token right after its sign-in: another sign-in would
/// not help.
fn after_sign_in(error: SmError) -> SmError {
    match error {
        SmError::SessionRefused => rejected("session_refused"),
        // The lists are always there: a 404 says nothing about a secret.
        SmError::Failed(SourceError::NotFound, _) => unavailable("list_not_found"),
        other => other,
    }
}

/// Why a call gave no usable answer.
enum Refusal {
    Status(u16),
    Broken(&'static str),
}

impl From<Refusal> for SmError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Status(401) => Self::SessionRefused,
            Refusal::Status(403) => rejected("forbidden"),
            Refusal::Status(404) => Self::Failed(SourceError::NotFound, "not_found"),
            Refusal::Status(429) => Self::Failed(SourceError::RateLimited, "rate_limited"),
            Refusal::Status(300..=399) => unavailable("redirect_refused"),
            Refusal::Status(_) => unavailable("unexpected_status"),
            Refusal::Broken(why) => unavailable(why),
        }
    }
}

/// Send, and read a 200's JSON of at most `limit` bytes. The body of any
/// other status is not read.
async fn call<T: DeserializeOwned>(request: RequestBuilder, limit: usize) -> Result<T, Refusal> {
    let mut answer = request.send().await.map_err(|e| {
        Refusal::Broken(if e.is_timeout() {
            "timed_out"
        } else {
            "unreachable"
        })
    })?;
    if answer.status() != StatusCode::OK {
        return Err(Refusal::Status(answer.status().as_u16()));
    }
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = answer
        .chunk()
        .await
        .map_err(|_| Refusal::Broken("answer_cut_short"))?
    {
        if body.len() + chunk.len() > limit {
            return Err(Refusal::Broken("answer_too_large"));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| Refusal::Broken("bad_json"))
}

#[cfg(test)]
#[path = "bitwarden_sm_api_tests.rs"]
pub(crate) mod tests;
