//! Bitwarden Secrets Manager as a source, on when `BITWARDEN_SM=1`. It then
//! stands in for the Agent Access pairing ([`crate::bitwarden`]) under the
//! same provider id.
//!
//! The connection is a machine account token, its region and the one project
//! it may read, sealed together in the vault's `external_sources` row. A key
//! with `value_source = "bitwarden"` holds `bw://<secret id>`. The protocol
//! runs here ([`crate::bitwarden_sm_api`]): the token never leaves this
//! process except to its own region's identity server.
//!
//! ## What bounds a revocation
//!
//! - A session is used for [`SESSION_CAP`] at most, whatever lifetime
//!   Bitwarden gave it, so a revoked token stops within that and
//!   [`VALUE_CAP`].
//! - Every sign-in checks again that the token reaches the sealed project
//!   and nothing else. When it does not, the source is refused and every
//!   value it read is dropped.
//! - Every read checks that the secret is still in that project.

use std::sync::Arc;
use std::time::Duration;

use anyhow::bail;
use async_trait::async_trait;
use crypto::{owners, CryptoService, Secret};
use db::ExternalSourceGeneration;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::warn;
use zeroize::Zeroizing;

use crate::bitwarden::PROVIDER;
use crate::bitwarden_sm_api::{
    http_client, AccessToken, Region, Servers, SignedIn, SmApi, SmError,
};
use crate::session::{Live, SessionState, Sessions};
use crate::source_ref::is_uuid;
use crate::{Connected, InvalidRef, Problem, SourceError, SourceProvider, SourceRef, SourceStatus};

/// How long one sign-in is used.
const SESSION_CAP: Duration = Duration::from_secs(300);
/// The longest a value read is kept. `SOURCE_VALUE_CACHE_SECS` may shorten
/// it, never lengthen it.
const VALUE_CAP: Duration = Duration::from_secs(60);
/// How long one read may take, a new sign-in and a second try included.
const READ_BUDGET: Duration = Duration::from_secs(20);
/// How long a status may take: the API waits 10 seconds.
const STATUS_BUDGET: Duration = Duration::from_secs(8);
/// What marks a sealed connection as this provider's.
const KIND: &str = "sm1";

/// The settings of the provider, read where the gateway starts.
pub struct BitwardenSmConfig {
    servers: Servers,
}

impl BitwardenSmConfig {
    /// From `BITWARDEN_SM` and `BITWARDEN_SM_SERVER_URL`. `None`: Secrets
    /// Manager is off, and the second setting is not read.
    ///
    /// # Errors
    ///
    /// A value neither setting takes, so a typo stops the boot rather than
    /// choosing a provider.
    pub fn from_settings(
        switch: Option<&str>,
        server_url: Option<&str>,
    ) -> anyhow::Result<Option<Self>> {
        match switch.map(str::trim) {
            None | Some("" | "0") => Ok(None),
            Some("1") => Ok(Some(Self {
                servers: Servers::from_setting(server_url)?,
            })),
            Some(_) => bail!("BITWARDEN_SM must be 1 (on) or 0 (off)"),
        }
    }

    /// Whether the servers are not Bitwarden's own.
    #[must_use]
    pub fn is_local_server(&self) -> bool {
        self.servers != Servers::Cloud
    }
}

/// The connect parameters.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConnectParams {
    access_token: Secret,
    region: Region,
    project_id: String,
}

/// `external_sources.connection_data`: the same cell Agent Access uses, so
/// key rotation covers it.
#[derive(Serialize, Deserialize)]
struct StoredConnection {
    encrypted: String,
}

/// What is sealed. The region and the project sit beside the token, so an
/// edit of the database cannot move it to another server or widen it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Sealing<'a> {
    kind: &'a str,
    token: &'a str,
    region: Region,
    project_id: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Opened {
    token: Secret,
    region: Region,
    project_id: String,
}

/// Any sealed connection's kind. An Agent Access one has none.
#[derive(Deserialize)]
struct Kind {
    kind: Option<String>,
}

struct SmSession {
    api: SmApi,
    token: AccessToken,
    project: String,
    generation: ExternalSourceGeneration,
    /// The sign-in in use. Held while signing in, so there is one at a time.
    signed_in: Mutex<Option<Arc<SignedIn>>>,
}

impl SessionState for SmSession {
    fn generation(&self) -> Option<ExternalSourceGeneration> {
        Some(self.generation)
    }
}

pub struct BitwardenSmSourceProvider {
    pool: PgPool,
    crypto: Arc<CryptoService>,
    sessions: Sessions<SmSession>,
    http: reqwest::Client,
    servers: Servers,
}

impl BitwardenSmSourceProvider {
    /// # Errors
    ///
    /// When the HTTP client cannot be built.
    pub fn new(
        config: BitwardenSmConfig,
        pool: PgPool,
        crypto: Arc<CryptoService>,
    ) -> anyhow::Result<Self> {
        let ttl = crate::value_cache::ttl_from_env().min(VALUE_CAP);
        Ok(Self {
            sessions: Sessions::new(PROVIDER, pool.clone(), ttl),
            http: http_client(&config.servers)?,
            servers: config.servers,
            pool,
            crypto,
        })
    }

    async fn session(&self, vault_id: &str) -> Result<Option<Arc<Live<SmSession>>>, SourceError> {
        self.sessions
            .get_or_load(vault_id, || self.load(vault_id))
            .await
    }

    async fn connected(&self, vault_id: &str) -> Result<Arc<Live<SmSession>>, SourceError> {
        self.session(vault_id)
            .await?
            .ok_or(SourceError::NotConnected)
    }

    /// Read the row and open it. A row this provider did not seal (an Agent
    /// Access pairing) is no connection.
    async fn load(&self, vault_id: &str) -> Result<Option<SmSession>, SourceError> {
        let unreadable = |reason: &'static str| {
            warn!(
                vault_id,
                reason, "bitwarden sm: the connection could not be opened"
            );
            SourceError::Unavailable
        };
        let row = db::find_external_source(&self.pool, vault_id, PROVIDER)
            .await
            .map_err(|e| {
                warn!(vault_id, error = %e, "bitwarden sm: could not read the connection");
                SourceError::Unavailable
            })?;
        let Some(row) = row else { return Ok(None) };
        let Some(stored) = row
            .connection_data
            .and_then(|data| serde_json::from_value::<StoredConnection>(data).ok())
        else {
            return Ok(None);
        };
        let owner = owners::EXTERNAL_SOURCE_BITWARDEN_PAIRING.owner(&row.organization_id, &row.id);
        let plain = self
            .crypto
            .decrypt(&stored.encrypted, &owner)
            .await
            .map_err(|_| unreadable("not_decrypted"))?;
        let kind: Kind =
            serde_json::from_str(plain.expose()).map_err(|_| unreadable("not_readable"))?;
        if kind.kind.as_deref() != Some(KIND) {
            return Ok(None);
        }
        let opened: Opened =
            serde_json::from_str(plain.expose()).map_err(|_| unreadable("not_readable"))?;
        let token =
            AccessToken::parse(opened.token.expose()).ok_or_else(|| unreadable("bad_token"))?;
        // The setting that names a local server came or went since.
        let api = SmApi::new(&self.http, &self.servers, opened.region)
            .ok_or_else(|| unreadable("region_not_served"))?;
        Ok(Some(SmSession {
            api,
            token,
            project: opened.project_id,
            generation: row.generation,
            signed_in: Mutex::new(None),
        }))
    }

    /// Note a failure: log its reason and rest the session. A refusal also
    /// drops every value read, so nothing the token could read stays usable.
    fn failed(
        &self,
        vault_id: &str,
        live: &Live<SmSession>,
        error: SourceError,
        reason: &'static str,
    ) -> SourceError {
        warn!(vault_id, reason, problem = %error, "bitwarden sm: no value read");
        match error {
            SourceError::Rejected => live.values.refuse(error, Instant::now()),
            SourceError::Unavailable | SourceError::RateLimited => {
                live.values.rest(error, Instant::now());
            }
            _ => {}
        }
        error
    }

    /// The sign-in in use, or a new one: when there is none, when it is
    /// [`SESSION_CAP`] old, or when it is `refused`, the one a read was just
    /// refused with. One at a time: callers that waited take what the first
    /// one left, its sign-in or its failure.
    async fn signed_in(
        &self,
        vault_id: &str,
        live: &Live<SmSession>,
        refused: Option<&Arc<SignedIn>>,
    ) -> Result<Arc<SignedIn>, SourceError> {
        let state = &live.state;
        let mut slot = state.signed_in.lock().await;
        if let Some(error) = live.values.resting(Instant::now()) {
            return Err(error);
        }
        if let Some(current) = slot.as_ref() {
            let usable = current.at.elapsed() < SESSION_CAP
                && !refused.is_some_and(|refused| Arc::ptr_eq(refused, current));
            if usable {
                return Ok(Arc::clone(current));
            }
        }
        *slot = None;
        match state.api.sign_in(&state.token, &state.project).await {
            Ok(fresh) => Ok(Arc::clone(slot.insert(Arc::new(fresh)))),
            Err(SmError::SessionRefused) => {
                Err(self.failed(vault_id, live, SourceError::Rejected, "session_refused"))
            }
            Err(SmError::Failed(error, reason)) => Err(self.failed(vault_id, live, error, reason)),
        }
    }

    /// Read one secret, signing in once more when the session is refused.
    async fn read(
        &self,
        vault_id: &str,
        live: &Live<SmSession>,
        id: &str,
    ) -> Result<Secret, SourceError> {
        let state = &live.state;
        let session = self.signed_in(vault_id, live, None).await?;
        let mut answer = state.api.read(&session, id, &state.project).await;
        if answer == Err(SmError::SessionRefused) {
            let session = self.signed_in(vault_id, live, Some(&session)).await?;
            answer = state.api.read(&session, id, &state.project).await;
        }
        let (error, reason) = match answer {
            // The source was refused while this read was out.
            Ok(_) if live.values.resting(Instant::now()) == Some(SourceError::Rejected) => {
                return Err(SourceError::Rejected)
            }
            Ok(value) => return Ok(value),
            Err(SmError::SessionRefused) => (SourceError::Rejected, "session_refused"),
            Err(SmError::Failed(error, reason)) => (error, reason),
        };
        if error == SourceError::Rejected {
            state.signed_in.lock().await.take();
        }
        Err(self.failed(vault_id, live, error, reason))
    }
}

fn problem_of(error: SourceError) -> Problem {
    match error {
        SourceError::Rejected => Problem::Rejected,
        _ => Problem::Unavailable,
    }
}

/// The secret id of `bw://<secret id>`. `None` for the Agent Access form,
/// which names nothing here.
fn secret_id(source_ref: &SourceRef) -> Option<&str> {
    let id = source_ref.as_str().strip_prefix("bw://")?;
    is_uuid(id).then_some(id)
}

#[async_trait]
impl SourceProvider for BitwardenSmSourceProvider {
    fn id(&self) -> &'static str {
        PROVIDER
    }

    fn parse_ref(&self, raw: &str) -> Result<SourceRef, InvalidRef> {
        crate::bitwarden::parse_ref(raw)
    }

    async fn connect(
        &self,
        vault_id: &str,
        params: &serde_json::Value,
    ) -> Result<Connected, SourceError> {
        let params = ConnectParams::deserialize(params).map_err(|_| SourceError::InvalidParams)?;
        if !is_uuid(&params.project_id) {
            return Err(SourceError::InvalidParams);
        }
        let api = SmApi::new(&self.http, &self.servers, params.region)
            .ok_or(SourceError::InvalidParams)?;
        let refused = |error: SourceError, reason: &'static str| {
            warn!(vault_id, reason, problem = %error, "bitwarden sm: not connected");
            error
        };
        let token = AccessToken::parse(params.access_token.expose())
            .ok_or_else(|| refused(SourceError::Rejected, "bad_token"))?;
        let signed_in =
            api.sign_in(&token, &params.project_id)
                .await
                .map_err(|error| match error {
                    SmError::SessionRefused => refused(SourceError::Rejected, "session_refused"),
                    SmError::Failed(error, reason) => refused(error, reason),
                })?;

        // Nothing is written before this line, so a failed connect leaves
        // the vault's connection as it was.
        let unavailable = |e: anyhow::Error| {
            warn!(vault_id, error = %e, "bitwarden sm: could not store the connection");
            SourceError::Unavailable
        };
        let (org_id, row_id) = db::find_external_source_owner(&self.pool, vault_id, PROVIDER)
            .await
            .map_err(unavailable)?
            .ok_or(SourceError::NotFound)?;
        let plain = serde_json::to_string(&Sealing {
            kind: KIND,
            token: params.access_token.expose(),
            region: params.region,
            project_id: &params.project_id,
        })
        .map(Zeroizing::new)
        .map_err(|e| unavailable(e.into()))?;
        let encrypted = self
            .crypto
            .encrypt(
                &plain,
                &owners::EXTERNAL_SOURCE_BITWARDEN_PAIRING.owner(&org_id, &row_id),
            )
            .await
            .map_err(unavailable)?;
        let data = serde_json::to_value(StoredConnection { encrypted })
            .map_err(|e| unavailable(e.into()))?;
        let generation = db::upsert_external_source(
            &self.pool,
            &row_id,
            vault_id,
            PROVIDER,
            "paired",
            Some(&data),
        )
        .await
        .map_err(unavailable)?;

        // The sign-in just made is kept for the first read. Every other
        // instance reloads on its next use, when the row's new generation no
        // longer matches.
        self.sessions.install(
            vault_id,
            SmSession {
                api,
                token,
                project: params.project_id,
                generation,
                signed_in: Mutex::new(Some(Arc::new(signed_in))),
            },
        );
        Ok(Connected { name: None })
    }

    /// Whether the connection works: a sign-in still in use says so, else a
    /// new one is made.
    async fn status(&self, vault_id: &str) -> SourceStatus {
        let live = match self.session(vault_id).await {
            Ok(Some(live)) => live,
            Ok(None) => return SourceStatus::with_problem(Problem::NotConnected),
            Err(_) => return SourceStatus::with_problem(Problem::Unavailable),
        };
        let signed_in = self.signed_in(vault_id, &live, None);
        match tokio::time::timeout(STATUS_BUDGET, signed_in).await {
            Ok(Ok(_)) => SourceStatus::CONNECTED,
            Ok(Err(error)) => SourceStatus::with_problem(problem_of(error)),
            Err(_) => SourceStatus::with_problem(problem_of(self.failed(
                vault_id,
                &live,
                SourceError::Unavailable,
                "timed_out",
            ))),
        }
    }

    async fn disconnect(&self, vault_id: &str) {
        self.sessions.remove(vault_id);
    }

    async fn resolve(&self, vault_id: &str, source_ref: &SourceRef) -> Result<Secret, SourceError> {
        let live = self.connected(vault_id).await?;
        let id = secret_id(source_ref).ok_or(SourceError::NotFound)?;
        self.sessions
            .read(vault_id, &live, source_ref, || async {
                tokio::time::timeout(READ_BUDGET, self.read(vault_id, &live, id))
                    .await
                    .unwrap_or_else(|_| {
                        Err(self.failed(vault_id, &live, SourceError::Unavailable, "timed_out"))
                    })
            })
            .await
    }

    fn forget_value(&self, vault_id: &str, source_ref: &SourceRef) {
        if let Some(live) = self.sessions.peek(vault_id) {
            live.values.forget(source_ref);
        }
    }
}

#[cfg(test)]
#[path = "bitwarden_sm_tests.rs"]
mod tests;
