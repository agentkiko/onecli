//! The protocol against published vectors and a small Bitwarden in memory
//! ([`FakeBitwarden`]), which the provider's own tests use too. Every key,
//! id and value here is invented.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use aws_lc_rs::cipher::{EncryptionContext, PaddedBlockEncryptingKey};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use super::*;

pub(crate) const ORG: &str = "11111111-1111-4111-8111-111111111111";
pub(crate) const PROJECT: &str = "22222222-2222-4222-8222-222222222222";
pub(crate) const OTHER_PROJECT: &str = "33333333-3333-4333-8333-333333333333";
pub(crate) const SECRET: &str = "44444444-4444-4444-8444-444444444444";
const CLIENT: &str = "55555555-5555-4555-8555-555555555555";
pub(crate) const CLIENT_SECRET: &str = "inventedClientSecret";
pub(crate) const VALUE: &str = "sk-invented-value-one";
const SEED: [u8; 16] = [7; 16];

/// The token the fake server knows.
pub(crate) fn token() -> String {
    token_with(CLIENT_SECRET)
}

pub(crate) fn token_with(client_secret: &str) -> String {
    format!("0.{CLIENT}.{client_secret}:{}", BASE64.encode(SEED))
}

impl SymmetricKey {
    /// What [`SymmetricKey::open`] opens.
    fn seal(&self, plain: &[u8]) -> String {
        let (enc_key, mac_key) = self.0.split_at(32);
        let iv = [9u8; 16];
        let mut text = plain.to_vec();
        UnboundCipherKey::new(&AES_256, enc_key)
            .and_then(PaddedBlockEncryptingKey::cbc_pkcs7)
            .and_then(|key| {
                key.less_safe_encrypt(&mut text, EncryptionContext::Iv128(iv.into()))
                    .map(drop)
            })
            .expect("encrypt");
        let mut signed = iv.to_vec();
        signed.extend_from_slice(&text);
        let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, mac_key), &signed);
        format!(
            "2.{}|{}|{}",
            BASE64.encode(iv),
            BASE64.encode(&text),
            BASE64.encode(mac)
        )
    }
}

// ── A small Bitwarden ───────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Route {
    SignIn,
    Projects,
    Secrets,
    Read,
}

/// What a route answers instead of its own answer.
#[derive(Clone)]
pub(crate) enum Reply {
    Status(u16),
    Body(String),
    /// Nothing, ever.
    Hang,
}

pub(crate) struct World {
    /// `(id, read, write)` of each project the token sees.
    pub(crate) projects: Vec<(String, bool, bool)>,
    /// Each secret: its value, projects and `write`.
    pub(crate) secrets: HashMap<String, (String, Vec<String>, bool)>,
    pub(crate) instead: HashMap<Route, Reply>,
    /// Bearer tokens no longer taken by the API, by the sign-in that gave
    /// them, counted from 1.
    pub(crate) refused_bearers: Vec<usize>,
    /// Secrets whose value is sent as it is here, not sealed.
    pub(crate) as_is: HashMap<String, String>,
    /// A secret whose answer, already made, is sent only once told.
    pub(crate) held: Option<(String, Arc<Notify>)>,
    pub(crate) seen: Vec<Route>,
}

pub(crate) struct FakeBitwarden {
    pub(crate) url: String,
    world: Arc<Mutex<World>>,
    /// Told of each request, once it is read.
    pub(crate) asked: Arc<Notify>,
}

fn org_key() -> SymmetricKey {
    let mut key = Zeroizing::new([0u8; 64]);
    for (at, byte) in key.iter_mut().enumerate() {
        *byte = u8::try_from(at).expect("under 64");
    }
    SymmetricKey(key)
}

fn token_key() -> SymmetricKey {
    SymmetricKey::from_token_seed(&SEED).expect("derive")
}

impl FakeBitwarden {
    pub(crate) async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let world = Arc::new(Mutex::new(World {
            projects: vec![(PROJECT.into(), true, false)],
            secrets: HashMap::from([(SECRET.into(), (VALUE.into(), vec![PROJECT.into()], false))]),
            instead: HashMap::new(),
            refused_bearers: Vec::new(),
            as_is: HashMap::new(),
            held: None,
            seen: Vec::new(),
        }));
        let asked = Arc::new(Notify::new());
        let (served, told) = (Arc::clone(&world), Arc::clone(&asked));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, Arc::clone(&served), Arc::clone(&told)));
            }
        });
        Self { url, world, asked }
    }

    pub(crate) fn world(&self) -> MutexGuard<'_, World> {
        self.world.lock().expect("the fake's world")
    }

    pub(crate) fn count(&self, route: Route) -> usize {
        self.world().seen.iter().filter(|r| **r == route).count()
    }

    pub(crate) fn servers(&self) -> Servers {
        Servers::from_setting(Some(&self.url)).expect("a loopback address")
    }

    fn api(&self) -> SmApi {
        let servers = self.servers();
        let http = http_client(&servers).expect("client");
        SmApi::new(&http, &servers, Region::SelfHosted).expect("a region")
    }
}

async fn serve(mut stream: TcpStream, world: Arc<Mutex<World>>, asked: Arc<Notify>) {
    let mut raw = Vec::new();
    let request = loop {
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
        }
        let text = String::from_utf8_lossy(&raw).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")?
                        .parse()
                        .ok()
                })
                .unwrap_or(0usize);
            if body.len() >= length {
                break text;
            }
        }
    };
    let (status, body, held) = {
        let mut world = world.lock().expect("the fake's world");
        let (status, body) = match answer(&request, &mut world) {
            Reply::Status(status) => (status, String::from("a provider's own words")),
            Reply::Body(body) => (200, body),
            Reply::Hang => (0, String::new()),
        };
        let held = world
            .held
            .as_ref()
            .filter(|(id, _)| request.starts_with(&format!("GET /api/secrets/{id} ")))
            .map(|(_, told)| Arc::clone(told));
        (status, body, held)
    };
    asked.notify_one();
    if let Some(told) = held {
        told.notified().await;
    }
    if status == 0 {
        std::future::pending::<()>().await;
    }
    let head = format!(
        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nlocation: /elsewhere\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body.as_bytes()).await;
}

fn answer(request: &str, world: &mut World) -> Reply {
    let line = request.lines().next().unwrap_or_default();
    let path = line.split(' ').nth(1).unwrap_or_default();
    let route = match path {
        "/identity/connect/token" => Route::SignIn,
        _ if path == format!("/api/organizations/{ORG}/projects") => Route::Projects,
        _ if path == format!("/api/organizations/{ORG}/secrets") => Route::Secrets,
        _ if path.starts_with("/api/secrets/") => Route::Read,
        _ => return Reply::Status(418),
    };
    world.seen.push(route);
    if let Some(reply) = world.instead.get(&route) {
        return reply.clone();
    }
    if route == Route::SignIn {
        let sent = format!(
            "grant_type=client_credentials&scope=api.secrets\
             &client_id={CLIENT}&client_secret={CLIENT_SECRET}"
        );
        if !line.starts_with("POST ") || !request.ends_with(&sent) {
            return Reply::Status(400);
        }
        let nth = world.seen.iter().filter(|r| **r == Route::SignIn).count();
        return Reply::Body(sign_in_body(nth).to_string());
    }
    let bearer_ok = (1..=world.seen.len())
        .filter(|nth| !world.refused_bearers.contains(nth))
        .any(|nth| request.contains(&format!("Bearer {}\r\n", bearer(nth))));
    if !bearer_ok {
        return Reply::Status(401);
    }
    let ids = |projects: &[String]| {
        projects
            .iter()
            .map(|id| json!({ "id": id }))
            .collect::<Value>()
    };
    match route {
        Route::Projects => Reply::Body(
            json!({ "data": world.projects.iter().map(|(id, read, write)| json!({
                "id": id, "organizationId": ORG, "name": "2.x|x|x", "read": read, "write": write
            })).collect::<Value>(), "continuationToken": null })
            .to_string(),
        ),
        Route::Secrets => Reply::Body(
            json!({ "secrets": world.secrets.iter().map(|(id, (_, projects, write))| json!({
                "id": id, "organizationId": ORG, "projects": ids(projects), "write": write
            })).collect::<Value>() })
            .to_string(),
        ),
        _ => {
            let id = path.trim_start_matches("/api/secrets/");
            match world.secrets.get(id) {
                Some((value, projects, _)) => {
                    let sealed = world.as_is.get(id).cloned();
                    let sealed = sealed.unwrap_or_else(|| seal_value(value));
                    Reply::Body(secret_body(id, ids(projects), &sealed).to_string())
                }
                None => Reply::Status(404),
            }
        }
    }
}

fn bearer(nth: usize) -> String {
    let claims = general_purpose::URL_SAFE_NO_PAD
        .encode(json!({ "organization": ORG, "nth": nth }).to_string());
    format!("e30.{claims}.invented-signature")
}

fn sign_in_body(nth: usize) -> Value {
    let payload = json!({ "encryptionKey": BASE64.encode(org_key().0.as_slice()) });
    json!({
        "access_token": bearer(nth),
        "expires_in": 3600,
        "encrypted_payload": token_key().seal(payload.to_string().as_bytes()),
    })
}

pub(crate) fn seal_value(value: &str) -> String {
    org_key().seal(value.as_bytes())
}

/// Values that do not open as text, each with the word for it.
pub(crate) fn unreadable_values() -> [(String, &'static str); 4] {
    let sealed = seal_value(VALUE);
    [
        (token_key().seal(b"x"), "bad_mac"),
        (sealed.replacen("2.", "7.", 1), "unknown_encryption_type"),
        ("2.AAAA|AAAA".into(), "bad_encrypted_text"),
        (org_key().seal(&[0xff, 0xfe]), "not_text"),
    ]
}

pub(crate) fn secret_body(id: &str, projects: Value, value: &str) -> Value {
    json!({ "id": id, "organizationId": ORG, "projects": projects, "value": value })
}

// ── Keys and tokens ─────────────────────────────────────────────────────

/// The vector Bitwarden publishes for a machine account token.
#[test]
fn the_published_token_vector_gives_the_published_key() {
    let token = AccessToken::parse(
        "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw:X8vbvA0bduihIDe/qrzIQQ==",
    )
    .expect("a token");
    assert_eq!(token.client_id, "ec2c1d46-6a4b-4751-a310-af9601317f2d");
    assert_eq!(token.client_secret, "C2IgxjjLF7qSshsbwe8JGcbM075YXw");
    assert_eq!(
        BASE64.encode(token.key.0.as_slice()),
        "H9/oIRLtL9nGCQOVDjSMoEbJsjWXSOCb3qeyDt6ckzS3FhyboEDWyTP/CQfbIszNmAVg2ExFganG1FVFGXO/Jg=="
    );
}

#[test]
fn a_token_is_taken_in_its_one_shape_only() {
    let id = CLIENT;
    let seed = BASE64.encode(SEED);
    assert!(AccessToken::parse(&format!("0.{id}.s:{seed}")).is_some());
    // An id in upper case is sent in lower case.
    let upper = format!("0.{}.s:{seed}", "ABCDEF12-aaaa-4AAA-8aaa-ABCDEFABCDEF");
    assert_eq!(
        AccessToken::parse(&upper).expect("a token").client_id,
        "abcdef12-aaaa-4aaa-8aaa-abcdefabcdef"
    );
    let unpadded = seed.trim_end_matches('=');
    assert!(AccessToken::parse(&format!("0.{id}.s:{unpadded}")).is_some());
    for bad in [
        String::new(),
        format!("1.{id}.s:{seed}"),
        format!("0.{id}.s"),
        format!("0.{id}:{seed}"),
        format!("0.{id}.s.x:{seed}"),
        format!("0.{id}.:{seed}"),
        format!("0.{id}.a b:{seed}"),
        format!("0.not-a-uuid.s:{seed}"),
        format!("0.{id}.s:{seed}:{seed}"),
        format!("0.{id}.s:not*base64"),
        format!("0.{id}.s:{}", BASE64.encode([7; 15])),
        format!("0.{id}.s:{}", BASE64.encode([7; 17])),
        format!("0.{id}.{}:{seed}", "x".repeat(MAX_TOKEN)),
    ] {
        assert!(AccessToken::parse(&bad).is_none(), "{bad:.80}");
    }
}

#[test]
fn one_altered_byte_anywhere_is_refused() {
    let sealed = seal_value(VALUE);
    let open = |text: &str| org_key().open_text(text);
    assert!(open(&sealed).expect("opens") == VALUE);
    let parts: Vec<Vec<u8>> = sealed[2..]
        .split('|')
        .map(|part| BASE64.decode(part).expect("base64"))
        .collect();
    for part in 0..3 {
        for at in 0..parts[part].len() {
            let mut altered = parts.clone();
            altered[part][at] ^= 1;
            let text: Vec<String> = altered.iter().map(|p| BASE64.encode(p)).collect();
            assert_eq!(
                open(&format!("2.{}", text.join("|"))),
                Err("bad_mac"),
                "part {part}, byte {at}"
            );
        }
    }
    // Another key's text.
    assert_eq!(token_key().open_text(&sealed), Err("bad_mac"));
}

#[test]
fn other_types_and_shapes_are_refused() {
    let sealed = seal_value(VALUE);
    let body = &sealed[2..];
    for kind in ["0", "1", "3", "4", "6", "7", "22", ""] {
        assert_eq!(
            org_key().open_text(&format!("{kind}.{body}")),
            Err("unknown_encryption_type"),
            "{kind}"
        );
    }
    let (rest, mac) = body.rsplit_once('|').expect("three parts");
    for bad in [
        rest.to_string(),
        format!("{body}|{mac}"),
        "a|b|c".into(),
        format!("AAAA|{rest}"),
        String::new(),
    ] {
        assert_eq!(
            org_key().open_text(&format!("2.{bad}")),
            Err("bad_encrypted_text"),
            "{bad}"
        );
    }
    assert_eq!(
        org_key().open_text(&org_key().seal(&[0xff, 0xfe])),
        Err("not_text")
    );
}

#[test]
fn only_a_loopback_address_may_stand_in_for_bitwarden() {
    for unset in [None, Some(""), Some("  ")] {
        assert_eq!(Servers::from_setting(unset).expect("cloud"), Servers::Cloud);
    }
    for good in [
        "http://127.0.0.1:8080",
        "http://[::1]:1/",
        "https://127.0.0.2",
    ] {
        assert!(
            matches!(Servers::from_setting(Some(good)), Ok(Servers::Loopback(_))),
            "{good}"
        );
    }
    for bad in [
        "http://localhost:8080",
        "https://vault.example.com",
        "http://10.0.0.1",
        "http://0.0.0.0:80",
        "http://127.0.0.1.example.com",
        "http://user:hunter2@127.0.0.1",
        "http://127.0.0.1/path",
        "http://127.0.0.1/?q",
        "ftp://127.0.0.1",
        "127.0.0.1:80",
    ] {
        let error = Servers::from_setting(Some(bad)).expect_err(bad);
        assert!(!format!("{error:?}").contains("hunter2"));
    }
}

#[test]
fn a_region_is_served_only_where_it_belongs() {
    let addresses = |servers: &Servers, region| servers.addresses(region);
    let loopback = Servers::Loopback("http://127.0.0.1:1".into());
    assert_eq!(
        addresses(&Servers::Cloud, Region::Eu),
        Some((
            "https://identity.bitwarden.eu".into(),
            "https://api.bitwarden.eu".into()
        ))
    );
    assert_eq!(
        addresses(&Servers::Cloud, Region::Us),
        Some((
            "https://identity.bitwarden.com".into(),
            "https://api.bitwarden.com".into()
        ))
    );
    assert_eq!(addresses(&Servers::Cloud, Region::SelfHosted), None);
    assert_eq!(addresses(&loopback, Region::Eu), None);
    assert_eq!(addresses(&loopback, Region::Us), None);
    assert!(addresses(&loopback, Region::SelfHosted).is_some());
}

// ── Calls ───────────────────────────────────────────────────────────────

fn parsed_token() -> AccessToken {
    AccessToken::parse(&token()).expect("a token")
}

async fn sign_in(fake: &FakeBitwarden) -> Result<SignedIn, SmError> {
    fake.api().sign_in(&parsed_token(), PROJECT).await
}

fn failed(error: SourceError, reason: &'static str) -> Option<SmError> {
    // No failure ever says anything but its fixed words.
    for part in [CLIENT_SECRET, VALUE, "invented-signature", "own words"] {
        assert!(!reason.contains(part) && !error.message().contains(part));
    }
    Some(SmError::Failed(error, reason))
}

/// A redirect, an outage or a body that is not the protocol's, on any call.
fn broken_replies() -> Vec<(Reply, &'static str)> {
    vec![
        (Reply::Status(302), "redirect_refused"),
        (Reply::Status(307), "redirect_refused"),
        (Reply::Status(500), "unexpected_status"),
        (Reply::Status(503), "unexpected_status"),
        (Reply::Status(204), "unexpected_status"),
        (Reply::Body("{".into()), "bad_json"),
        (Reply::Body("{}".into()), "bad_json"),
        (Reply::Body(" ".repeat(MAX_LIST + 1)), "answer_too_large"),
    ]
}

#[tokio::test]
async fn a_sign_in_then_a_read_give_the_value() {
    let fake = FakeBitwarden::start().await;
    let session = sign_in(&fake).await.expect("signed in");
    let value = fake.api().read(&session, SECRET, PROJECT).await;
    assert!(value.expect("a value") == VALUE);
    assert_eq!(
        fake.world().seen,
        [Route::SignIn, Route::Projects, Route::Secrets, Route::Read]
    );
}

#[tokio::test]
async fn every_failed_sign_in_has_its_row_of_the_error_table() {
    use SourceError::{RateLimited, Rejected, Unavailable};
    let fake = FakeBitwarden::start().await;
    let mut rows = vec![
        (
            Route::SignIn,
            Reply::Status(400),
            Rejected,
            "sign_in_refused_check_token_and_region",
        ),
        (
            Route::SignIn,
            Reply::Status(429),
            RateLimited,
            "rate_limited",
        ),
        (
            Route::SignIn,
            Reply::Status(404),
            Unavailable,
            "unexpected_status",
        ),
        (
            Route::Projects,
            Reply::Status(401),
            Rejected,
            "session_refused",
        ),
        (Route::Projects, Reply::Status(403), Rejected, "forbidden"),
        (
            Route::Projects,
            Reply::Status(404),
            Unavailable,
            "list_not_found",
        ),
        (
            Route::Secrets,
            Reply::Status(429),
            RateLimited,
            "rate_limited",
        ),
    ];
    for route in [Route::SignIn, Route::Projects, Route::Secrets] {
        for (reply, reason) in broken_replies() {
            rows.push((route, reply, Unavailable, reason));
        }
    }
    // A sign-in answer over the size of one secret.
    rows.push((
        Route::SignIn,
        Reply::Body(" ".repeat(MAX_ONE + 1)),
        Unavailable,
        "answer_too_large",
    ));
    for (route, reply, error, reason) in rows {
        fake.world().instead = HashMap::from([(route, reply)]);
        assert_eq!(
            sign_in(&fake).await.err(),
            failed(error, reason),
            "{route:?}"
        );
    }
    // Nothing was tried twice: one sign-in for each row.
    let signed_in = fake.count(Route::SignIn);
    fake.world().instead.clear();
    assert!(sign_in(&fake).await.is_ok());
    assert_eq!(fake.count(Route::SignIn), signed_in + 1);
}

#[tokio::test]
async fn a_sign_in_answer_that_does_not_open_is_refused() {
    let fake = FakeBitwarden::start().await;
    let with = |field: &str, value: Value| {
        let mut body = sign_in_body(1);
        body[field] = value;
        Reply::Body(body.to_string())
    };
    // Sealed with another key: the token's key half is not the one it had.
    let reply = with("encrypted_payload", json!(seal_value("{}")));
    fake.world().instead = HashMap::from([(Route::SignIn, reply)]);
    assert_eq!(
        sign_in(&fake).await.err(),
        failed(SourceError::Rejected, "bad_mac_check_token")
    );
    let short_key = json!({ "encryptionKey": BASE64.encode([1; 32]) }).to_string();
    for (reply, reason) in [
        (
            with("encrypted_payload", json!("0.AAAA|AAAA")),
            "unknown_encryption_type",
        ),
        (
            with(
                "encrypted_payload",
                json!(token_key().seal(short_key.as_bytes())),
            ),
            "bad_sign_in_answer",
        ),
        (
            with("access_token", json!("not-a-jwt")),
            "bad_sign_in_answer",
        ),
        (
            // An organization that would step out of the URL's path.
            with(
                "access_token",
                json!(format!(
                    "e30.{}.s",
                    general_purpose::URL_SAFE_NO_PAD.encode(r#"{"organization":"../x"}"#)
                )),
            ),
            "bad_sign_in_answer",
        ),
    ] {
        fake.world().instead = HashMap::from([(Route::SignIn, reply)]);
        assert_eq!(
            sign_in(&fake).await.err(),
            failed(SourceError::Unavailable, reason)
        );
    }
}

#[tokio::test]
async fn a_token_that_reaches_anything_else_is_refused() {
    let fake = FakeBitwarden::start().await;
    let project = |id: &str, read, write| (id.to_string(), read, write);
    for (projects, reason) in [
        (vec![], "scope_missing_project"),
        (
            vec![project(OTHER_PROJECT, true, false)],
            "scope_other_project",
        ),
        (vec![project(PROJECT, true, true)], "scope_write"),
        (vec![project(PROJECT, false, false)], "scope_no_read"),
        (
            vec![
                project(PROJECT, true, false),
                project(OTHER_PROJECT, true, false),
            ],
            "scope_extra_project",
        ),
    ] {
        fake.world().projects = projects;
        assert_eq!(
            sign_in(&fake).await.err(),
            failed(SourceError::Rejected, reason)
        );
    }
    fake.world().projects = vec![project(PROJECT, true, false)];
    for (projects, write, reason) in [
        // Shared with the machine account directly.
        (vec![], false, "scope_shared_secret"),
        (vec![OTHER_PROJECT], false, "scope_shared_secret"),
        (vec![PROJECT, OTHER_PROJECT], false, "scope_shared_secret"),
        (vec![PROJECT], true, "scope_write"),
    ] {
        let projects = projects.into_iter().map(String::from).collect();
        fake.world()
            .secrets
            .insert(OTHER_PROJECT.into(), ("v".into(), projects, write));
        assert_eq!(
            sign_in(&fake).await.err(),
            failed(SourceError::Rejected, reason)
        );
    }
    fake.world().secrets.remove(OTHER_PROJECT);
    // A list that says there is more.
    fake.world().instead = HashMap::from([(
        Route::Secrets,
        Reply::Body(json!({ "secrets": [], "continuationToken": "more" }).to_string()),
    )]);
    assert_eq!(
        sign_in(&fake).await.err(),
        failed(SourceError::Rejected, "scope_partial_list")
    );
}

#[tokio::test]
async fn every_failed_read_has_its_row_of_the_error_table() {
    use SourceError::{NotFound, RateLimited, Rejected, Unavailable};
    let fake = FakeBitwarden::start().await;
    let session = sign_in(&fake).await.expect("signed in");
    let good = seal_value(VALUE);
    let ours = json!([{ "id": PROJECT }]);
    let body = |id: &str, projects: &Value, value: &str| {
        Reply::Body(secret_body(id, projects.clone(), value).to_string())
    };
    let mut elsewhere = secret_body(SECRET, ours.clone(), &good);
    elsewhere["organizationId"] = json!(OTHER_PROJECT);
    let mut rows = vec![
        (Reply::Status(403), Rejected, "forbidden"),
        (Reply::Status(404), NotFound, "not_found"),
        (Reply::Status(429), RateLimited, "rate_limited"),
        (Reply::Status(400), Unavailable, "unexpected_status"),
        (
            Reply::Body(" ".repeat(MAX_ONE + 1)),
            Unavailable,
            "answer_too_large",
        ),
        (
            body(OTHER_PROJECT, &ours, &good),
            Unavailable,
            "another_secret_answered",
        ),
        (
            Reply::Body(elsewhere.to_string()),
            Unavailable,
            "another_secret_answered",
        ),
        (
            body(SECRET, &json!([]), &good),
            NotFound,
            "scope_secret_moved",
        ),
        (
            body(SECRET, &json!([{ "id": OTHER_PROJECT }]), &good),
            NotFound,
            "scope_secret_moved",
        ),
        (
            body(
                SECRET,
                &json!([{ "id": PROJECT }, { "id": OTHER_PROJECT }]),
                &good,
            ),
            NotFound,
            "scope_secret_moved",
        ),
    ];
    for (value, reason) in unreadable_values() {
        rows.push((body(SECRET, &ours, &value), NotFound, reason));
    }
    for (reply, reason) in broken_replies() {
        rows.push((reply, Unavailable, reason));
    }
    for (reply, error, reason) in rows {
        fake.world().instead = HashMap::from([(Route::Read, reply)]);
        assert_eq!(
            fake.api().read(&session, SECRET, PROJECT).await.err(),
            failed(error, reason)
        );
    }
    fake.world().instead = HashMap::from([(Route::Read, Reply::Status(401))]);
    assert_eq!(
        fake.api().read(&session, SECRET, PROJECT).await.err(),
        Some(SmError::SessionRefused)
    );
}

#[tokio::test]
async fn a_server_that_does_not_answer_is_given_up_on() {
    let fake = FakeBitwarden::start().await;
    fake.world().instead = HashMap::from([(Route::SignIn, Reply::Hang)]);
    let asked = Arc::clone(&fake.asked);
    let (answer, ()) = tokio::join!(sign_in(&fake), async {
        asked.notified().await;
        tokio::time::pause();
        tokio::time::advance(CALL_TIMEOUT + Duration::from_secs(1)).await;
        tokio::time::resume();
    });
    assert_eq!(answer.err(), failed(SourceError::Unavailable, "timed_out"));
}

#[tokio::test]
async fn a_closed_port_is_unreachable() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    drop(listener);
    let servers = Servers::from_setting(Some(&url)).expect("loopback");
    let http = http_client(&servers).expect("client");
    let api = SmApi::new(&http, &servers, Region::SelfHosted).expect("region");
    assert_eq!(
        api.sign_in(&parsed_token(), PROJECT).await.err(),
        failed(SourceError::Unavailable, "unreachable")
    );
}

/// The client for Bitwarden's own servers refuses plain HTTP outright.
#[tokio::test]
async fn the_cloud_client_speaks_tls_only() {
    let fake = FakeBitwarden::start().await;
    let http = http_client(&Servers::Cloud).expect("client");
    let api = SmApi {
        http,
        identity: format!("{}/identity", fake.url),
        api: format!("{}/api", fake.url),
    };
    assert!(api.sign_in(&parsed_token(), PROJECT).await.is_err());
    assert_eq!(fake.world().seen, []);
}
