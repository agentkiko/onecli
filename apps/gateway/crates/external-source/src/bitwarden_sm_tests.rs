//! The provider over a real Postgres and a Bitwarden in memory. Two
//! providers over one database stand in for two gateway instances.

use std::collections::HashMap;

use serde_json::json;
use tokio::sync::Notify;

use super::*;
use crate::bitwarden::{BitwardenConfig, BitwardenConnectionData, BitwardenSourceProvider};
use crate::bitwarden_sm_api::tests::{
    token, token_with, unreadable_values, FakeBitwarden, Reply, Route, OTHER_PROJECT, PROJECT,
    SECRET, VALUE,
};
use crate::test_support::{seed_workspace, test_crypto, test_pool};
use crate::value_cache::ERROR_COOLDOWN;
use crate::ExternalSourceService;

/// One database, one Bitwarden, one vault.
struct Scene {
    pool: PgPool,
    crypto: Arc<CryptoService>,
    fake: FakeBitwarden,
    vault: String,
}

impl Scene {
    /// `None` without a test database ([`test_pool`]).
    async fn new(key: &str) -> Option<Self> {
        let pool = test_pool().await?;
        Some(Self {
            vault: seed_workspace(&pool, key).await,
            crypto: test_crypto(),
            fake: FakeBitwarden::start().await,
            pool,
        })
    }

    /// One gateway instance.
    fn gateway(&self) -> BitwardenSmSourceProvider {
        let config = BitwardenSmConfig {
            servers: self.fake.servers(),
        };
        BitwardenSmSourceProvider::new(config, self.pool.clone(), Arc::clone(&self.crypto))
            .expect("a provider")
    }

    async fn connect(
        &self,
        gateway: &BitwardenSmSourceProvider,
        token: &str,
    ) -> Result<Connected, SourceError> {
        let params = json!({
            "accessToken": token, "region": "self_hosted", "projectId": PROJECT
        });
        gateway.connect(&self.vault, &params).await
    }

    async fn read(
        &self,
        gateway: &BitwardenSmSourceProvider,
        id: &str,
    ) -> Result<Secret, SourceError> {
        gateway.resolve(&self.vault, &reference(id)).await
    }

    fn instead(&self, route: Route, reply: Reply) {
        self.fake.world().instead = HashMap::from([(route, reply)]);
    }

    /// Give the project ten secrets more; their ids.
    fn ten_secrets(&self) -> Vec<String> {
        (0..10)
            .map(|n| {
                let id = format!("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa{n}");
                let secret = (format!("value-{n}"), vec![PROJECT.to_string()], false);
                self.fake.world().secrets.insert(id.clone(), secret);
                id
            })
            .collect()
    }
}

fn reference(id: &str) -> SourceRef {
    crate::bitwarden::parse_ref(&format!("bw://{id}")).expect("a reference")
}

/// Move the clock on, with no request out. The clock runs again after, as
/// a paused one would end every timeout while the network is waited for.
async fn later(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
}

const A_VALUE_LATER: Duration = Duration::from_secs(61);

#[test]
fn the_settings_are_on_off_or_a_stopped_boot() {
    let on = |switch, url| BitwardenSmConfig::from_settings(switch, url);
    for off in [None, Some(""), Some("0"), Some(" ")] {
        // The address is not even read while the switch is off.
        assert!(on(off, Some("nonsense")).expect("off").is_none());
    }
    assert!(!on(Some("1"), None)
        .expect("ok")
        .expect("on")
        .is_local_server());
    let local = on(Some("1"), Some("http://127.0.0.1:9"));
    assert!(local.expect("ok").expect("on").is_local_server());
    for (switch, url) in [
        ("true", None),
        ("yes", None),
        ("2", None),
        ("1", Some("https://bitwarden.example.com")),
    ] {
        assert!(on(Some(switch), url).is_err(), "{switch} {url:?}");
    }
}

#[tokio::test]
async fn a_connection_is_sealed_whole_and_read_through() {
    let Some(scene) = Scene::new("vsm1").await else {
        return;
    };
    let gateway = scene.gateway();
    assert_eq!(
        gateway.status(&scene.vault).await,
        SourceStatus::with_problem(Problem::NotConnected)
    );
    scene.connect(&gateway, &token()).await.expect("connected");
    assert!(scene.read(&gateway, SECRET).await.expect("a value") == VALUE);
    assert_eq!(gateway.status(&scene.vault).await, SourceStatus::CONNECTED);
    // The connect's own sign-in served the read and the status.
    assert_eq!(scene.fake.count(Route::SignIn), 1);
    // Kept: the second read asks nothing.
    scene.read(&gateway, SECRET).await.expect("a value");
    assert_eq!(scene.fake.count(Route::Read), 1);

    let row = db::find_external_source(&scene.pool, &scene.vault, PROVIDER)
        .await
        .expect("query")
        .expect("a row");
    let data = row.connection_data.expect("data");
    let stored = data.as_object().expect("an object");
    assert_eq!(stored.keys().collect::<Vec<_>>(), ["encrypted"]);
    let text = data.to_string();
    for plain in [token().as_str(), PROJECT, "self_hosted", "sm1", VALUE] {
        assert!(!text.contains(plain));
    }
}

#[tokio::test]
async fn bad_parameters_are_refused_before_bitwarden_is_asked() {
    let Some(scene) = Scene::new("vsm2").await else {
        return;
    };
    let gateway = scene.gateway();
    let good = json!({
        "accessToken": token(), "region": "self_hosted", "projectId": PROJECT
    });
    for (field, value, error) in [
        ("region", json!("eu"), SourceError::InvalidParams),
        ("region", json!("mars"), SourceError::InvalidParams),
        ("region", json!(null), SourceError::InvalidParams),
        ("projectId", json!("../x"), SourceError::InvalidParams),
        ("pairingCode", json!("x"), SourceError::InvalidParams),
        ("accessToken", json!("1.x"), SourceError::Rejected),
    ] {
        let mut params = good.clone();
        params[field] = value;
        assert_eq!(
            gateway.connect(&scene.vault, &params).await,
            Err(error),
            "{field}"
        );
    }
    assert_eq!(scene.fake.world().seen, []);
}

#[tokio::test]
async fn a_failed_connect_keeps_the_earlier_connection() {
    let Some(scene) = Scene::new("vsm3").await else {
        return;
    };
    let gateway = scene.gateway();
    scene.connect(&gateway, &token()).await.expect("connected");
    let generation = || async {
        db::find_external_source_generation(&scene.pool, &scene.vault, PROVIDER)
            .await
            .expect("query")
            .expect("a row")
    };
    let before = generation().await;

    assert_eq!(
        scene.connect(&gateway, &token_with("another")).await,
        Err(SourceError::Rejected)
    );
    for (route, status, error) in [
        (Route::SignIn, 429, SourceError::RateLimited),
        (Route::SignIn, 503, SourceError::Unavailable),
        (Route::Secrets, 503, SourceError::Unavailable),
    ] {
        scene.instead(route, Reply::Status(status));
        assert_eq!(scene.connect(&gateway, &token()).await, Err(error));
    }
    scene.fake.world().instead.clear();
    let extra = (OTHER_PROJECT.to_string(), true, false);
    scene.fake.world().projects.push(extra);
    assert_eq!(
        scene.connect(&gateway, &token()).await,
        Err(SourceError::Rejected)
    );

    assert_eq!(generation().await, before);
    assert!(scene.read(&gateway, SECRET).await.expect("a value") == VALUE);
}

#[tokio::test]
async fn another_gateway_sees_a_disconnect_and_a_new_connection() {
    let Some(scene) = Scene::new("vsm4").await else {
        return;
    };
    let (a, b) = (Arc::new(scene.gateway()), scene.gateway());
    let service_a = ExternalSourceService::new(
        vec![Arc::clone(&a) as Arc<dyn SourceProvider>],
        scene.pool.clone(),
    );
    scene.connect(&a, &token()).await.expect("connected");
    assert!(scene.read(&b, SECRET).await.expect("a value") == VALUE);

    assert_eq!(service_a.disconnect(&scene.vault, PROVIDER).await, Ok(true));
    // B kept the value, and serves it no more.
    assert_eq!(scene.read(&b, SECRET).await, Err(SourceError::NotConnected));
    assert!(!b.sessions.holds(&scene.vault));

    scene.connect(&a, &token()).await.expect("connected again");
    let secret = ("value-two".to_string(), vec![PROJECT.to_string()], false);
    scene.fake.world().secrets.insert(SECRET.into(), secret);
    assert!(scene.read(&b, SECRET).await.expect("a value") == "value-two");
    // Connected again while B holds a session: B loads the new one.
    let signed_in = scene.fake.count(Route::SignIn);
    scene.connect(&a, &token()).await.expect("connected again");
    scene.read(&b, SECRET).await.expect("a value");
    assert_eq!(scene.fake.count(Route::SignIn), signed_in + 2);
}

/// Neither kind of Bitwarden connection is taken for the other, so the
/// switch can be turned either way and fails closed until a new connect.
#[tokio::test]
async fn neither_bitwarden_takes_the_others_row() {
    let Some(scene) = Scene::new("vsm5").await else {
        return;
    };
    let sm = scene.gateway();
    let config = BitwardenConfig {
        proxy_url: "ws://127.0.0.1:1".into(),
    };
    let agent_access =
        BitwardenSourceProvider::new(config, scene.pool.clone(), Arc::clone(&scene.crypto));
    let not_connected = SourceStatus::with_problem(Problem::NotConnected);

    scene.connect(&sm, &token()).await.expect("connected");
    assert_eq!(agent_access.status(&scene.vault).await, not_connected);

    let (org, row) = db::find_external_source_owner(&scene.pool, &scene.vault, PROVIDER)
        .await
        .expect("query")
        .expect("a vault");
    let pairing = serde_json::to_value(BitwardenConnectionData {
        key_data: Some(vec![1, 2, 3]),
        ..Default::default()
    })
    .expect("serialize");
    let sealed = scene
        .crypto
        .encrypt(
            &pairing.to_string(),
            &owners::EXTERNAL_SOURCE_BITWARDEN_PAIRING.owner(&org, &row),
        )
        .await
        .expect("encrypt");
    // Sealed as pairings are now, and plain as they once were.
    for data in [json!({ "encrypted": sealed }), pairing] {
        db::upsert_external_source(
            &scene.pool,
            &row,
            &scene.vault,
            PROVIDER,
            "paired",
            Some(&data),
        )
        .await
        .expect("write");
        assert_eq!(sm.status(&scene.vault).await, not_connected);
        assert_eq!(
            scene.read(&sm, SECRET).await,
            Err(SourceError::NotConnected)
        );
    }
}

#[tokio::test]
async fn a_sign_in_is_used_for_five_minutes_and_no_longer() {
    let Some(scene) = Scene::new("vsm6").await else {
        return;
    };
    let gateway = scene.gateway();
    scene.connect(&gateway, &token()).await.expect("connected");
    for reads in 1..=4 {
        scene.read(&gateway, SECRET).await.expect("a value");
        assert_eq!(scene.fake.count(Route::Read), reads);
        later(A_VALUE_LATER).await;
    }
    assert_eq!(scene.fake.count(Route::SignIn), 1, "244 seconds in");
    later(A_VALUE_LATER).await;
    scene.read(&gateway, SECRET).await.expect("a value");
    assert_eq!(scene.fake.count(Route::SignIn), 2, "305 seconds in");

    // Revoked: the sign-in in use still reads, the next one is refused.
    scene.instead(Route::SignIn, Reply::Status(400));
    later(A_VALUE_LATER).await;
    scene.read(&gateway, SECRET).await.expect("a value");
    later(SESSION_CAP).await;
    assert_eq!(
        scene.read(&gateway, SECRET).await,
        Err(SourceError::Rejected)
    );
    assert_eq!(
        gateway.status(&scene.vault).await,
        SourceStatus::with_problem(Problem::Rejected)
    );
}

#[tokio::test]
async fn a_wider_token_is_refused_at_the_next_sign_in_and_its_values_dropped() {
    let Some(scene) = Scene::new("vsm7").await else {
        return;
    };
    let gateway = scene.gateway();
    let ids = scene.ten_secrets();
    scene.connect(&gateway, &token()).await.expect("connected");
    let extra = (OTHER_PROJECT.to_string(), true, false);
    scene.fake.world().projects.push(extra);

    later(SESSION_CAP - Duration::from_secs(30)).await;
    scene.read(&gateway, &ids[0]).await.expect("not seen yet");
    later(Duration::from_secs(31)).await;
    // ids[0] was read 31 seconds ago and is still kept.
    scene.read(&gateway, &ids[0]).await.expect("kept");
    for id in [&ids[1], &ids[0]] {
        assert_eq!(scene.read(&gateway, id).await, Err(SourceError::Rejected));
    }
    // Resting: nothing more is asked. Then it is, and refused again.
    let signed_in = scene.fake.count(Route::SignIn);
    assert_eq!(signed_in, 2);
    later(ERROR_COOLDOWN).await;
    assert_eq!(
        scene.read(&gateway, &ids[0]).await,
        Err(SourceError::Rejected)
    );
    assert_eq!(scene.fake.count(Route::SignIn), signed_in + 1);
    // Narrowed again, it works again.
    scene.fake.world().projects.pop();
    later(ERROR_COOLDOWN).await;
    scene.read(&gateway, &ids[0]).await.expect("a value");
}

#[tokio::test]
async fn simultaneous_reads_make_one_sign_in() {
    let Some(scene) = Scene::new("vsm8").await else {
        return;
    };
    let ids = scene.ten_secrets();
    scene
        .connect(&scene.gateway(), &token())
        .await
        .expect("connected");
    let gateway = scene.gateway();
    let all = || futures_util::future::join_all(ids.iter().map(|id| scene.read(&gateway, id)));

    let signed_in = scene.fake.count(Route::SignIn);
    assert!(all().await.iter().all(Result::is_ok));
    assert_eq!(scene.fake.count(Route::SignIn), signed_in + 1);

    // A session refused under all of them: one new sign-in, one more try.
    scene.fake.world().refused_bearers = vec![signed_in + 1];
    later(A_VALUE_LATER).await;
    assert!(all().await.iter().all(Result::is_ok));
    assert_eq!(scene.fake.count(Route::SignIn), signed_in + 2);

    // A sign-in that fails is not tried again by each one that waited.
    scene.instead(Route::SignIn, Reply::Status(429));
    later(SESSION_CAP).await;
    assert!(all()
        .await
        .iter()
        .all(|answer| *answer == Err(SourceError::RateLimited)));
    assert_eq!(scene.fake.count(Route::SignIn), signed_in + 3);
}

#[tokio::test]
async fn a_session_refused_twice_refuses_the_source() {
    let Some(scene) = Scene::new("vsm9").await else {
        return;
    };
    let gateway = scene.gateway();
    let ids = scene.ten_secrets();
    scene.connect(&gateway, &token()).await.expect("connected");
    scene.read(&gateway, &ids[0]).await.expect("a value");

    scene.instead(Route::Read, Reply::Status(401));
    // The second is a value kept until now: dropped with the source.
    for id in [&ids[1], &ids[0]] {
        assert_eq!(scene.read(&gateway, id).await, Err(SourceError::Rejected));
    }
    assert_eq!(scene.fake.count(Route::Read), 3, "one try and one more");
    assert_eq!(scene.fake.count(Route::SignIn), 2);
}

#[tokio::test]
async fn a_missing_secret_is_the_keys_problem_alone() {
    let Some(scene) = Scene::new("vsm10").await else {
        return;
    };
    let gateway = scene.gateway();
    let ids = scene.ten_secrets();
    scene.connect(&gateway, &token()).await.expect("connected");
    // Deleted, and moved to another project the token can still read.
    scene.fake.world().secrets.remove(&ids[0]);
    let moved = ("moved".to_string(), vec![OTHER_PROJECT.to_string()], false);
    scene.fake.world().secrets.insert(ids[1].clone(), moved);
    for _ in 0..2 {
        for id in &ids[..2] {
            assert_eq!(scene.read(&gateway, id).await, Err(SourceError::NotFound));
        }
    }
    assert_eq!(scene.fake.count(Route::Read), 2, "remembered");
    scene.read(&gateway, SECRET).await.expect("a value");

    // The Agent Access form names nothing here, and asks nothing.
    let asked = scene.fake.world().seen.len();
    let old = crate::bitwarden::parse_ref(&format!("bw://{SECRET}/password")).expect("parses");
    assert_eq!(
        gateway.resolve(&scene.vault, &old).await,
        Err(SourceError::NotFound)
    );
    assert_eq!(scene.fake.world().seen.len(), asked);
}

/// One secret that does not open leaves the others reading, past the time a
/// kept value would have hidden a rest of the whole source.
#[tokio::test]
async fn a_secret_that_does_not_open_is_that_keys_problem_alone() {
    let Some(scene) = Scene::new("vsm12").await else {
        return;
    };
    let gateway = scene.gateway();
    let ids = scene.ten_secrets();
    scene.connect(&gateway, &token()).await.expect("connected");
    for ((value, reason), id) in unreadable_values().into_iter().zip(&ids) {
        scene.fake.world().as_is.insert(id.clone(), value);
        scene.read(&gateway, SECRET).await.expect("a value");
        later(A_VALUE_LATER).await;
        let asked = scene.fake.count(Route::Read);
        for _ in 0..2 {
            assert_eq!(
                scene.read(&gateway, id).await,
                Err(SourceError::NotFound),
                "{reason}"
            );
        }
        // Nothing is kept of the healthy one: Bitwarden is asked, and answers.
        assert!(scene.read(&gateway, SECRET).await.expect(reason) == VALUE);
        assert_eq!(scene.fake.count(Route::Read), asked + 2, "{reason}");
        assert_eq!(gateway.status(&scene.vault).await, SourceStatus::CONNECTED);
    }
    // Mended, it reads again once the failure is forgotten.
    scene.fake.world().as_is.clear();
    later(A_VALUE_LATER).await;
    scene.read(&gateway, &ids[0]).await.expect("a value");
}

/// A read already out when the source is refused gives nothing, even when
/// its own answer is a good one.
#[tokio::test]
async fn a_read_that_ends_after_a_refusal_gives_nothing() {
    let Some(scene) = Scene::new("vsm13").await else {
        return;
    };
    let gateway = scene.gateway();
    let ids = scene.ten_secrets();
    scene.connect(&gateway, &token()).await.expect("connected");
    let go = Arc::new(Notify::new());
    scene.fake.world().held = Some((ids[0].clone(), Arc::clone(&go)));
    let (late, ()) = tokio::join!(scene.read(&gateway, &ids[0]), async {
        while scene.fake.count(Route::Read) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        scene.instead(Route::Read, Reply::Status(403));
        assert_eq!(
            scene.read(&gateway, &ids[1]).await,
            Err(SourceError::Rejected)
        );
        go.notify_one();
    });
    assert_eq!(late, Err(SourceError::Rejected));
}

/// A token whose key half is not its own is refused, and nothing is stored.
#[tokio::test]
async fn a_token_with_another_key_half_is_refused_at_connect() {
    let Some(scene) = Scene::new("vsm14").await else {
        return;
    };
    let gateway = scene.gateway();
    let good = token();
    let (left, _) = good.split_once(':').expect("two halves");
    let mangled = format!("{left}:{}", "A".repeat(22));
    assert_eq!(
        scene.connect(&gateway, &mangled).await,
        Err(SourceError::Rejected)
    );
    assert_eq!(
        gateway.status(&scene.vault).await,
        SourceStatus::with_problem(Problem::NotConnected)
    );
}

#[tokio::test]
async fn an_outage_leaves_a_kept_value_its_minute_and_no_more() {
    let Some(scene) = Scene::new("vsm11").await else {
        return;
    };
    let gateway = scene.gateway();
    let ids = scene.ten_secrets();
    scene.connect(&gateway, &token()).await.expect("connected");
    scene.read(&gateway, SECRET).await.expect("a value");
    scene.instead(Route::Read, Reply::Status(503));
    assert_eq!(
        scene.read(&gateway, &ids[0]).await,
        Err(SourceError::Unavailable)
    );
    scene.read(&gateway, SECRET).await.expect("kept");
    later(A_VALUE_LATER).await;
    assert_eq!(
        scene.read(&gateway, SECRET).await,
        Err(SourceError::Unavailable)
    );
}
