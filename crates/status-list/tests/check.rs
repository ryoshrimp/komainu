//! `StatusListChecker` (docs/design/credential-formats/status-list.md, the section
//! "確認器（Verifier 側）").

use std::sync::{Arc, Mutex};
use std::time::Duration;

use komainu_jose::SigningKey;
use komainu_jose::jws::{self, SignOptions};
use komainu_jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu_status_list::{
    Bits, BoxFuture, CheckError, Status, StatusList, StatusListChecker, StatusListFetchError,
    StatusListFetcher, StatusListRef,
};
use serde_json::{Value, json};
use time::OffsetDateTime;

const URI: &str = "https://issuer.example/statuslists/1";

/// Answers from memory and counts the calls.
#[derive(Default)]
struct MemoryFetcher {
    answer: Mutex<Option<String>>,
    calls: Mutex<usize>,
}

impl MemoryFetcher {
    fn answer(&self, token: String) {
        *self.answer.lock().unwrap() = Some(token);
    }

    fn calls(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

impl StatusListFetcher for MemoryFetcher {
    fn fetch<'a>(&'a self, _uri: &'a str) -> BoxFuture<'a, Result<String, StatusListFetchError>> {
        *self.calls.lock().unwrap() += 1;
        let answer = self
            .answer
            .lock()
            .unwrap()
            .clone()
            .ok_or(StatusListFetchError::Timeout);
        Box::pin(async move { answer })
    }
}

struct Setup {
    ca: TestCa,
    now: OffsetDateTime,
    fetcher: Arc<MemoryFetcher>,
    checker: StatusListChecker,
}

fn setup(max_cache: u64) -> Setup {
    let now = OffsetDateTime::now_utc();
    let fetcher = Arc::new(MemoryFetcher::default());
    let s = Setup {
        ca: TestCa::iaca(TestCurve::P256, now),
        now,
        checker: StatusListChecker::new(fetcher.clone(), Duration::from_secs(max_cache)),
        fetcher,
    };
    s.fetcher.answer(s.token(&s.ca, "statuslist+jwt", |_| {}));
    s
}

/// 8 entries of 2 bits: 0 valid, 1 invalid, 2 suspended, the rest valid.
fn list() -> StatusList {
    let mut list = StatusList::new(Bits::Two, 8).unwrap();
    list.set(1, Status::INVALID).unwrap();
    list.set(2, Status::SUSPENDED).unwrap();
    list
}

impl Setup {
    fn token(&self, ca: &TestCa, typ: &str, edit: impl FnOnce(&mut Value)) -> String {
        let key = SigningKey::generate_es256().unwrap();
        let chain = ca.issue(
            &key.verifying_key(),
            &DsOptions {
                basic: true,
                ..DsOptions::default()
            },
            self.now,
        );
        let now = self.now.unix_timestamp();
        let mut claims = json!({
            "sub": URI,
            "iat": now,
            "exp": now + 3600,
            "ttl": 600,
            "status_list": {"bits": 2, "lst": list().to_lst()},
        });
        edit(&mut claims);
        jws::sign(
            claims.to_string().as_bytes(),
            &key,
            &SignOptions::new().typ(typ).x5c(chain),
        )
        .unwrap()
    }

    async fn check(&self, scope: &str, idx: u32, at: OffsetDateTime) -> Result<Status, CheckError> {
        let reference = StatusListRef::new(idx, URI).unwrap();
        self.checker
            .check(scope, &reference, &self.ca.trust_anchors(), at)
            .await
    }
}

#[tokio::test]
async fn reads_valid_and_invalid() {
    let s = setup(300);
    assert_eq!(s.check("a", 0, s.now).await.unwrap(), Status::VALID);
    assert_eq!(s.check("a", 1, s.now).await.unwrap(), Status::INVALID);
    assert_eq!(s.check("a", 2, s.now).await.unwrap(), Status::SUSPENDED);
}

#[tokio::test]
async fn caches_until_expiry_and_per_scope() {
    let s = setup(300);
    s.check("a", 0, s.now).await.unwrap();
    s.check("a", 1, s.now).await.unwrap();
    assert_eq!(s.fetcher.calls(), 1);
    // Another scope is fetched and verified on its own.
    s.check("b", 0, s.now).await.unwrap();
    assert_eq!(s.fetcher.calls(), 2);
    // `ttl` is 600 but `max_cache` 300: expired after 300 seconds.
    let later = s.now + time::Duration::seconds(299);
    s.check("a", 0, later).await.unwrap();
    assert_eq!(s.fetcher.calls(), 2);
    let later = s.now + time::Duration::seconds(300);
    s.fetcher.answer(s.token(&s.ca, "statuslist+jwt", |c| {
        c["iat"] = json!(later.unix_timestamp());
    }));
    s.check("a", 0, later).await.unwrap();
    assert_eq!(s.fetcher.calls(), 3);
}

#[tokio::test]
async fn fractional_times_are_accepted() {
    let s = setup(300);
    #[expect(clippy::cast_precision_loss, reason = "a Unix time is small")]
    let now = s.now.unix_timestamp() as f64 + 0.5;
    s.fetcher.answer(s.token(&s.ca, "statuslist+jwt", |c| {
        c["iat"] = json!(now);
        c["exp"] = json!(now + 3600.0);
    }));
    assert_eq!(s.check("a", 0, s.now).await.unwrap(), Status::VALID);
}

#[tokio::test]
async fn a_bad_token_is_rejected() {
    let s = setup(300);
    let other_ca = TestCa::iaca(TestCurve::P256, s.now);
    let now = s.now.unix_timestamp();
    let cases = [
        ("chain", s.token(&other_ca, "statuslist+jwt", |_| {})),
        (
            "sub",
            s.token(&s.ca, "statuslist+jwt", |c| {
                c["sub"] = json!("https://issuer.example/statuslists/2")
            }),
        ),
        (
            "exp",
            s.token(&s.ca, "statuslist+jwt", |c| c["exp"] = json!(now)),
        ),
        ("signature", s.token(&s.ca, "JWT", |_| {})),
        (
            "ttl",
            s.token(&s.ca, "statuslist+jwt", |c| c["ttl"] = json!(0)),
        ),
        (
            "bits",
            s.token(&s.ca, "statuslist+jwt", |c| {
                c["status_list"]["bits"] = json!(3)
            }),
        ),
        ("x5c", "not-a-jws".to_owned()),
    ];
    for (why, token) in cases {
        s.fetcher.answer(token);
        let r = s.check("a", 0, s.now).await;
        assert!(
            matches!(r, Err(CheckError::Token(w)) if w == why),
            "{why}: {r:?}"
        );
    }
    // Nothing was cached from the failures.
    s.fetcher.answer(s.token(&s.ca, "statuslist+jwt", |_| {}));
    assert!(s.check("a", 0, s.now).await.is_ok());
}

#[tokio::test]
async fn failures_to_fetch_and_indexes_out_of_range() {
    let s = setup(300);
    *s.fetcher.answer.lock().unwrap() = None;
    let r = s.check("a", 0, s.now).await;
    assert!(
        matches!(r, Err(CheckError::Fetch(StatusListFetchError::Timeout))),
        "{r:?}"
    );
    s.fetcher.answer(s.token(&s.ca, "statuslist+jwt", |_| {}));
    let r = s.check("a", 8, s.now).await;
    assert!(matches!(r, Err(CheckError::IndexOutOfRange)), "{r:?}");
}

#[test]
fn the_debug_shows_the_cache_size_only() {
    let s = setup(300);
    assert!(format!("{:?}", s.checker).contains("cached: 0"));
}
