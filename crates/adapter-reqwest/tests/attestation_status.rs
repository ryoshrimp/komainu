//! `StatusListAttestationCheck`: fetching, verifying and caching a Status List Token and mapping
//! the result to `AttestationStatusOutcome` (as.md §1.2, §2).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use komainu_adapter_reqwest::StatusListAttestationCheck;
use komainu_application::{
    AttestationStatusCheck, AttestationStatusError, AttestationStatusOutcome, BoxFuture,
    StatusListReference,
};
use komainu_jose::SigningKey;
use komainu_jose::jws::{self, SignOptions};
use komainu_jose::x509::TrustAnchors;
use komainu_jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu_status_list::{Bits, Status, StatusList, StatusListFetchError, StatusListFetcher};
use serde_json::{Value, json};
use time::OffsetDateTime;

const LIST_URI: &str = "https://wallet-provider.example/statuslists/1";
const CLIENT: &str = "wallet-app";
const NOW: i64 = 1_800_000_000;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(NOW).unwrap()
}

/// A fetcher that answers from memory and counts the calls.
#[derive(Default)]
struct MemoryFetcher {
    answer: Mutex<Option<Result<String, StatusListFetchError>>>,
    calls: Mutex<Vec<String>>,
}

impl MemoryFetcher {
    fn answer(&self, token: Result<String, StatusListFetchError>) {
        *self.answer.lock().unwrap() = Some(token);
    }

    fn calls(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl StatusListFetcher for MemoryFetcher {
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<String, StatusListFetchError>> {
        self.calls.lock().unwrap().push(uri.to_owned());
        let answer = match self.answer.lock().unwrap().as_ref() {
            Some(Ok(token)) => Ok(token.clone()),
            _ => Err(StatusListFetchError::Timeout),
        };
        Box::pin(async move { answer })
    }
}

/// 8 entries of 2 bits: 0 valid, 1 invalid, 2 suspended, the rest valid.
fn status_list() -> StatusList {
    let mut list = StatusList::new(Bits::Two, 8).unwrap();
    list.set(1, Status::INVALID).unwrap();
    list.set(2, Status::SUSPENDED).unwrap();
    list
}

/// A Status List Token signed through `ca`; `edit` changes the payload.
fn list_token(ca: &TestCa, typ: &str, edit: impl FnOnce(&mut Value)) -> String {
    let key = SigningKey::generate_es256().unwrap();
    let chain = ca.issue(
        &key.verifying_key(),
        &DsOptions {
            basic: true,
            ..DsOptions::default()
        },
        now(),
    );
    let mut claims = json!({
        "sub": LIST_URI,
        "iat": NOW,
        "exp": NOW + 3600,
        "ttl": 600,
        "status_list": {"bits": 2, "lst": status_list().to_lst()},
    });
    edit(&mut claims);
    jws::sign(
        claims.to_string().as_bytes(),
        &key,
        &SignOptions::new().typ(typ).x5c(chain),
    )
    .unwrap()
}

struct Setup {
    check: StatusListAttestationCheck,
    fetcher: Arc<MemoryFetcher>,
    ca: TestCa,
    anchors: TrustAnchors,
}

fn setup(max_cache: u64) -> Setup {
    let fetcher = Arc::new(MemoryFetcher::default());
    let ca = TestCa::iaca(TestCurve::P256, now());
    let anchors = ca.trust_anchors();
    fetcher.answer(Ok(list_token(&ca, "statuslist+jwt", |_| {})));
    Setup {
        check: StatusListAttestationCheck::new(fetcher.clone(), Duration::from_secs(max_cache)),
        fetcher,
        ca,
        anchors,
    }
}

impl Setup {
    async fn at(
        &self,
        idx: u32,
        now: OffsetDateTime,
    ) -> Result<AttestationStatusOutcome, AttestationStatusError> {
        self.check_for(CLIENT, &self.anchors, idx, now).await
    }

    async fn check_for(
        &self,
        client: &str,
        anchors: &TrustAnchors,
        idx: u32,
        now: OffsetDateTime,
    ) -> Result<AttestationStatusOutcome, AttestationStatusError> {
        let reference = StatusListReference::new(idx, LIST_URI).unwrap();
        self.check.check(client, &reference, anchors, now).await
    }
}

fn secs(s: i64) -> OffsetDateTime {
    now() + time::Duration::seconds(s)
}

#[tokio::test]
async fn the_status_decides_the_outcome() {
    let s = setup(300);
    for idx in [0, 7] {
        assert_eq!(
            s.at(idx, now()).await.unwrap(),
            AttestationStatusOutcome::Valid
        );
    }
    for idx in [1, 2] {
        assert_eq!(
            s.at(idx, now()).await.unwrap(),
            AttestationStatusOutcome::NotValid
        );
    }
    assert!(matches!(
        s.at(8, now()).await,
        Err(AttestationStatusError::IndexOutOfRange)
    ));
}

#[tokio::test]
async fn a_list_is_reused_until_max_cache_passes() {
    let s = setup(10);
    s.at(0, now()).await.unwrap();
    s.at(0, now()).await.unwrap();
    assert_eq!(s.fetcher.calls(), 1);
    // The token is fetched again; it is still valid at this time.
    s.at(0, secs(11)).await.unwrap();
    assert_eq!(s.fetcher.calls(), 2);
}

#[tokio::test]
async fn the_ttl_of_the_list_shortens_the_cache() {
    let s = setup(300);
    s.fetcher
        .answer(Ok(list_token(&s.ca, "statuslist+jwt", |c| {
            c["ttl"] = json!(5)
        })));
    s.at(0, now()).await.unwrap();
    s.at(0, secs(6)).await.unwrap();
    assert_eq!(s.fetcher.calls(), 2);
}

#[tokio::test]
async fn the_exp_of_the_list_ends_the_cache_when_there_is_no_ttl() {
    let s = setup(300);
    s.fetcher
        .answer(Ok(list_token(&s.ca, "statuslist+jwt", |c| {
            c["exp"] = json!(NOW + 5);
            c.as_object_mut().unwrap().remove("ttl");
        })));
    s.at(0, now()).await.unwrap();
    s.at(0, now()).await.unwrap();
    assert_eq!(s.fetcher.calls(), 1);
    // Fetched again; the same (now expired) token is rejected.
    assert!(matches!(
        s.at(0, secs(6)).await,
        Err(AttestationStatusError::Unavailable)
    ));
    assert_eq!(s.fetcher.calls(), 2);
}

#[tokio::test]
async fn a_typ_with_the_application_prefix_is_accepted() {
    let s = setup(300);
    s.fetcher
        .answer(Ok(list_token(&s.ca, "application/statuslist+jwt", |_| {})));
    assert_eq!(
        s.at(0, now()).await.unwrap(),
        AttestationStatusOutcome::Valid
    );
}

#[tokio::test]
async fn the_cache_is_kept_per_client() {
    let s = setup(300);
    let ca_b = TestCa::iaca(TestCurve::P256, now());
    let anchors_b = ca_b.trust_anchors();
    // A list that only B's CA signed, for the same uri.
    s.fetcher
        .answer(Ok(list_token(&ca_b, "statuslist+jwt", |_| {})));
    s.check_for("wallet-b", &anchors_b, 0, now()).await.unwrap();
    assert_eq!(s.fetcher.calls(), 1);
    // A must not use the list that B verified.
    assert!(matches!(
        s.at(0, now()).await,
        Err(AttestationStatusError::Unavailable)
    ));
    assert_eq!(s.fetcher.calls(), 2);
}

#[tokio::test]
async fn a_failed_fetch_is_unavailable() {
    let s = setup(300);
    s.fetcher.answer(Err(StatusListFetchError::Timeout));
    assert!(matches!(
        s.at(0, now()).await,
        Err(AttestationStatusError::Unavailable)
    ));
}

#[tokio::test]
async fn a_bad_status_list_token_is_unavailable() {
    let s = setup(300);
    let other_ca = TestCa::iaca(TestCurve::P256, now());
    let bad = [
        list_token(&other_ca, "statuslist+jwt", |_| {}),
        list_token(&s.ca, "statuslist+jwt", |c| {
            c["sub"] = json!("https://wallet-provider.example/statuslists/2")
        }),
        list_token(&s.ca, "other+jwt", |_| {}),
        list_token(&s.ca, "statuslist+jwt", |c| c["exp"] = json!(NOW)),
        list_token(&s.ca, "statuslist+jwt", |c| {
            c.as_object_mut().unwrap().remove("iat");
        }),
        list_token(&s.ca, "statuslist+jwt", |c| c["ttl"] = json!(0)),
        list_token(&s.ca, "statuslist+jwt", |c| {
            c["status_list"]["bits"] = json!(3)
        }),
        list_token(&s.ca, "statuslist+jwt", |c| {
            c["status_list"]["lst"] = json!("!!")
        }),
        "not-a-jwt".to_owned(),
    ];
    for (i, token) in bad.into_iter().enumerate() {
        s.fetcher.answer(Ok(token));
        assert!(
            matches!(
                s.at(0, now()).await,
                Err(AttestationStatusError::Unavailable)
            ),
            "{i}"
        );
    }
}
