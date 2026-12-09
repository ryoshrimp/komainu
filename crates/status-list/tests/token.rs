use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use komainu_cose::cbor::Value;
use komainu_cose::{CoseSign1, Label, label};
use komainu_jose::jws::{self, VerifyOptions};
use komainu_jose::{Algorithm, CertificateChain, Kid, Secret, SigningKey};
use komainu_status_list::{
    Bits, BoxFuture, KeySigner, SignerError, Status, StatusList, StatusListSigner, TokenClaims,
    TokenError, TokenFormat, build_cwt, build_jwt,
};
use time::OffsetDateTime;

const ES: &str = include_str!("fixtures/es256.pem");
const ES_B: &str = include_str!("fixtures/es256b.pem");
const RSA: &str = include_str!("fixtures/rsa2048.pem");
const LEAF_PEM: &str = include_str!("fixtures/x5c/es256.crt.pem");
const CA_PEM: &str = include_str!("fixtures/x5c/ca.crt.pem");
const ES_B_CRT: &str = include_str!("fixtures/x5c/es256b.crt.pem");

const URI: &str = "https://issuer.example/status-lists/3q2-7w";
const AGG: &str = "https://issuer.example/status-lists";

fn key(pem: &str) -> SigningKey {
    SigningKey::from_pkcs8_pem(&Secret::new(pem.to_owned())).unwrap()
}

fn list() -> StatusList {
    let mut list = StatusList::new(Bits::new(2).unwrap(), 100).unwrap();
    list.set(7, Status::INVALID).unwrap();
    list.set(42, Status::new(3)).unwrap();
    list
}

fn at(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap()
}

fn claims<'a>(list: &'a StatusList, agg: Option<&'a str>) -> TokenClaims<'a> {
    TokenClaims {
        uri: URI,
        issued_at: at(1_765_000_000),
        expires_at: at(1_765_086_400),
        ttl: Duration::from_millis(300_900),
        list,
        aggregation_uri: agg,
    }
}

fn json_part(token: &str, i: usize) -> serde_json::Value {
    let part = token.split('.').nth(i).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

fn lookup(map: &[(Value, Value)], k: i64) -> &Value {
    &map.iter()
        .find(|(key, _)| *key == Value::from(k))
        .unwrap()
        .1
}

#[tokio::test]
async fn jwt_verifies_for_es256_and_rs256() {
    let list = list();
    for pem in [ES, RSA] {
        let key = key(pem);
        let signer = KeySigner::new(key.clone());
        let token = build_jwt(&claims(&list, Some(AGG)), &signer).await.unwrap();
        let options = VerifyOptions::new().require_typ("statuslist+jwt");
        let verified = jws::verify(&token, &[key.verifying_key()], &options).unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&verified.payload).unwrap();
        assert_eq!(payload["sub"], URI);
        assert_eq!(payload["iat"], 1_765_000_000);
        assert_eq!(payload["exp"], 1_765_086_400);
        assert_eq!(payload["ttl"], 300);
        let sl = &payload["status_list"];
        assert_eq!(sl["bits"], 2);
        assert_eq!(sl["aggregation_uri"], AGG);
        let back = StatusList::from_lst(Bits::new(2).unwrap(), sl["lst"].as_str().unwrap());
        assert_eq!(back.unwrap(), list);
    }
}

#[tokio::test]
async fn jwt_without_aggregation_uri_and_headers() {
    let list = list();
    let token = build_jwt(&claims(&list, None), &KeySigner::new(key(ES)))
        .await
        .unwrap();
    assert!(
        json_part(&token, 1)["status_list"]
            .get("aggregation_uri")
            .is_none()
    );
    let header = json_part(&token, 0);
    assert_eq!(header["typ"], "statuslist+jwt");
    assert_eq!(header["alg"], "ES256");
    assert!(header.get("kid").is_none() && header.get("x5c").is_none());
}

#[tokio::test]
async fn jwt_has_kid_and_x5c() {
    let list = list();
    let chain = CertificateChain::from_pem(&format!("{LEAF_PEM}{CA_PEM}")).unwrap();
    let key = key(ES).with_kid(Kid::try_new("k1".to_owned()).unwrap());
    let signer = KeySigner::new(key).with_x5c(chain.clone()).unwrap();
    let token = build_jwt(&claims(&list, None), &signer).await.unwrap();
    let header = json_part(&token, 0);
    assert_eq!(header["kid"], "k1");
    let x5c: Vec<Vec<u8>> = header["x5c"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| STANDARD.decode(c.as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(x5c, chain.certificates());
}

#[tokio::test]
async fn cwt_verifies_and_has_claims() {
    let list = list();
    let key = key(ES);
    let chain = CertificateChain::from_pem(LEAF_PEM).unwrap();
    let key_with_kid = key.clone().with_kid(Kid::try_new("k1".to_owned()).unwrap());
    let chain_certs = chain.certificates().to_vec();
    let signer = KeySigner::new(key_with_kid).with_x5c(chain).unwrap();
    let bytes = build_cwt(&claims(&list, Some(AGG)), &signer).await.unwrap();

    // Tag 18.
    let Value::Tag(18, _) = Value::from_slice(&bytes).unwrap() else {
        panic!("not tagged with 18");
    };
    let sign1 = CoseSign1::from_slice(&bytes).unwrap();
    sign1.verify(&key.verifying_key(), &[]).unwrap();

    let protected = sign1.protected();
    assert_eq!(
        protected.get(&Label::Int(16)),
        Some(&Value::from("application/statuslist+cwt"))
    );
    assert_eq!(protected.get(&Label::Int(label::CONTENT_TYPE)), None);
    assert_eq!(
        protected.algorithm().unwrap(),
        Some(komainu_cose::Algorithm::Es256)
    );
    assert_eq!(protected.kid(), Some(&b"k1"[..]));
    assert_eq!(
        protected.x5chain().unwrap().unwrap().certificates(),
        chain_certs.as_slice()
    );
    assert!(sign1.unprotected().is_empty());

    let Value::Map(payload) = Value::from_slice(sign1.payload().unwrap()).unwrap() else {
        panic!("payload is not a map");
    };
    assert_eq!(payload.len(), 5);
    assert_eq!(lookup(&payload, 2), &Value::from(URI));
    assert_eq!(lookup(&payload, 6), &Value::from(1_765_000_000i64));
    assert_eq!(lookup(&payload, 4), &Value::from(1_765_086_400i64));
    assert_eq!(lookup(&payload, 65534), &Value::from(300i64));
    let Value::Map(sl) = lookup(&payload, 65533) else {
        panic!("status_list is not a map");
    };
    let get = |k: &str| &sl.iter().find(|(key, _)| *key == Value::from(k)).unwrap().1;
    assert_eq!(get("bits"), &Value::from(2i64));
    assert_eq!(get("aggregation_uri"), &Value::from(AGG));
    let Value::Bytes(lst) = get("lst") else {
        panic!("lst is not a bstr");
    };
    assert_eq!(
        StatusList::from_compressed(Bits::new(2).unwrap(), lst).unwrap(),
        list
    );
}

#[tokio::test]
async fn cwt_without_kid_and_aggregation_uri() {
    let list = list();
    let bytes = build_cwt(&claims(&list, None), &KeySigner::new(key(ES)))
        .await
        .unwrap();
    let sign1 = CoseSign1::from_slice(&bytes).unwrap();
    assert_eq!(sign1.protected().kid(), None);
    assert!(sign1.protected().x5chain().unwrap().is_none());
    let Value::Map(payload) = Value::from_slice(sign1.payload().unwrap()).unwrap() else {
        panic!()
    };
    let Value::Map(sl) = lookup(&payload, 65533) else {
        panic!()
    };
    assert_eq!(sl.len(), 2);
}

#[tokio::test]
async fn cwt_rejects_rs256() {
    let list = list();
    let err = build_cwt(&claims(&list, None), &KeySigner::new(key(RSA)))
        .await
        .unwrap_err();
    assert!(matches!(err, TokenError::UnsupportedAlgorithm), "{err:?}");
    assert_eq!(err.to_string(), "a status list CWT needs ES256");
}

#[tokio::test]
async fn invalid_claims_fail_before_signing() {
    let list = list();
    for alg in [Algorithm::Es256, Algorithm::Rs256] {
        check_invalid_claims(&list, &PanicSigner(alg)).await;
    }
}

/// A signer that must never be asked to sign.
struct PanicSigner(Algorithm);

impl StatusListSigner for PanicSigner {
    fn algorithm(&self) -> Algorithm {
        self.0
    }

    fn sign<'a>(&'a self, _: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        panic!("signed before the claims were checked");
    }
}

async fn check_invalid_claims(list: &StatusList, signer: &PanicSigner) {
    let cases = [
        ("ttl", Duration::ZERO, 1_765_086_400),
        ("ttl", Duration::from_millis(999), 1_765_086_400),
        ("exp", Duration::from_secs(300), 1_765_000_000),
        ("exp", Duration::from_secs(300), 1_764_999_999),
    ];
    for (claim, ttl, exp) in cases {
        let mut c = claims(list, None);
        c.ttl = ttl;
        c.expires_at = at(exp);
        let err = build_jwt(&c, signer).await.unwrap_err();
        assert!(
            matches!(err, TokenError::InvalidClaims(x) if x == claim),
            "{err:?}"
        );
        let err = build_cwt(&c, signer).await.unwrap_err();
        assert!(
            matches!(err, TokenError::InvalidClaims(x) if x == claim),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!("invalid status list token claim: {claim}")
        );
    }
}

#[test]
fn with_x5c_rejects_another_keys_certificate() {
    let other = CertificateChain::from_pem(ES_B_CRT).unwrap();
    let err = KeySigner::new(key(ES)).with_x5c(other).unwrap_err();
    assert!(!err.to_string().is_empty());
    // The right key is accepted, and the other key matches its own certificate.
    let own = CertificateChain::from_pem(LEAF_PEM).unwrap();
    KeySigner::new(key(ES)).with_x5c(own).unwrap();
    let other = CertificateChain::from_pem(ES_B_CRT).unwrap();
    KeySigner::new(key(ES_B)).with_x5c(other).unwrap();
}

#[test]
fn media_types() {
    assert_eq!(TokenFormat::Jwt.media_type(), "application/statuslist+jwt");
    assert_eq!(TokenFormat::Cwt.media_type(), "application/statuslist+cwt");
}

/// Does not sign by itself: `for_token` fetches the signer for each token.
struct Fetching {
    key: SigningKey,
    chain: CertificateChain,
}

impl StatusListSigner for Fetching {
    fn algorithm(&self) -> Algorithm {
        panic!("the fetched signer decides the algorithm")
    }

    fn sign<'a>(&'a self, _: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        panic!("the fetched signer signs")
    }

    fn for_token<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<Option<Box<dyn StatusListSigner>>, SignerError>> {
        Box::pin(async move {
            let signer = KeySigner::new(self.key.clone()).with_x5c(self.chain.clone())?;
            Ok(Some(Box::new(signer) as Box<dyn StatusListSigner>))
        })
    }
}

#[tokio::test]
async fn for_token_signer_supplies_key_and_x5c() {
    let list = list();
    let key = key(ES);
    let chain = CertificateChain::from_pem(&format!("{LEAF_PEM}{CA_PEM}")).unwrap();
    let signer = Fetching {
        key: key.clone(),
        chain: chain.clone(),
    };

    let token = build_jwt(&claims(&list, None), &signer).await.unwrap();
    let header = json_part(&token, 0);
    assert_eq!(header["alg"], "ES256");
    let x5c: Vec<Vec<u8>> = header["x5c"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| STANDARD.decode(c.as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(x5c, chain.certificates());
    let options = VerifyOptions::new().require_typ("statuslist+jwt");
    jws::verify(&token, &[key.verifying_key()], &options).unwrap();

    let cwt = build_cwt(&claims(&list, None), &signer).await.unwrap();
    let sign1 = CoseSign1::from_slice(&cwt).unwrap();
    assert_eq!(
        sign1.protected().x5chain().unwrap().unwrap().certificates(),
        chain.certificates()
    );
}
