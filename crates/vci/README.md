# komainu-vci

Credential Issuer support for komainu: the Credential Issuer metadata of [OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) §12.2, with the Credential configurations for `dc+sd-jwt` and `mso_mdoc`, their claims and display. `CredentialIssuerMetadata` is built with a builder that checks everything and serializes to the JSON document (served at `/.well-known/openid-credential-issuer`, plus the path of the issuer identifier). The crate also has the Nonce Endpoint (§7), the verification of key proofs (`jwt` and `attestation`, Appendix F) and Key Attestations (Appendix D), the Credential Endpoint (§8), the Deferred Credential Endpoint (§9), the Notification Endpoint (§11) and the Credential Offer (§4).

```rust
use komainu_vci::{
    ClaimDescription, ClaimPathElement, CredentialConfiguration, CredentialIssuerMetadata,
    CredentialSigningAlg, IssuerDisplay,
};

fn main() -> Result<(), komainu_vci::MetadataError> {
    let metadata = CredentialIssuerMetadata::builder("https://issuer.example")
        .authorization_server("https://auth.example")
        .display(IssuerDisplay::new("Example Issuer").locale("en-US"))
        .credential_configuration(
            "identity_sd_jwt",
            CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity")
                .scope("identity")
                .credential_signing_algs([CredentialSigningAlg::jose("ES256")])
                .key_binding(["ES256"])
                .claim(ClaimDescription::new([ClaimPathElement::name("given_name")]).mandatory(true)),
        )
        .build()?;

    assert_eq!(metadata.well_known_path(), "/.well-known/openid-credential-issuer");
    Ok(())
}
```

This crate does not use an HTTP framework and does not depend on `komainu-resource-server`. The axum routers that serve the metadata, the Nonce Endpoint, the Credential Endpoint, the Credential Offer and the Status List are in `komainu-vc-http`; with another framework, call `CredentialEndpoint::credential`, `deferred_credential` and `notification` with the request body and an `AccessToken`, and write the `EndpointResponse` out as the answer.

With the feature `status-list` (which enables `credential-endpoint` and depends on `komainu-status-list`), `CredentialEndpointBuilder::status_list` takes a `StatusListManager`. Every Credential of an issuance, each one of a batch, then gets its own Token Status List entry, and its `status.status_list` (`idx` and `uri`) is written into the Credential.

This crate is separate from the authorization server crates and depends only on `komainu-jose` among the komainu crates: the Credential Issuer and the authorization server can be in different processes. Call `authorization_server` for every authorization server that issues access tokens for the issuer. It must be called whenever the issuer of the authorization server differs from the `credential_issuer`. When you never call it, `authorization_servers` is left out of the metadata, and a wallet treats the identifier of the Credential Issuer as the issuer of the authorization server.

## Nonce Endpoint and key proofs

A configuration with `key_binding` makes the wallet send a key proof that holds a `c_nonce`, so the metadata then publishes a `nonce_endpoint`. Serve the Nonce Endpoint as well as the metadata (`NonceIssuer::issue` makes the `c_nonce`): without it nothing answers at `nonce_endpoint`, and no wallet can get a `c_nonce`. `ProofVerifier` checks a proof against the metadata and the same `NonceIssuer`, and gives back the key to put in the credential (`cnf`).

```rust
use komainu_jose::{SigningKey, jws::{self, SignOptions}};
use komainu_vci::{
    CredentialConfiguration, CredentialIssuerMetadata, NonceIssuer, NonceKey, ProofContext,
    ProofVerifier,
};
use time::OffsetDateTime;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let metadata = CredentialIssuerMetadata::builder("https://issuer.example")
        .credential_configuration(
            "identity_sd_jwt",
            CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity")
                .key_binding(["ES256"]),
        )
        .build()?;
    let nonces = NonceIssuer::new(NonceKey::generate()?);
    let verifier = ProofVerifier::new(&metadata, nonces.clone());

    // What a wallet does: take a `c_nonce` and sign a proof that holds it.
    let now = OffsetDateTime::now_utc();
    let wallet_key = SigningKey::generate_es256()?;
    let claims = serde_json::json!({
        "aud": "https://issuer.example",
        "iat": now.unix_timestamp(),
        "nonce": nonces.issue(now)?,
    });
    let proof = jws::sign(
        &serde_json::to_vec(&claims)?,
        &wallet_key,
        &SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk(),
    )?;

    // What the Credential Endpoint does with it.
    let verified = verifier.verify("identity_sd_jwt", &proof, &ProofContext::anonymous(), now)?;
    assert_eq!(
        verified.key().jwk_thumbprint(),
        wallet_key.verifying_key().jwk_thumbprint()
    );
    Ok(())
}
```

When you run more than one instance, make the `NonceKey` from the same secret with `NonceKey::from_bytes` in each of them: with `generate()` an instance rejects the nonces that another one issued.

On failure, `ProofError::error_code()` is the `error` of the response. A `c_nonce` can be used again until it expires (`NonceIssuer::ttl`).

An identifier with the `http` scheme is accepted only for a loopback host (`localhost`, `127.0.0.1`, `[::1]`), for development.

## Credential Endpoint

With the feature `credential-endpoint`, `CredentialEndpoint` answers `POST {credential_issuer}/credential` (§8) and issues SD-JWT VCs. It is built from the metadata, the `NonceIssuer`, a `CredentialSigner` (`KeySigner` signs with a key in memory) and your `CredentialDataSource`, which returns the claims of a Credential for a verified access token (`AccessToken`, with its `scope` and `authorization_details`). `credential` takes the request body and the `AccessToken`, which your HTTP layer builds after it has checked the token, and returns an `EndpointResponse`. With axum, `komainu_vc_http::credential_router` does that behind a `BearerLayer` of `komainu-resource-server`.

```rust
# #[cfg(feature = "credential-endpoint")]
# mod demo {
use std::sync::Arc;

use komainu_vci::{
    AccessToken, BoxFuture, CredentialConfiguration, CredentialData, CredentialDataError,
    CredentialDataRequest, CredentialDataSource, CredentialEndpoint, CredentialIssuance,
    CredentialIssuerMetadata, EndpointRequest, EndpointResponse, KeySigner, NonceIssuer, NonceKey,
    SigningKey,
};

// Your claims: look the subject up in your own store.
struct Claims;

impl CredentialDataSource for Claims {
    fn credential_data<'a>(
        &'a self,
        request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move {
            let _subject = request.token.subject.as_deref();
            let claims = serde_json::json!({ "given_name": "Alice" });
            let claims = claims.as_object().cloned().unwrap_or_default();
            Ok(CredentialData::new(claims).disclosable("/given_name").into())
        })
    }
}

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let metadata = CredentialIssuerMetadata::builder("https://issuer.example")
        .credential_configuration(
            "identity_sd_jwt",
            CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity")
                .scope("identity")
                .key_binding(["ES256"]),
        )
        .build()?;
    let nonces = NonceIssuer::new(NonceKey::generate()?);
    let signer = Arc::new(KeySigner::new(SigningKey::generate_es256()?));
    let endpoint = CredentialEndpoint::builder(&metadata, nonces, signer, Arc::new(Claims))
        .build()?;
    assert_eq!(endpoint.paths().credential, "/credential");

    // Your HTTP layer checks the access token, then hands over the body and what it learned.
    let token = AccessToken::new("wallet").with_scopes(["identity"]);
    let request = EndpointRequest {
        content_type: Some("application/json"),
        body: Some(b"{}"),
    };
    let response = endpoint.credential(&token, request).await;
    assert!(matches!(response, EndpointResponse::BadRequest { .. }));
    Ok(())
}
# }
# #[cfg(feature = "credential-endpoint")]
# #[tokio::main]
# async fn main() {
#     demo::run().await.unwrap();
# }
# #[cfg(not(feature = "credential-endpoint"))]
# fn main() {}
```

Supported: issuance of `dc+sd-jwt` and (feature `mso-mdoc`, below) `mso_mdoc` with the `jwt` key proof (with an optional Key Attestation in its `key_attestation` header) and the `attestation` proof type (see Key Attestation below), one Credential or a batch up to the `batch_size` of the metadata, immediately or deferred (see below), and notifications. By default `CredentialEndpointBuilder::issuance_time` moves the times of each Credential (`iat`, `nbf`, `exp`, and the validity of an mdoc) back by its own random amount of up to 24 hours, so that the Credentials of a batch cannot be linked by their times (OpenID4VCI 1.0 §15.4.1); `IssuanceTime::Rounded` rounds them down and `IssuanceTime::Exact` keeps the time of the request. Encryption of the request and the response (§10) is supported; `zip` (`DEF`) is accepted in the request only when `RequestEncryption::zip_values` is set, and used for the response only when `ResponseEncryption::zip_values` is set, each on its own. Not supported: the other proof types (`di_vp`). A configuration is allowed by the `scope` of the access token or by an `openid_credential` element of its `authorization_details` (the authorization server needs `KomainuBuilder::credential_datasets` for the latter).

## Key Attestation

`CredentialConfiguration::key_attestations(KeyAttestationRequirement::Optional)` or `Required(KeyAttestationsRequired::new()...)` (OpenID4VCI 1.0 Appendix D) lets a wallet send a Key Attestation signed by its key storage provider: in the `key_attestation` header of a `jwt` proof, or as a proof of type `attestation`. The metadata then publishes the `attestation` proof type, and `key_attestations_required` when it is `Required` (with `key_storage` and `user_authentication` values the attestation must hold). Give the trust anchors of the key storage providers to `CredentialEndpointBuilder::key_attestation_trust` (and `ProofVerifier::key_attestation_trust`, which `verify_attestation` also uses); `build()` fails without them. The endpoint then issues one Credential for each attested key, up to the `batch_size`, and your `CredentialDataSource` reads the verified attestation from `CredentialDataRequest::proofs` (`VerifiedProof::key_attestation`). With the feature `status-list`, `CredentialEndpointBuilder::key_attestation_status` (an `Arc<StatusListChecker>`) checks the `status` of an attestation against a Token Status List.

## Deferred Credential Endpoint and Notification Endpoint

When your `CredentialDataSource` cannot give the claims yet (a review, an answer from another system), return `CredentialIssuance::Pending(Pending::new(interval))` instead of `CredentialData`. The Credential Endpoint then answers `202` with a `transaction_id` and the `interval`, and the wallet asks `POST {credential_issuer}/deferred_credential` until your data source returns the claims (it is called again for each request, with `deferred` set and the `reference` that you put in the `Pending`). A `transaction_id` is used once, and only by the same `client_id` and `sub`.

Declare the endpoints in the metadata (`deferred_credential_endpoint()` and `notification_endpoint()`) and give the builder an `IssuanceStore`, which keeps the transactions and the notification records (`InMemoryIssuanceStore` for tests and one process; `PostgresIssuanceStore` of `komainu-vc-postgres` for Postgres, which you migrate with `migrate()` and clean with `delete_expired`). With Notification, a successful response carries a `notification_id`, and a wallet reports `credential_accepted`, `credential_failure` or `credential_deleted` at `POST {credential_issuer}/notification`: your `NotificationHandler` gets the event. A notification is not signed, so decide yourself whether it should revoke a Credential. `build()` fails when the declaration and the builder disagree (for example an `issuance_store` without any of the two endpoints).

```rust
# #[cfg(feature = "credential-endpoint")]
# mod demo {
use std::sync::Arc;

use komainu_vci::{
    BoxFuture, CredentialConfiguration, CredentialData, CredentialDataError,
    CredentialDataRequest, CredentialDataSource, CredentialEndpoint, CredentialIssuance,
    CredentialIssuerMetadata, InMemoryIssuanceStore, KeySigner, Notification, NotificationError,
    NotificationHandler, NonceIssuer, NonceKey, Pending, SigningKey,
};
use std::time::Duration;

struct Claims;

impl CredentialDataSource for Claims {
    fn credential_data<'a>(
        &'a self,
        request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move {
            // The first request is Pending; the Deferred request (`deferred`) gets the claims.
            // Replace this with a look-up in your own store, keyed by `reference`.
            if !request.deferred {
                return Ok(Pending::new(Duration::from_secs(5)).reference("case-1").into());
            }
            let claims = serde_json::json!({ "given_name": "Alice" });
            let claims = claims.as_object().cloned().unwrap_or_default();
            Ok(CredentialData::new(claims).disclosable("/given_name").into())
        })
    }
}

struct Notifications;

impl NotificationHandler for Notifications {
    fn notify<'a>(
        &'a self,
        _notification: &'a Notification,
    ) -> BoxFuture<'a, Result<(), NotificationError>> {
        // Record `notification.event`, and revoke the Credential if you want to.
        Box::pin(async { Ok(()) })
    }
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let metadata = CredentialIssuerMetadata::builder("https://issuer.example")
        .deferred_credential_endpoint()
        .notification_endpoint()
        .credential_configuration(
            "identity_sd_jwt",
            CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity")
                .scope("identity")
                .key_binding(["ES256"]),
        )
        .build()?;
    let nonces = NonceIssuer::new(NonceKey::generate()?);
    let signer = Arc::new(KeySigner::new(SigningKey::generate_es256()?));
    let _endpoint = CredentialEndpoint::builder(&metadata, nonces, signer, Arc::new(Claims))
        .issuance_store(Arc::new(InMemoryIssuanceStore::new()))
        .notification_handler(Arc::new(Notifications))
        .build()?;
    Ok(())
}
# }
# fn main() {
#     #[cfg(feature = "credential-endpoint")]
#     demo::run().unwrap();
# }
```

## mdoc (`mso_mdoc`)

With the feature `mso-mdoc` (it enables `credential-endpoint`; `komainu-mdoc` is re-exported as `komainu_vci::mdoc`), the endpoint issues `mso_mdoc` Credentials (Appendix A.2): an `IssuerSigned` of ISO/IEC 18013-5, CBOR encoded and then base64url encoded. Give the builder an `MdocSigner` (`CredentialEndpointBuilder::mdoc_signer`; `begin()` fixes a Document Signer certificate chain and its ES256 key for one Credential) and return the elements of each name space from your `CredentialDataSource` with `CredentialData::mdoc()` and `mdoc_namespace(name_space, elements)`. The configuration needs `key_binding` with ES256 proofs and a signing algorithm of -7 or -9. The proof key becomes the `deviceKey` of the Mobile Security Object, and `validFrom` and `validUntil` come from `CredentialData::not_before` and `expires_at` (default `mdoc_validity`, 365 days, never beyond the certificate's `notAfter`). With the feature `status-list`, the MSO also gets a `status`. A `Pending` answer, the Deferred Credential Endpoint and the `notification_id` work as for `dc+sd-jwt`; the deferred `deviceKey` is the proof key kept in the `IssuanceStore`. The checklist is [docs/security/iso18013-5.md](https://github.com/ryoshrimp/komainu/blob/main/docs/security/iso18013-5.md).

## Credential Offer

A Credential Offer (§4) tells a wallet what to ask for and how: the Credential configurations, and the grants (`pre-authorized_code` with an optional `tx_code`, or `authorization_code` with an `issuer_state`). `CredentialOffer::builder` checks it, `check_against(&metadata)` compares it with your metadata, and `by_value_uri()` gives the `openid-credential-offer://` URI to show as a link or a QR code (`OfferUri::with_base` changes the scheme). The types need no feature. The code itself comes from the authorization server (`Komainu::pre_authorization().issue(..)` of `komainu`), which also gives the `tx_code` to send to the user over another channel.

With the feature `credential-offer`, `CredentialOfferEndpoint` hands the offer out by reference: `publish(&offer, expires_at)` saves it in a `CredentialOfferStore` under a random id and returns the `credential_offer_uri` URI, and `offer_json(id)` gives the JSON to serve at `GET {credential_issuer}/credential-offer/{id}` (`komainu_vc_http::credential_offer_router` serves it with axum). `InMemoryCredentialOfferStore` is lost on restart and is not shared between instances, so when you run more than one, use `PostgresCredentialOfferStore` of `komainu-vc-postgres` (feature `vci`), which you migrate with `migrate()` and clean with `delete_expired`, or write your own `CredentialOfferStore`. With the feature `qr`, `qr_svg(&uri)` draws a URI as an SVG (`QrError::TooLong` when it does not fit: use the by reference URI). The example `pre_authorized_offer` of `komainu` (feature `vci`) puts it all together.

```rust
# #[cfg(all(feature = "credential-offer", feature = "qr"))]
# mod demo {
use std::sync::Arc;

use komainu_vci::{
    CredentialConfiguration, CredentialIssuerMetadata, CredentialOffer, CredentialOfferEndpoint,
    InMemoryCredentialOfferStore, PreAuthorizedCodeGrant, TxCode, qr_svg,
};
use time::{Duration, OffsetDateTime};

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let metadata = CredentialIssuerMetadata::builder("https://issuer.example")
        .credential_configuration(
            "identity_sd_jwt",
            CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity"),
        )
        .build()?;

    // `code` comes from the authorization server, with the `tx_code` you send to the user.
    let offer = CredentialOffer::builder("https://issuer.example")
        .credential_configuration_id("identity_sd_jwt")
        .pre_authorized_code(PreAuthorizedCodeGrant::new("code").tx_code(TxCode::numeric(6)))
        .build()?;
    offer.check_against(&metadata)?;

    // By reference: keep the offer until the code expires, and show a QR code of the short URI.
    let endpoint = CredentialOfferEndpoint::new(&metadata, Arc::new(InMemoryCredentialOfferStore::new()));
    let uri = endpoint
        .publish(&offer, OffsetDateTime::now_utc() + Duration::minutes(5))
        .await?;
    let _svg = qr_svg(&uri)?;
    let _json = endpoint.offer_json("unknown").await?;
    Ok(())
}
# }
# #[cfg(all(feature = "credential-offer", feature = "qr"))]
# #[tokio::main]
# async fn main() {
#     demo::run().await.unwrap();
# }
# #[cfg(not(all(feature = "credential-offer", feature = "qr")))]
# fn main() {}
```

## JWT VC Issuer Metadata

`JwtVcIssuerMetadata` is the JWT VC Issuer Metadata of [draft-ietf-oauth-sd-jwt-vc-28](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28) §4. A Verifier of an SD-JWT VC fetches it from `/.well-known/jwt-vc-issuer` to find the keys of the issuer. Give it either a `jwks_uri` or the JWK Set itself, never both. The issuer must be an `https` URL (loopback `http` is not accepted, unlike `credential_issuer`), and `jwks_uri` must be `https` without a fragment or userinfo.

```rust
use komainu_vci::{JwtVcIssuerMetadata, Url};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let metadata = JwtVcIssuerMetadata::with_jwks_uri(
        "https://issuer.example/tenant",
        Url::parse("https://issuer.example/jwks")?,
    )?;
    assert_eq!(metadata.well_known_path(), "/.well-known/jwt-vc-issuer/tenant");
    Ok(())
}
```

Set the `iss` claim of the VC to the same string with `issuer(..)`, and sign with a key that has a `kid`: this crate does not check that they match.

This crate is part of [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0 authorization server.

See the [repository](https://github.com/ryoshrimp/komainu) for documentation.
