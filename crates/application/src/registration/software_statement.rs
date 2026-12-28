//! Verification of a software statement (RFC 7591 §2.3 and §3.1.1; design §5.5).

use komainu_domain::{ClientKeys, IssuerId, TrustedIssuer};
use komainu_jose::jws::{self, VerifyOptions};
use komainu_jose::jwt::{self, numeric_date};
use komainu_jose::{JoseError, JwkSet};
use serde_json::{Map, Value};
use time::OffsetDateTime;

use super::error::RegistrationErrorCode;
use super::metadata::Members;
use crate::assertion::ASSERTION_LEEWAY;
use crate::assertion::jwks::KeyedVerifyError;
use crate::deps::Dependencies;
use crate::port::{StoreError, UnitOfWork};

/// The longest accepted software statement, in bytes.
const MAX_LEN: usize = 16 * 1024;

/// Members the server decides (design §5.3). A claim with one of these names, or with
/// `software_statement`, is refused.
const FORBIDDEN_CLAIMS: [&str; 7] = [
    "client_id",
    "client_secret",
    "registration_access_token",
    "registration_client_uri",
    "client_id_issued_at",
    "client_secret_expires_at",
    "software_statement",
];
/// Claims about the statement itself. They do not override request members.
const STATEMENT_CLAIMS: [&str; 5] = ["iss", "exp", "iat", "nbf", "jti"];
/// Members that may carry `#tag` variants.
const LOCALIZED: [&str; 5] = [
    "client_name",
    "client_uri",
    "logo_uri",
    "tos_uri",
    "policy_uri",
];

/// Why a software statement was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Rejection {
    Invalid,
    /// The issuer is unknown, disabled or not allowed to issue software statements.
    Unapproved,
    /// The issuer's keys could not be provided. The answer is that of `Invalid`.
    KeyFetchFailed,
}

impl Rejection {
    pub(super) fn code(self) -> RegistrationErrorCode {
        match self {
            Self::Invalid | Self::KeyFetchFailed => RegistrationErrorCode::InvalidSoftwareStatement,
            Self::Unapproved => RegistrationErrorCode::UnapprovedSoftwareStatement,
        }
    }

    /// The reason recorded in the audit log.
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::Invalid => "software_statement_invalid",
            Self::Unapproved => "software_statement_unapproved",
            Self::KeyFetchFailed => "software_statement_key_fetch_failed",
        }
    }

    pub(super) fn description(self) -> &'static str {
        match self {
            Self::Invalid | Self::KeyFetchFailed => "software statement is missing or invalid",
            Self::Unapproved => "software statement is not approved",
        }
    }
}

pub(super) enum Error {
    Rejected(Rejection),
    Store(StoreError),
}

impl From<Rejection> for Error {
    fn from(rejection: Rejection) -> Self {
        Self::Rejected(rejection)
    }
}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// A verified software statement.
pub(super) struct Verified {
    /// The statement as received.
    pub token: String,
    pub issuer: IssuerId,
    /// The `alg` of the statement's JWS header.
    pub alg: komainu_jose::Algorithm,
}

/// A software statement verified with the keys of the issuer's `jwks_uri`.
pub(super) struct Fetched {
    issuer: IssuerId,
    /// The keys it was verified with.
    keys: ClientKeys,
    result: Result<jws::Verified, Rejection>,
}

/// The issuer and keys to fetch for the software statement in `members`: only when its issuer is
/// active, may issue software statements and has a `jwks_uri`. Otherwise `None`, and [`apply`]
/// decides what is wrong.
pub(super) async fn remote_keys(
    uow: &mut dyn UnitOfWork,
    members: &Members,
) -> Result<Option<(IssuerId, ClientKeys)>, StoreError> {
    let Some(Value::String(token)) = members.get("software_statement") else {
        return Ok(None);
    };
    match find_issuer(uow, token).await {
        Ok(record) if matches!(record.keys(), ClientKeys::JwksUri(_)) => {
            Ok(Some((record.id().clone(), record.keys().clone())))
        }
        Ok(_) | Err(Error::Rejected(_)) => Ok(None),
        Err(Error::Store(e)) => Err(e),
    }
}

/// Fetches the keys and verifies the signature of the software statement. Call it with no unit of
/// work open.
pub(super) async fn fetch_and_verify(
    deps: &Dependencies,
    members: &Members,
    issuer: IssuerId,
    keys: ClientKeys,
) -> Fetched {
    let result = match members.get("software_statement") {
        Some(Value::String(token)) => {
            verify_signature(deps, &keys, token)
                .await
                .map_err(|e| match e {
                    KeyedVerifyError::Keys(_) => Rejection::KeyFetchFailed,
                    KeyedVerifyError::Verify(_) => Rejection::Invalid,
                })
        }
        _ => Err(Rejection::Invalid),
    };
    Fetched {
        issuer,
        keys,
        result,
    }
}

/// Applies the software statement in `members`, if any. Returns the members with the claims
/// applied, and the statement. Without one, fails if `require_software_statement` is set.
pub(super) async fn apply(
    deps: &Dependencies,
    uow: &mut dyn UnitOfWork,
    members: &Members,
    now: OffsetDateTime,
    fetched: Option<&Fetched>,
) -> Result<(Members, Option<Verified>), Error> {
    let Some(value) = members.get("software_statement") else {
        if deps.config.registration.require_software_statement {
            return Err(Rejection::Invalid.into());
        }
        return Ok((members.clone(), None));
    };
    let Value::String(token) = value else {
        return Err(Rejection::Invalid.into());
    };
    let (issuer, claims, alg) = verify(deps, uow, token, now, fetched).await?;

    let mut merged = members.clone();
    merged.remove("software_statement");
    for base in LOCALIZED {
        let hit =
            |key: &str| key == base || key.strip_prefix(base).is_some_and(|r| r.starts_with('#'));
        if claims.keys().any(|k| hit(k)) {
            merged.retain(|k, _| !hit(k));
        }
    }
    merged.extend(claims);
    Ok((
        merged,
        Some(Verified {
            token: token.clone(),
            issuer,
            alg,
        }),
    ))
}

/// The active issuer named by `token` that may issue software statements.
async fn find_issuer(uow: &mut dyn UnitOfWork, token: &str) -> Result<TrustedIssuer, Error> {
    // Only to find the issuer's keys; nothing is trusted before `jws::verify`.
    let iss = jwt::peek_unverified(token, MAX_LEN)
        .ok()
        .and_then(|c| c.iss)
        .ok_or(Rejection::Invalid)?;
    // An `iss` that is no valid `IssuerId` cannot be a registered issuer (unapproved); a
    // missing `iss` is a malformed statement (invalid).
    let issuer = match IssuerId::try_new(iss) {
        Ok(id) => id,
        Err(_) => return Err(Rejection::Unapproved.into()),
    };
    let record = uow.trusted_issuers().find(&issuer).await?;
    let Some(record) = record.filter(|i| i.is_active() && i.software_statements_allowed()) else {
        return Err(Rejection::Unapproved.into());
    };
    Ok(record)
}

/// Verifies the signature of `token` with `keys`, fetching them for a `jwks_uri`.
async fn verify_signature(
    deps: &Dependencies,
    keys: &ClientKeys,
    token: &str,
) -> Result<jws::Verified, KeyedVerifyError<JoseError>> {
    let options = VerifyOptions::new().max_token_len(MAX_LEN);
    let verify = |keys: &JwkSet| jws::verify(token, keys.keys(), &options);
    deps.jwks
        .verify_with(keys, verify, |e| matches!(e, JoseError::KeyNotFound))
        .await
}

/// Verifies `token`. Returns the issuer, the claims that override request members and the `alg`.
/// A `jwks_uri` is not fetched here: `fetched` must hold the result for the same issuer and keys.
async fn verify(
    deps: &Dependencies,
    uow: &mut dyn UnitOfWork,
    token: &str,
    now: OffsetDateTime,
    fetched: Option<&Fetched>,
) -> Result<(IssuerId, Map<String, Value>, komainu_jose::Algorithm), Error> {
    let invalid = Rejection::Invalid;
    let record = find_issuer(uow, token).await?;
    let issuer = record.id().clone();
    let direct;
    let verified = match record.keys() {
        keys @ ClientKeys::Jwks(_) => {
            direct = verify_signature(deps, keys, token)
                .await
                .map_err(|_| invalid)?;
            &direct
        }
        // The issuer's keys may have changed while they were fetched.
        keys @ ClientKeys::JwksUri(_) => fetched
            .filter(|f| f.issuer == issuer && f.keys == *keys)
            .ok_or(invalid)?
            .result
            .as_ref()
            .map_err(|rejection| *rejection)?,
    };
    // Re-parsing is safe: `peek_unverified` already parsed the same bytes with the strict,
    // duplicate-rejecting parser.
    let Ok(Value::Object(mut claims)) = serde_json::from_slice::<Value>(&verified.payload) else {
        return Err(invalid.into());
    };
    // Tell a software statement from other JWTs of the same issuer (assertions, tokens).
    let typ_ok = verified.header.typ().is_none_or(|typ| {
        typ.eq_ignore_ascii_case("JWT") || typ.eq_ignore_ascii_case("software-statement+jwt")
    });
    let has_software_id = claims
        .get("software_id")
        .and_then(Value::as_str)
        .is_some_and(|id| !id.is_empty());
    if !typ_ok || !has_software_id || claims.contains_key("sub") || claims.contains_key("aud") {
        return Err(invalid.into());
    }

    let now_s = now.unix_timestamp();
    let leeway = ASSERTION_LEEWAY.whole_seconds();
    let time = |name: &str| -> Result<Option<i64>, Rejection> {
        match claims.get(name) {
            None => Ok(None),
            Some(v) => numeric_date(v)
                .map(|at| Some(at.unix_timestamp()))
                .ok_or(invalid),
        }
    };
    if time("exp")?.is_some_and(|exp| now_s >= exp)
        || time("iat")?.is_some_and(|iat| iat > now_s.saturating_add(leeway))
        || time("nbf")?.is_some_and(|nbf| nbf > now_s.saturating_add(leeway))
    {
        return Err(invalid.into());
    }
    if FORBIDDEN_CLAIMS
        .iter()
        .any(|name| claims.contains_key(*name))
    {
        return Err(invalid.into());
    }
    claims.retain(|name, _| !STATEMENT_CLAIMS.contains(&name.as_str()));
    Ok((issuer, claims, verified.header.algorithm()))
}
