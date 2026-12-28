//! `authorization_requests` table.

use komainu_application::{AuthorizationRequestRepository, BoxFuture, StoreError};
use komainu_domain::*;
use sqlx::postgres::PgRow;
use std::str::FromStr;

use crate::codec::{
    authentication_from_db, authentication_to_db, col, details_from_db, details_to_db,
    hash_from_db, hash_to_db, issuer_state_from_db, issuer_state_to_db, jkt_from_db, jkt_to_db,
    resources_from_db, resources_to_db, scope_from_db, scope_to_db, valid,
};
use crate::error::{corrupted, map_sqlx, not_found};
use crate::uow::PgUnitOfWork;

fn requirements_from_db(row: &PgRow) -> Result<AuthenticationRequirements, StoreError> {
    let max_age = col::<Option<i32>>(row, "max_age")?
        .map(|v| {
            u32::try_from(v)
                .ok()
                .and_then(|v| MaxAge::try_new(v).ok())
                .ok_or_else(|| corrupted("authorization_requests.max_age"))
        })
        .transpose()?;
    let acr_values = col::<Vec<String>>(row, "acr_values")?
        .into_iter()
        .map(|v| valid(Acr::try_new(v), "authorization_requests.acr_values"))
        .collect::<Result<_, _>>()?;
    let prompt = col::<Vec<String>>(row, "prompt")?
        .iter()
        .map(|v| valid(v.parse::<Prompt>(), "authorization_requests.prompt"))
        .collect::<Result<_, _>>()?;
    let login_hint = col::<Option<String>>(row, "login_hint")?
        .map(|v| valid(LoginHint::try_new(v), "authorization_requests.login_hint"))
        .transpose()?;
    Ok(AuthenticationRequirements {
        max_age,
        acr_values,
        prompt,
        login_hint,
    })
}

/// `MaxAge` is at most `i32::MAX`, so the conversion cannot fail.
fn max_age_to_db(value: Option<MaxAge>) -> Option<i32> {
    value.and_then(|v| i32::try_from(v.as_seconds()).ok())
}

fn acr_values_to_db(values: &[Acr]) -> Vec<&str> {
    values.iter().map(Acr::as_str).collect()
}

fn prompt_to_db(values: &[Prompt]) -> Vec<&'static str> {
    values.iter().map(Prompt::as_str).collect()
}

fn from_row(row: &PgRow) -> Result<AuthorizationRequest, StoreError> {
    let state = col::<Option<String>>(row, "state")?
        .map(|s| valid(State::try_new(s), "authorization_requests.state"))
        .transpose()?;
    let subject = col::<Option<String>>(row, "subject")?
        .map(|s| valid(Subject::try_new(s), "authorization_requests.subject"))
        .transpose()?;
    Ok(AuthorizationRequest::from_record(
        AuthorizationRequestRecord {
            dpop_jkt: jkt_from_db(col(row, "dpop_jkt")?, "authorization_requests.dpop_jkt")?,
            issuer_state: issuer_state_from_db(
                col(row, "issuer_state")?,
                "authorization_requests.issuer_state",
            )?,
            id: AuthorizationRequestId::new(col(row, "id")?),
            client_id: valid(
                ClientId::try_new(col(row, "client_id")?),
                "authorization_requests.client_id",
            )?,
            redirect_uri: valid(
                RedirectUri::try_new(col(row, "redirect_uri")?),
                "authorization_requests.redirect_uri",
            )?,
            redirect_uri_provided: col(row, "redirect_uri_provided")?,
            scope: scope_from_db(col(row, "scope")?, "authorization_requests.scope")?,
            resources: resources_from_db(
                col(row, "resources")?,
                "authorization_requests.resources",
            )?,
            authorization_details: details_from_db(
                col(row, "authorization_details")?,
                "authorization_requests.authorization_details",
            )?,
            state,
            csrf_token_hash: hash_from_db(
                col(row, "csrf_token_hash")?,
                "authorization_requests.csrf_token_hash",
            )?,
            pkce: PkceChallenge::new(
                valid(
                    CodeChallenge::try_new(col(row, "code_challenge")?),
                    "authorization_requests.code_challenge",
                )?,
                valid(
                    col::<String>(row, "code_challenge_method")?.parse(),
                    "authorization_requests.code_challenge_method",
                )?,
            ),
            status: AuthorizationRequestStatus::from_str(&col::<String>(row, "status")?)
                .map_err(|_| corrupted("authorization_requests.status"))?,
            subject,
            created_at: col(row, "created_at")?,
            updated_at: col(row, "updated_at")?,
            expires_at: col(row, "expires_at")?,
            request_uri_hash: col::<Option<Vec<u8>>>(row, "request_uri_hash")?
                .map(|b| hash_from_db(b, "authorization_requests.request_uri_hash"))
                .transpose()?,
            signed_response: col(row, "signed_response")?,
            authentication_requirements: requirements_from_db(row)?,
            login_completed_at: col(row, "login_completed_at")?,
            authentication: authentication_from_db(row, "authorization_requests")?,
        },
    ))
}

impl AuthorizationRequestRepository for PgUnitOfWork {
    fn find_for_update(
        &mut self,
        id: AuthorizationRequestId,
    ) -> BoxFuture<'_, Result<Option<AuthorizationRequest>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT id, client_id, redirect_uri, redirect_uri_provided, scope, resources, \
                 authorization_details, state, csrf_token_hash, code_challenge, code_challenge_method, \
                 status, subject, created_at, updated_at, expires_at, dpop_jkt, issuer_state, \
                 request_uri_hash, signed_response, max_age, acr_values, prompt, login_hint, \
                 login_completed_at, auth_time, acr, amr \
                 FROM authorization_requests WHERE id = $1 FOR UPDATE",
            )
            .bind(id.as_inner())
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            row.as_ref().map(from_row).transpose()
        })
    }

    fn insert(&mut self, request: &AuthorizationRequest) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = request.to_record();
        Box::pin(async move {
            let requirements = &r.authentication_requirements;
            let (auth_time, acr, amr) = authentication_to_db(r.authentication.as_ref());
            sqlx::query(
                "INSERT INTO authorization_requests (id, client_id, redirect_uri, \
                 redirect_uri_provided, scope, state, csrf_token_hash, code_challenge, \
                 code_challenge_method, status, subject, created_at, updated_at, expires_at, \
                 resources, authorization_details, dpop_jkt, issuer_state, request_uri_hash, signed_response, \
                 max_age, acr_values, prompt, login_hint, login_completed_at, auth_time, acr, amr) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, \
                 $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28)",
            )
            .bind(r.id.as_inner())
            .bind(r.client_id.as_inner())
            .bind(r.redirect_uri.as_str())
            .bind(r.redirect_uri_provided)
            .bind(scope_to_db(&r.scope))
            .bind(r.state.as_ref().map(|s| s.as_inner()))
            .bind(hash_to_db(&r.csrf_token_hash))
            .bind(r.pkce.challenge().as_inner())
            .bind(r.pkce.method().as_str())
            .bind(r.status.as_str())
            .bind(r.subject.as_ref().map(|s| s.as_inner()))
            .bind(r.created_at)
            .bind(r.updated_at)
            .bind(r.expires_at)
            .bind(resources_to_db(&r.resources))
            .bind(details_to_db(&r.authorization_details))
            .bind(jkt_to_db(&r.dpop_jkt))
            .bind(issuer_state_to_db(&r.issuer_state))
            .bind(r.request_uri_hash.as_ref().map(hash_to_db))
            .bind(r.signed_response)
            .bind(max_age_to_db(requirements.max_age))
            .bind(acr_values_to_db(&requirements.acr_values))
            .bind(prompt_to_db(&requirements.prompt))
            .bind(requirements.login_hint.as_ref().map(LoginHint::as_str))
            .bind(r.login_completed_at)
            .bind(auth_time)
            .bind(acr)
            .bind(amr)
            .execute(&mut *self.tx)
            .await
            .map(|_| ())
            .map_err(map_sqlx)
        })
    }

    fn update(&mut self, request: &AuthorizationRequest) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = request.to_record();
        Box::pin(async move {
            let requirements = &r.authentication_requirements;
            let (auth_time, acr, amr) = authentication_to_db(r.authentication.as_ref());
            let done = sqlx::query(
                "UPDATE authorization_requests SET client_id = $2, redirect_uri = $3, \
                 redirect_uri_provided = $4, scope = $5, state = $6, csrf_token_hash = $7, \
                 code_challenge = $8, code_challenge_method = $9, status = $10, subject = $11, \
                 created_at = $12, updated_at = $13, expires_at = $14, resources = $15, \
                 authorization_details = $16, dpop_jkt = $17, issuer_state = $18, max_age = $19, \
                 acr_values = $20, prompt = $21, login_hint = $22, login_completed_at = $23, \
                 auth_time = $24, acr = $25, amr = $26 WHERE id = $1",
            )
            .bind(r.id.as_inner())
            .bind(r.client_id.as_inner())
            .bind(r.redirect_uri.as_str())
            .bind(r.redirect_uri_provided)
            .bind(scope_to_db(&r.scope))
            .bind(r.state.as_ref().map(|s| s.as_inner()))
            .bind(hash_to_db(&r.csrf_token_hash))
            .bind(r.pkce.challenge().as_inner())
            .bind(r.pkce.method().as_str())
            .bind(r.status.as_str())
            .bind(r.subject.as_ref().map(|s| s.as_inner()))
            .bind(r.created_at)
            .bind(r.updated_at)
            .bind(r.expires_at)
            .bind(resources_to_db(&r.resources))
            .bind(details_to_db(&r.authorization_details))
            .bind(jkt_to_db(&r.dpop_jkt))
            .bind(issuer_state_to_db(&r.issuer_state))
            .bind(max_age_to_db(requirements.max_age))
            .bind(acr_values_to_db(&requirements.acr_values))
            .bind(prompt_to_db(&requirements.prompt))
            .bind(requirements.login_hint.as_ref().map(LoginHint::as_str))
            .bind(r.login_completed_at)
            .bind(auth_time)
            .bind(acr)
            .bind(amr)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            if done.rows_affected() == 0 {
                return Err(not_found("authorization request"));
            }
            Ok(())
        })
    }
}
