//! Signup invites. There is no open registration: an account needs an
//! invite, made by an admin with `leptiq admin invite` (no expiry) or sent by
//! email (7 days).
//!
//! An invite is `<selector>:<token>`, the shape the account app already uses:
//! its link `/pre-invite/<selector>/<token>` checks the invite with
//! `POST core/v4/invites/check`, then signs up with the headers
//! `x-pm-human-verification-token: <selector>:<token>` and
//! `x-pm-human-verification-token-type: invite`.

use axum::{Json, extract::State};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    app::AppState,
    auth::AuthUser,
    config::SignupPolicy,
    error::{ApiError, ApiResult},
    mail::MailError,
    util::{new_token, now, ok},
};

/// How long an emailed invite stays valid.
pub const EMAIL_INVITE_TTL: i64 = 7 * 24 * 3600;

/// A new invite code. `email` and `created_by` are recorded for emailed invites.
pub async fn create(
    state: &AppState,
    email: Option<&str>,
    created_by: Option<&str>,
    ttl: Option<i64>,
) -> ApiResult<String> {
    let code = format!("{}:{}", new_token(12), new_token(32));
    sqlx::query(
        "INSERT INTO signup_invites (code, created, email, created_by, expires) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&code)
    .bind(now())
    .bind(email)
    .bind(created_by)
    .bind(ttl.map(|t| now() + t))
    .execute(&state.db)
    .await?;
    Ok(code)
}

/// The signup link for an invite.
pub fn link(state: &AppState, code: &str) -> String {
    let (selector, token) = code.split_once(':').unwrap_or((code, ""));
    format!(
        "{}/pre-invite/{selector}/{token}",
        state.config.app_url("account")
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CheckReq {
    pub selector: String,
    pub token: String,
}

/// `POST core/v4/invites/check`: the account app's invite link page.
pub async fn check(
    State(state): State<AppState>,
    Json(req): Json<CheckReq>,
) -> ApiResult<Json<Value>> {
    let valid = is_valid(&state, &format!("{}:{}", req.selector, req.token)).await?;
    Ok(ok(json!({ "Valid": valid as i64 })))
}

/// Whether `code` is an unused, unexpired invite.
pub async fn is_valid(state: &AppState, code: &str) -> ApiResult<bool> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT code FROM signup_invites WHERE code = $1 AND used_by IS NULL AND (expires IS NULL OR expires > $2)",
    )
    .bind(code)
    .bind(now())
    .fetch_optional(&state.db)
    .await?;
    Ok(row.is_some())
}

/// Reserves an invite for a signup in progress; `false` if it is not valid.
pub async fn claim(state: &AppState, code: &str) -> ApiResult<bool> {
    let res = sqlx::query(
        "UPDATE signup_invites SET used_by = 'pending' WHERE code = $1 AND used_by IS NULL AND (expires IS NULL OR expires > $2)",
    )
    .bind(code)
    .bind(now())
    .execute(&state.db)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// Records which user an invite created.
pub async fn mark_used(state: &AppState, code: &str, user_id: &str) -> ApiResult<()> {
    sqlx::query("UPDATE signup_invites SET used_by = $1 WHERE code = $2")
        .bind(user_id)
        .bind(code)
        .execute(&state.db)
        .await?;
    Ok(())
}

/// Creates an invite and emails its link to `email`.
pub async fn send(state: &AppState, email: &str, created_by: Option<&str>) -> ApiResult<String> {
    if state.config.signup == SignupPolicy::Closed {
        return Err(ApiError::forbidden(
            "Invites are disabled on this server (signup = \"closed\")",
        ));
    }
    let code = create(state, Some(email), created_by, Some(EMAIL_INVITE_TTL)).await?;
    let link = link(state, &code);
    let host = url::Url::parse(&state.config.public_url)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_else(|| state.config.public_url.clone());
    let body = format!(
        "You have been invited to create an account on the Leptiq server at {host}.\n\n\
         Open this link to create your account:\n{link}\n\n\
         The link works once and expires in 7 days.\n"
    );
    match crate::mail::send_text(state, email, "Your Leptiq invite", body).await {
        Ok(()) => Ok(code),
        Err(e @ MailError::NoRelay) => Err(ApiError::bad_request(e.to_string())),
        Err(e) => {
            tracing::warn!("invite to {email}: {e}");
            Err(ApiError::bad_request(format!(
                "Could not send the invite: {e}"
            )))
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SendInviteReq {
    pub email: String,
}

/// `POST leptiq/v1/admin/invites` (admins): emails an invite link.
pub async fn send_invite(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<SendInviteReq>,
) -> ApiResult<Json<Value>> {
    require_admin(&state, &user.user_id).await?;
    let email = req.email.trim();
    if !email.contains('@') {
        return Err(ApiError::bad_request("Invalid email address"));
    }
    send(&state, email, Some(&user.user_id)).await?;
    Ok(ok(json!({ "Email": email })))
}

async fn require_admin(state: &AppState, user_id: &str) -> ApiResult<()> {
    let row: Option<(i64,)> = sqlx::query_as("SELECT is_admin FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&state.db)
        .await?;
    match row {
        Some((1,)) => Ok(()),
        _ => Err(ApiError::forbidden("Only instance admins can do this")),
    }
}
