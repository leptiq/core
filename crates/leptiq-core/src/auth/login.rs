//! SRP login (`auth/v4/info` + `auth/v4`) and password-scope unlock.

use axum::{Json, extract::State, http::StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{AuthUser, extract::MaybeSession, sessions, twofa};
use crate::{
    app::AppState,
    error::{ApiError, ApiResult, code},
    srp::Challenge,
    util::{now, ok, ok_empty},
};

/// Credentials row used for SRP.
pub struct SrpUser {
    pub id: String,
    pub name: String,
    pub version: i64,
    pub salt: String,
    pub verifier: String,
    /// The account signs in with OIDC: SRP is always refused.
    pub oidc: bool,
}

/// Finds a user by username or by one of their addresses.
pub async fn find_user(state: &AppState, username: &str) -> ApiResult<Option<SrpUser>> {
    let username = username.trim().to_lowercase();
    #[allow(clippy::type_complexity)]
    let row: Option<(String, String, i64, String, String, Option<String>)> = if username
        .contains('@')
    {
        sqlx::query_as(
            "SELECT u.id, u.name, u.srp_version, u.srp_salt, u.srp_verifier, u.oidc_subject FROM users u \
             JOIN addresses a ON a.user_id = u.id WHERE a.email = $1 AND u.pat_owner_id IS NULL",
        )
        .bind(&username)
        .fetch_optional(&state.db)
        .await?
    } else {
        None
    };
    let row = match row {
        Some(r) => Some(r),
        None => {
            let local = username.split('@').next().unwrap_or_default().to_string();
            sqlx::query_as(
                "SELECT id, name, srp_version, srp_salt, srp_verifier, oidc_subject FROM users WHERE name = $1 AND pat_owner_id IS NULL",
            )
            .bind(&local)
            .fetch_optional(&state.db)
            .await?
        }
    };
    Ok(
        row.map(|(id, name, version, salt, verifier, oidc)| SrpUser {
            id,
            name,
            version,
            salt,
            verifier,
            oidc: oidc.is_some(),
        }),
    )
}

/// Stores a server challenge and returns its SRPSession id.
pub async fn store_challenge(
    state: &AppState,
    purpose: &str,
    username: &str,
    ch: &Challenge,
) -> ApiResult<String> {
    let id = crate::util::new_token(32);
    sqlx::query(
        "INSERT INTO srp_challenges (id, purpose, username, server_secret, server_ephemeral, created) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&id)
    .bind(purpose)
    .bind(username)
    .bind(&ch.server_secret)
    .bind(&ch.server_ephemeral)
    .bind(now())
    .execute(&state.db)
    .await?;
    Ok(id)
}

/// Consumes (deletes) a challenge; each SRP session allows one attempt.
pub async fn take_challenge(
    state: &AppState,
    id: &str,
    purpose: &str,
) -> ApiResult<(String, Challenge)> {
    let row: Option<(String, String, String, i64)> = sqlx::query_as(
        "SELECT username, server_secret, server_ephemeral, created FROM srp_challenges WHERE id = $1 AND purpose = $2",
    )
    .bind(id)
    .bind(purpose)
    .fetch_optional(&state.db)
    .await?;
    sqlx::query("DELETE FROM srp_challenges WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;
    let Some((username, server_secret, server_ephemeral, created)) = row else {
        return Err(ApiError::bad_request("Invalid SRP session"));
    };
    if created + 3600 < now() {
        return Err(ApiError::bad_request("SRP session expired"));
    }
    Ok((
        username,
        Challenge {
            server_secret,
            server_ephemeral,
        },
    ))
}

pub fn wrong_password() -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        code::PASSWORD_WRONG,
        "Incorrect login credentials. Please try again.",
    )
}

/// Fake-but-stable SRP parameters for unknown users, so the response doesn't
/// reveal whether an account exists.
fn decoy(state: &AppState, username: &str) -> (String, String) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&state.secret).expect("hmac");
    mac.update(username.as_bytes());
    let digest = mac.finalize().into_bytes();
    let salt = STANDARD.encode(&digest[..10]);
    // Verifier: any 256-byte value below the modulus works for the challenge.
    let mut verifier = vec![0u8; 256];
    for (i, b) in verifier.iter_mut().enumerate().take(255) {
        *b = digest[i % 32] ^ (i as u8);
    }
    (salt, STANDARD.encode(verifier))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct InfoReq {
    pub username: Option<String>,
    /// `Proton` (password), `SSO` or `Auto` (whatever the account uses).
    pub intent: Option<String>,
    /// Re-authentication of the signed-in session (`password`, `locked`).
    pub reauth_scope: Option<String>,
}

fn switch_to_sso() -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        code::AUTH_SWITCH_TO_SSO,
        "This account signs in with single sign-on",
    )
}

fn switch_to_srp() -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        code::AUTH_SWITCH_TO_SRP,
        "This account signs in with a password",
    )
}

fn sso_disabled() -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        code::NOT_ALLOWED,
        "Single sign-on is not available on this server",
    )
}

pub async fn info(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<InfoReq>,
) -> ApiResult<Json<Value>> {
    let session = super::extract::load_session(&headers, &state).await.ok();
    let intent = req.intent.as_deref().unwrap_or("Proton");
    let mut username = req.username.unwrap_or_default();
    // Re-authentication (`ReauthScope`) sends no username: it is the
    // signed-in session's own user.
    let mut reauth_user = None;
    if username.is_empty()
        && let Some(user_id) = session.as_ref().and_then(|s| s.user_id.clone())
    {
        let row: Option<(String,)> = sqlx::query_as("SELECT name FROM users WHERE id = $1")
            .bind(&user_id)
            .fetch_optional(&state.db)
            .await?;
        if let Some((name,)) = row {
            username = name;
            reauth_user = Some(user_id);
        }
    }
    let user = find_user(&state, &username).await?;
    let oidc_enabled = state.config.oidc.enabled;
    // An unauthenticated session signing in: the SSO result comes back to it.
    let login_uid = session
        .as_ref()
        .filter(|s| s.user_id.is_none())
        .map(|s| s.uid.clone());
    let sso_login = match (&user, intent) {
        (Some(u), _) if u.oidc => {
            if intent == "Proton" {
                return Err(switch_to_sso());
            }
            if !oidc_enabled {
                return Err(sso_disabled());
            }
            true
        }
        (Some(_), "SSO") => return Err(switch_to_srp()),
        (None, "SSO") if !username.is_empty() || reauth_user.is_none() => {
            if !oidc_enabled {
                return Err(sso_disabled());
            }
            true
        }
        _ => false,
    };
    if sso_login {
        let token = match (&reauth_user, &user) {
            (Some(reauth), Some(u)) if *reauth == u.id => {
                let uid = session.as_ref().map(|s| s.uid.as_str());
                super::oidc::create_challenge(
                    &state,
                    super::oidc::PURPOSE_REAUTH,
                    Some(reauth),
                    uid,
                )
                .await?
            }
            _ => {
                super::oidc::create_challenge(
                    &state,
                    super::oidc::PURPOSE_LOGIN,
                    None,
                    login_uid.as_deref(),
                )
                .await?
            }
        };
        return Ok(ok(json!({ "SSOChallengeToken": token })));
    }
    let (version, salt, verifier, twofa) = match &user {
        Some(u) => (
            u.version,
            u.salt.clone(),
            u.verifier.clone(),
            twofa::info(&state, &u.id).await?,
        ),
        None => {
            let (salt, verifier) = decoy(&state, &username);
            (4, salt, verifier, twofa::empty_info())
        }
    };
    let challenge = state
        .modulus
        .challenge(&verifier)
        .map_err(|e| ApiError::internal(format!("{e:?}")))?;
    let srp_session = store_challenge(&state, "login", &username, &challenge).await?;
    Ok(ok(json!({
        "Version": version,
        "Modulus": state.modulus.signed,
        "ServerEphemeral": challenge.server_ephemeral,
        "Salt": salt,
        "SRPSession": srp_session,
        "2FA": twofa,
        "Username": user.map(|u| u.name).unwrap_or(username),
    })))
}

pub async fn modulus(State(state): State<AppState>) -> Json<Value> {
    ok(json!({ "Modulus": state.modulus.signed, "ModulusID": state.modulus.id }))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuthReq {
    pub username: Option<String>,
    pub client_ephemeral: Option<String>,
    pub client_proof: Option<String>,
    #[serde(rename = "SRPSession")]
    pub srp_session: Option<String>,
    /// OIDC sign-in: the token the SSO callback handed to the client.
    #[serde(rename = "SSOResponseToken")]
    pub sso_response_token: Option<String>,
    pub persistent_cookies: Option<i64>,
    pub two_factor_code: Option<String>,
}

/// Checks an SRP proof for a challenge; returns (user, server proof).
/// Accounts that sign in with OIDC have no password: always refused.
pub async fn verify_srp(
    state: &AppState,
    purpose: &str,
    srp_session: &str,
    client_ephemeral: &str,
    client_proof: &str,
) -> ApiResult<(SrpUser, String)> {
    let (username, challenge) = take_challenge(state, srp_session, purpose).await?;
    let user = find_user(state, &username)
        .await?
        .filter(|u| !u.oidc)
        .ok_or_else(wrong_password)?;
    let proof = state
        .modulus
        .verify(&user.verifier, &challenge, client_ephemeral, client_proof)
        .ok_or_else(wrong_password)?;
    Ok((user, proof))
}

fn sso_refused(message: &str) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, code::NOT_ALLOWED, message)
}

/// `POST auth/v4`: sign in with an SRP proof, or with the `SSOResponseToken`
/// of an OIDC sign-in.
pub async fn auth(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<AuthReq>,
) -> ApiResult<axum::response::Response> {
    let persistent = req.persistent_cookies == Some(1);
    // Web clients log in from an unauthenticated session and keep using it.
    let unauth = match super::extract::load_session(&headers, &state).await {
        Ok(s) if s.user_id.is_none() => Some(s),
        _ => None,
    };
    if let Some(token) = req.sso_response_token.as_deref() {
        if !state.config.oidc.enabled {
            return Err(sso_disabled());
        }
        let (user_id, bound_uid) =
            super::oidc::take_token(&state, token, super::oidc::PURPOSE_LOGIN)
                .await?
                .ok_or_else(|| {
                    sso_refused("This sign-in is invalid or has expired. Please sign in again.")
                })?;
        // The token belongs to the session that started the sign-in.
        if let Some(bound) = bound_uid
            && unauth.as_ref().map(|s| &s.uid) != Some(&bound)
        {
            return Err(sso_refused(
                "This sign-in was started from another session. Please sign in again.",
            ));
        }
        let mut extra = json!({ "2FA": twofa::empty_info() });
        if state.config.oidc.key_mode == crate::config::OidcKeyMode::Server {
            extra["LeptiqVaultSecret"] = super::oidc::vault_secret(&state, &user_id).await?.into();
        }
        return start_session(&state, &headers, unauth, &user_id, false, persistent, extra).await;
    }
    let (Some(srp_session), Some(client_ephemeral), Some(client_proof)) = (
        req.srp_session.as_deref(),
        req.client_ephemeral.as_deref(),
        req.client_proof.as_deref(),
    ) else {
        return Err(ApiError::bad_request("Missing SRP proof"));
    };
    let (user, server_proof) =
        verify_srp(&state, "login", srp_session, client_ephemeral, client_proof).await?;
    let twofa = twofa::info(&state, &user.id).await?;
    let needs_2fa = twofa["Enabled"].as_i64().unwrap_or(0) != 0;
    if needs_2fa
        && let Some(code) = req.two_factor_code.as_deref()
        && !twofa::check_totp(&state, &user.id, code).await?
    {
        return Err(wrong_password());
    }
    let pending = needs_2fa && req.two_factor_code.is_none();
    let extra = json!({ "ServerProof": server_proof, "2FA": twofa });
    start_session(
        &state, &headers, unauth, &user.id, pending, persistent, extra,
    )
    .await
}

/// Signs `user_id` in: upgrades the request's unauthenticated session (web
/// clients keep using it, refreshing its cookies) or creates a new one, and
/// answers the `auth` response with `extra` fields added.
async fn start_session(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    unauth: Option<super::Session>,
    user_id: &str,
    pending: bool,
    persistent: bool,
    extra: Value,
) -> ApiResult<axum::response::Response> {
    let client_id = headers
        .get("x-pm-appversion")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split('@').next())
        .unwrap_or("")
        .to_string();
    let via_cookie = unauth.is_some() && headers.get("authorization").is_none();
    let created = match &unauth {
        Some(s) => sessions::upgrade(state, &s.uid, user_id, pending, persistent).await?,
        None => sessions::create(state, Some(user_id), &client_id, pending, persistent).await?,
    };
    // Cookie (browser) logins get the next free per-browser account index.
    let local_id = if via_cookie {
        sessions::assign_local_id(state, headers, &created.uid).await?
    } else {
        0
    };
    let mut body = json!({
        "UserID": user_id,
        "UID": created.uid,
        "AccessToken": created.access_token,
        "RefreshToken": created.refresh_token,
        "TokenType": "Bearer",
        "ExpiresIn": state.config.access_token_ttl,
        "Scope": created.scopes.join(" "),
        "Scopes": created.scopes,
        "PasswordMode": 1,
        "LocalID": local_id,
        "EventID": crate::events::latest_id(&state.db, user_id).await?,
        "TemporaryPassword": 0,
    });
    if let (Some(body), Value::Object(extra)) = (body.as_object_mut(), extra) {
        body.extend(extra);
    }
    let mut resp = axum::response::IntoResponse::into_response(ok(body));
    if via_cookie {
        for c in sessions::auth_cookies(
            state,
            &created.uid,
            &created.access_token,
            &created.refresh_token,
            persistent,
        ) {
            resp.headers_mut().append(axum::http::header::SET_COOKIE, c);
        }
    }
    Ok(resp)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct UnlockReq {
    pub client_ephemeral: Option<String>,
    pub client_proof: Option<String>,
    #[serde(rename = "SRPSession")]
    pub srp_session: Option<String>,
}

/// `PUT core/v4/users/unlock`: re-prove the password to get the `password`
/// scope (needed for sensitive operations such as changing keys or 2FA).
/// OIDC accounts send an `SsoReauthToken` instead, which
/// [`super::oidc::reauth_middleware`] already turned into the scope.
pub async fn unlock_password_scope(
    State(state): State<AppState>,
    MaybeSession(session): MaybeSession,
    Json(req): Json<UnlockReq>,
) -> ApiResult<Json<Value>> {
    let user_id = session.user_id.clone().ok_or_else(ApiError::unauthorized)?;
    let (Some(srp_session), Some(client_ephemeral), Some(client_proof)) = (
        req.srp_session.as_deref(),
        req.client_ephemeral.as_deref(),
        req.client_proof.as_deref(),
    ) else {
        if session.has_password_scope() {
            return Ok(ok_empty());
        }
        if super::oidc::is_oidc_user(&state, &user_id).await? {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                code::SCOPE_REAUTH_SSO,
                "Sign in again with single sign-on",
            ));
        }
        return Err(ApiError::bad_request("Missing SRP proof"));
    };
    let (user, server_proof) =
        verify_srp(&state, "login", srp_session, client_ephemeral, client_proof).await?;
    if user.id != user_id {
        return Err(wrong_password());
    }
    sqlx::query("UPDATE sessions SET password_scope_until = $1 WHERE uid = $2")
        .bind(now() + 600)
        .bind(&session.uid)
        .execute(&state.db)
        .await?;
    Ok(ok(json!({ "ServerProof": server_proof })))
}

/// Requires the session to have recently re-proven the password.
pub fn require_password_scope(user: &AuthUser) -> ApiResult<()> {
    if user.session.has_password_scope() {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            code::REAUTH_REQUIRED,
            "Password scope required",
        ))
    }
}
