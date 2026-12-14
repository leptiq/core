//! Auth devices (`auth/v4/devices`), Proton's way for SSO accounts to unlock
//! their keys without typing a password on every sign-in.
//!
//! A browser creates a device with a random secret it keeps to itself. Once
//! the keys are unlocked (backup password, or another device), the key
//! password is encrypted with that secret and stored here as
//! `EncryptedSecret`; on later sign-ins the browser fetches it back with the
//! device's `DeviceToken` (`associate`). A new browser can ask the user's
//! other signed-in devices for approval: its `ActivationToken` is its secret
//! encrypted to the user's primary address key, which another device decrypts
//! to activate it. Approval by an organization admin is not supported.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::AuthUser;
use crate::{
    app::AppState,
    error::{ApiError, ApiResult, code},
    events,
    util::{new_id, new_token, now, ok, ok_empty, sha256_hex},
};

pub const INACTIVE: i64 = 0;
pub const ACTIVE: i64 = 1;
pub const PENDING_ACTIVATION: i64 = 2;
pub const REJECTED: i64 = 4;
pub const NO_SESSION: i64 = 5;

fn device_error(code: i64, message: &str) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, code, message)
}

fn not_found() -> ApiError {
    device_error(code::AUTH_DEVICE_NOT_FOUND, "Device not found")
}

fn platform(client_id: &str) -> &'static str {
    let c = client_id.to_lowercase();
    if c.starts_with("android-tv") {
        "AndroidTV"
    } else if c.starts_with("android") {
        "Android"
    } else if c.starts_with("ios") {
        "iOS"
    } else if c.starts_with("windows") {
        "Windows"
    } else if c.starts_with("macos") {
        "macOS"
    } else if c.starts_with("linux") {
        "Linux"
    } else {
        "Web"
    }
}

const COLUMNS: &str = "d.id, d.name, d.client_id, d.state, d.activation_token, d.activation_address_id, \
     d.confirmation_code_version, d.created, d.activated, d.rejected, d.last_activity, s.uid";

#[allow(clippy::type_complexity)]
type Row = (
    String,
    String,
    String,
    i64,
    Option<String>,
    Option<String>,
    Option<i64>,
    i64,
    Option<i64>,
    Option<i64>,
    i64,
    Option<String>,
);

fn to_json(row: Row) -> Value {
    let (
        id,
        name,
        client_id,
        state,
        activation_token,
        activation_address_id,
        ccv,
        created,
        activated,
        rejected,
        last_activity,
        live_session,
    ) = row;
    // An active device whose session ended is "signed out" until it signs in
    // again (`associate`).
    let state = if state == ACTIVE && live_session.is_none() {
        NO_SESSION
    } else {
        state
    };
    json!({
        "ID": id,
        "State": state,
        "Name": name,
        "LocalizedClientName": client_id,
        "Platform": platform(&client_id),
        "CreateTime": created,
        "ActivateTime": activated,
        "RejectTime": rejected.unwrap_or(0),
        "LastActivityTime": last_activity,
        "ActivationToken": activation_token,
        "ActivationAddressID": activation_address_id,
        "DeviceToken": "",
        "ConfirmationCodeVersion": ccv,
    })
}

/// A device as clients see it (`AuthDevice`), if it belongs to `user_id`.
pub async fn device_json(state: &AppState, user_id: &str, id: &str) -> ApiResult<Option<Value>> {
    let row: Option<Row> = sqlx::query_as(crate::sql!(
        "SELECT {COLUMNS} FROM auth_devices d LEFT JOIN sessions s ON s.uid = d.session_uid \
         WHERE d.id = $1 AND d.user_id = $2"
    ))
    .bind(id)
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?;
    Ok(row.map(to_json))
}

async fn device_event(state: &AppState, user_id: &str, id: &str) -> ApiResult<()> {
    let mut conn = state.db.acquire().await?;
    events::push(
        &mut conn,
        user_id,
        events::kind::AUTH_DEVICE,
        None,
        Some(id),
    )
    .await?;
    Ok(())
}

/// The device's state, owner session and whether it exists for this user.
async fn load(state: &AppState, user_id: &str, id: &str) -> ApiResult<(i64, Option<String>)> {
    let row: Option<(i64, Option<String>)> = sqlx::query_as(
        "SELECT state, session_uid FROM auth_devices WHERE id = $1 AND user_id = $2",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(&state.db)
    .await?;
    row.ok_or_else(not_found)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CreateReq {
    pub name: String,
    pub activation_token: Option<String>,
    pub confirmation_code_version: Option<i64>,
}

/// `POST auth/v4/devices`: registers this session's device. With an
/// `ActivationToken`, other devices of the user can approve it.
pub async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    headers: HeaderMap,
    Json(req): Json<CreateReq>,
) -> ApiResult<Json<Value>> {
    let client_id = headers
        .get("x-pm-appversion")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split('@').next())
        .unwrap_or("")
        .to_string();
    let activation_address_id = match &req.activation_token {
        Some(_) => {
            let row: Option<(String,)> = sqlx::query_as(
                "SELECT id FROM addresses WHERE user_id = $1 ORDER BY ordering, created LIMIT 1",
            )
            .bind(&user.user_id)
            .fetch_optional(&state.db)
            .await?;
            Some(
                row.ok_or_else(|| ApiError::bad_request("The account has no address"))?
                    .0,
            )
        }
        None => None,
    };
    let id = new_id();
    let token = new_token(48);
    let t = now();
    sqlx::query(
        "INSERT INTO auth_devices (id, user_id, session_uid, name, client_id, state, token_hash, activation_token, \
         activation_address_id, confirmation_code_version, created, last_activity) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
    )
    .bind(&id)
    .bind(&user.user_id)
    .bind(&user.uid)
    .bind(req.name.chars().take(100).collect::<String>())
    .bind(&client_id)
    .bind(if req.activation_token.is_some() {
        PENDING_ACTIVATION
    } else {
        INACTIVE
    })
    .bind(sha256_hex(&token))
    .bind(&req.activation_token)
    .bind(&activation_address_id)
    .bind(req.confirmation_code_version)
    .bind(t)
    .bind(t)
    .execute(&state.db)
    .await?;
    device_event(&state, &user.user_id, &id).await?;
    let mut device = device_json(&state, &user.user_id, &id)
        .await?
        .ok_or_else(not_found)?;
    // The only time the token is shown: the device keeps it.
    device["DeviceToken"] = token.into();
    Ok(ok(json!({ "AuthDevice": device })))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ActivateReq {
    pub encrypted_secret: String,
}

/// Stores a device's `EncryptedSecret` and activates it.
pub async fn activate_device(
    state: &AppState,
    user_id: &str,
    id: &str,
    encrypted_secret: &str,
) -> ApiResult<()> {
    let t = now();
    sqlx::query(
        "UPDATE auth_devices SET state = $1, encrypted_secret = $2, activated = $3, last_activity = $3 \
         WHERE id = $4 AND user_id = $5",
    )
    .bind(ACTIVE)
    .bind(encrypted_secret)
    .bind(t)
    .bind(id)
    .bind(user_id)
    .execute(&state.db)
    .await?;
    device_event(state, user_id, id).await
}

/// `POST auth/v4/devices/{id}`: activates a device. Its own session does this
/// after unlocking the keys with the backup password; any other signed-in
/// session of the user does it to approve the device.
pub async fn activate(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<ActivateReq>,
) -> ApiResult<Json<Value>> {
    let (device_state, _) = load(&state, &user.user_id, &id).await?;
    if device_state == REJECTED {
        return Err(device_error(
            code::AUTH_DEVICE_REJECTED,
            "This device was rejected",
        ));
    }
    if req.encrypted_secret.is_empty() {
        return Err(ApiError::bad_request("Missing EncryptedSecret"));
    }
    activate_device(&state, &user.user_id, &id, &req.encrypted_secret).await?;
    Ok(ok_empty())
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AssociateReq {
    pub device_token: String,
}

/// `POST auth/v4/devices/{id}/associate`: a device signing in again proves it
/// holds its token and, once active, gets its `EncryptedSecret` back.
pub async fn associate(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<AssociateReq>,
) -> ApiResult<Json<Value>> {
    let row: Option<(i64, String, Option<String>)> = sqlx::query_as(
        "SELECT state, token_hash, encrypted_secret FROM auth_devices WHERE id = $1 AND user_id = $2",
    )
    .bind(&id)
    .bind(&user.user_id)
    .fetch_optional(&state.db)
    .await?;
    let (device_state, token_hash, secret) = row.ok_or_else(not_found)?;
    if token_hash != sha256_hex(&req.device_token) {
        return Err(device_error(
            code::AUTH_DEVICE_TOKEN_INVALID,
            "Invalid device token",
        ));
    }
    if device_state == REJECTED {
        return Err(device_error(
            code::AUTH_DEVICE_REJECTED,
            "This device was rejected",
        ));
    }
    // The device now belongs to this session.
    sqlx::query("UPDATE auth_devices SET session_uid = $1, last_activity = $2 WHERE id = $3")
        .bind(&user.uid)
        .bind(now())
        .bind(&id)
        .execute(&state.db)
        .await?;
    match (device_state, secret) {
        (ACTIVE, Some(secret)) => Ok(ok(
            json!({ "AuthDevice": { "ID": id, "EncryptedSecret": secret } }),
        )),
        _ => Err(device_error(
            code::AUTH_DEVICE_NOT_ACTIVE,
            "This device is not active yet",
        )),
    }
}

/// `GET auth/v4/devices`.
pub async fn list(State(state): State<AppState>, user: AuthUser) -> ApiResult<Json<Value>> {
    let rows: Vec<Row> = sqlx::query_as(crate::sql!(
        "SELECT {COLUMNS} FROM auth_devices d LEFT JOIN sessions s ON s.uid = d.session_uid \
         WHERE d.user_id = $1 ORDER BY d.created"
    ))
    .bind(&user.user_id)
    .fetch_all(&state.db)
    .await?;
    let devices: Vec<Value> = rows.into_iter().map(to_json).collect();
    Ok(ok(json!({ "AuthDevices": devices })))
}

/// `GET auth/v4/devices/{id}`.
pub async fn get_one(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let device = device_json(&state, &user.user_id, &id)
        .await?
        .ok_or_else(not_found)?;
    Ok(ok(json!({ "AuthDevice": device })))
}

/// `DELETE auth/v4/devices/{id}`.
pub async fn delete_one(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let res = sqlx::query("DELETE FROM auth_devices WHERE id = $1 AND user_id = $2")
        .bind(&id)
        .bind(&user.user_id)
        .execute(&state.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(not_found());
    }
    device_event(&state, &user.user_id, &id).await?;
    Ok(ok_empty())
}

/// `DELETE auth/v4/devices`: forgets every device but this session's.
pub async fn delete_others(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<Value>> {
    let ids: Vec<(String,)> = sqlx::query_as(
        "SELECT id FROM auth_devices WHERE user_id = $1 AND (session_uid IS NULL OR session_uid <> $2)",
    )
    .bind(&user.user_id)
    .bind(&user.uid)
    .fetch_all(&state.db)
    .await?;
    for (id,) in ids {
        sqlx::query("DELETE FROM auth_devices WHERE id = $1")
            .bind(&id)
            .execute(&state.db)
            .await?;
        device_event(&state, &user.user_id, &id).await?;
    }
    Ok(ok_empty())
}

/// `PUT auth/v4/devices/{id}/reject`: refuses a device's approval request.
pub async fn reject(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    load(&state, &user.user_id, &id).await?;
    sqlx::query(
        "UPDATE auth_devices SET state = $1, rejected = $2, encrypted_secret = NULL WHERE id = $3 AND user_id = $4",
    )
    .bind(REJECTED)
    .bind(now())
    .bind(&id)
    .bind(&user.user_id)
    .execute(&state.db)
    .await?;
    device_event(&state, &user.user_id, &id).await?;
    Ok(ok_empty())
}

/// `PUT auth/v4/devices/{id}/admin`: asking an organization admin to approve
/// a device. Leptiq has no organization admins with access to user keys.
pub async fn ask_admin(_user: AuthUser, Path(_id): Path<String>) -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        code::NOT_ALLOWED,
        "Administrator approval is not available on this server. Approve this device from \
         another signed-in device, or enter your backup password.",
    )
}

/// `keys/setup` of an SSO account: activates the device the session
/// registered with the setup's `EncryptedSecret`.
pub async fn activate_session_device(
    state: &AppState,
    user_id: &str,
    session_uid: &str,
    encrypted_secret: &str,
) -> ApiResult<()> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM auth_devices WHERE user_id = $1 AND session_uid = $2 AND state <> $3 \
         ORDER BY created DESC LIMIT 1",
    )
    .bind(user_id)
    .bind(session_uid)
    .bind(REJECTED)
    .fetch_optional(&state.db)
    .await?;
    match row {
        Some((id,)) => activate_device(state, user_id, &id, encrypted_secret).await,
        None => Err(ApiError::bad_request(
            "No device registered for this session",
        )),
    }
}
