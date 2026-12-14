//! Sign-in with an OpenID Connect provider (Entra ID, Keycloak...).
//!
//! The provider is the gatekeeper: anyone it authenticates gets an account
//! on first sign-in. Members of `oidc.admin_group` are instance admins.
//!
//! The flow follows Proton's SSO API, so the unmodified account app can use it:
//!
//! 1. `POST auth/v4/info` with `Intent: "SSO"` (or `"Auto"` for an existing
//!    OIDC account) answers `{SSOChallengeToken}` ([`create_challenge`]).
//! 2. The client opens `GET auth/sso/<SSOChallengeToken>` in a new tab
//!    ([`start`]), which redirects to the provider (authorization code flow
//!    with PKCE and a nonce).
//! 3. The provider sends the browser back to `GET auth/sso/callback`
//!    ([`callback`]): the ID token is checked, the account found or created,
//!    and the browser sent to the account app's `/sso/login#token=..&uid=..`
//!    (or `/sso/reauth` to re-authenticate a signed-in session).
//! 4. The client posts that token to `POST auth/v4` as `SSOResponseToken`
//!    (see [`super::login::auth`]) or, for a re-authentication, sends it as
//!    `SsoReauthToken` with the request that needs the password scope
//!    ([`reauth_middleware`]).

use std::time::Duration;

use axum::{
    extract::{Path, Query, Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation,
    jwk::{Jwk, JwkSet, KeyAlgorithm, PublicKeyUse},
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use crate::{
    app::AppState,
    config::{Config, OidcKeyMode},
    error::{ApiError, ApiResult, code},
    util::{new_id, new_token, now, random_bytes, sha256_hex},
};

/// How long a challenge (`auth/info` → provider → callback) may take.
pub const CHALLENGE_TTL: i64 = 600;
/// How long an `SSOResponseToken` / `SsoReauthToken` is valid.
pub const TOKEN_TTL: i64 = 300;
/// How long the provider metadata is cached.
const METADATA_TTL: i64 = 24 * 3600;

pub const PURPOSE_LOGIN: &str = "login";
pub const PURPOSE_REAUTH: &str = "reauth";

/// The `Signup.Oidc` part of server discovery (`null` when OIDC is off).
pub fn discovery(state: &AppState) -> Value {
    let oidc = &state.config.oidc;
    if !oidc.enabled {
        return Value::Null;
    }
    json!({
        "Name": oidc.name,
        "KeyMode": match oidc.key_mode {
            OidcKeyMode::Password => "password",
            OidcKeyMode::Server => "server",
        },
    })
}

/// The provider's `/.well-known/openid-configuration` (the parts we use).
#[derive(Debug, Clone, Deserialize)]
pub struct Metadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

/// HTTP client and caches for the configured provider.
pub struct Provider {
    http: reqwest::Client,
    metadata: RwLock<Option<(Metadata, i64)>>,
    jwks: RwLock<Option<JwkSet>>,
}

impl Default for Provider {
    fn default() -> Self {
        Self::new()
    }
}

impl Provider {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .user_agent(concat!("leptiq/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("http client");
        Self {
            http,
            metadata: RwLock::new(None),
            jwks: RwLock::new(None),
        }
    }

    /// The provider metadata, fetched once and cached for a day.
    pub async fn metadata(&self, config: &Config) -> Result<Metadata, String> {
        if let Some((m, fetched)) = &*self.metadata.read().await
            && fetched + METADATA_TTL > now()
        {
            return Ok(m.clone());
        }
        let issuer = config.oidc.issuer.trim_end_matches('/');
        let url = format!("{issuer}/.well-known/openid-configuration");
        let m: Metadata = self
            .http
            .get(&url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| format!("cannot read {url}: {e}"))?
            .json()
            .await
            .map_err(|e| format!("invalid provider metadata at {url}: {e}"))?;
        if m.issuer.trim_end_matches('/') != issuer {
            return Err(format!(
                "the provider's issuer is {}, not the configured {issuer}",
                m.issuer
            ));
        }
        *self.metadata.write().await = Some((m.clone(), now()));
        Ok(m)
    }

    async fn jwks(&self, uri: &str, refresh: bool) -> Result<JwkSet, String> {
        if !refresh && let Some(set) = &*self.jwks.read().await {
            return Ok(set.clone());
        }
        let set: JwkSet = self
            .http
            .get(uri)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| format!("cannot read the provider keys: {e}"))?
            .json()
            .await
            .map_err(|e| format!("invalid provider keys: {e}"))?;
        *self.jwks.write().await = Some(set.clone());
        Ok(set)
    }

    /// Trades an authorization code for the ID token.
    async fn exchange_code(
        &self,
        config: &Config,
        metadata: &Metadata,
        code: &str,
        verifier: &str,
    ) -> Result<String, String> {
        let oidc = &config.oidc;
        let redirect_uri = redirect_uri(config);
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri.as_str()),
            ("code_verifier", verifier),
        ];
        // client_secret_basic is the default; use client_secret_post only for
        // a provider that does not take basic.
        let methods = metadata.token_endpoint_auth_methods_supported.as_deref();
        let basic =
            methods.is_none_or(|m| m.iter().any(|m| m == "client_secret_basic") || m.is_empty());
        let mut req = self.http.post(&metadata.token_endpoint);
        if oidc.client_secret.is_empty() {
            form.push(("client_id", &oidc.client_id));
        } else if basic {
            let enc =
                |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
            let creds = STANDARD.encode(format!(
                "{}:{}",
                enc(&oidc.client_id),
                enc(&oidc.client_secret)
            ));
            req = req.header(header::AUTHORIZATION, format!("Basic {creds}"));
        } else {
            form.push(("client_id", &oidc.client_id));
            form.push(("client_secret", &oidc.client_secret));
        }
        let resp = req
            .form(&form)
            .send()
            .await
            .map_err(|e| format!("token request failed: {e}"))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid token response: {e}"))?;
        if !status.is_success() {
            return Err(format!(
                "the provider refused the sign-in: {}",
                body["error_description"]
                    .as_str()
                    .or(body["error"].as_str())
                    .unwrap_or("unknown error")
            ));
        }
        body["id_token"]
            .as_str()
            .map(String::from)
            .ok_or_else(|| "the provider returned no ID token".to_string())
    }

    /// Checks an ID token (signature, issuer, audience, expiry, nonce) and
    /// returns its claims.
    pub async fn validate_id_token(
        &self,
        config: &Config,
        metadata: &Metadata,
        token: &str,
        nonce: &str,
    ) -> Result<Map<String, Value>, String> {
        let header =
            jsonwebtoken::decode_header(token).map_err(|e| format!("invalid ID token: {e}"))?;
        use Algorithm::*;
        if !matches!(
            header.alg,
            RS256 | RS384 | RS512 | PS256 | PS384 | PS512 | ES256 | ES384
        ) {
            return Err(format!("unsupported ID token algorithm {:?}", header.alg));
        }
        let mut set = self.jwks(&metadata.jwks_uri, false).await?;
        let mut jwk = find_key(&set, header.kid.as_deref(), header.alg);
        if jwk.is_none() {
            // The provider may have rotated its keys.
            set = self.jwks(&metadata.jwks_uri, true).await?;
            jwk = find_key(&set, header.kid.as_deref(), header.alg);
        }
        let jwk = jwk.ok_or("the ID token is signed with an unknown key")?;
        let key = DecodingKey::from_jwk(jwk).map_err(|e| format!("unusable provider key: {e}"))?;
        let mut validation = Validation::new(header.alg);
        validation.set_audience(&[&config.oidc.client_id]);
        validation.set_issuer(&[&metadata.issuer]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.leeway = 60;
        let data = jsonwebtoken::decode::<Map<String, Value>>(token, &key, &validation)
            .map_err(|e| format!("invalid ID token: {e}"))?;
        let claims = data.claims;
        if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
            return Err("invalid ID token: wrong nonce".into());
        }
        Ok(claims)
    }
}

fn find_key<'a>(set: &'a JwkSet, kid: Option<&str>, alg: Algorithm) -> Option<&'a Jwk> {
    let usable = |k: &&Jwk| {
        !matches!(k.common.public_key_use, Some(PublicKeyUse::Encryption))
            && k.common
                .key_algorithm
                .is_none_or(|a| a == KeyAlgorithm::from(alg))
    };
    match kid {
        Some(kid) => set
            .keys
            .iter()
            .filter(usable)
            .find(|k| k.common.key_id.as_deref() == Some(kid)),
        None => set.keys.iter().find(usable),
    }
}

/// Where the provider sends the browser back to.
pub fn redirect_uri(config: &Config) -> String {
    format!("{}/auth/sso/callback", config.api_url())
}

/// Starts an OIDC sign-in; returns the `SSOChallengeToken`.
pub async fn create_challenge(
    state: &AppState,
    purpose: &str,
    user_id: Option<&str>,
    session_uid: Option<&str>,
) -> ApiResult<String> {
    let token = new_token(48);
    sqlx::query("DELETE FROM oidc_challenges WHERE created < $1")
        .bind(now() - CHALLENGE_TTL)
        .execute(&state.db)
        .await?;
    sqlx::query(
        "INSERT INTO oidc_challenges (token, purpose, user_id, session_uid, created) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&token)
    .bind(purpose)
    .bind(user_id)
    .bind(session_uid)
    .bind(now())
    .execute(&state.db)
    .await?;
    Ok(token)
}

/// A one-time token handed to the client after the provider signed the user
/// in (`SSOResponseToken` or `SsoReauthToken`).
pub async fn issue_token(
    state: &AppState,
    purpose: &str,
    user_id: &str,
    session_uid: Option<&str>,
) -> ApiResult<String> {
    let token = new_token(48);
    sqlx::query("DELETE FROM oidc_tokens WHERE expires < $1")
        .bind(now())
        .execute(&state.db)
        .await?;
    sqlx::query(
        "INSERT INTO oidc_tokens (token_hash, purpose, user_id, session_uid, expires) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(sha256_hex(&token))
    .bind(purpose)
    .bind(user_id)
    .bind(session_uid)
    .bind(now() + TOKEN_TTL)
    .execute(&state.db)
    .await?;
    Ok(token)
}

/// Consumes a token from [`issue_token`]: `(user_id, session_uid)`, or
/// `None` if it is unknown, used or expired.
pub async fn take_token(
    state: &AppState,
    token: &str,
    purpose: &str,
) -> ApiResult<Option<(String, Option<String>)>> {
    let hash = sha256_hex(token);
    let row: Option<(String, Option<String>, i64)> = sqlx::query_as(
        "SELECT user_id, session_uid, expires FROM oidc_tokens WHERE token_hash = $1 AND purpose = $2",
    )
    .bind(&hash)
    .bind(purpose)
    .fetch_optional(&state.db)
    .await?;
    let Some((user_id, uid, expires)) = row else {
        return Ok(None);
    };
    // Single use: only the request that deletes the row gets it.
    let deleted = sqlx::query("DELETE FROM oidc_tokens WHERE token_hash = $1")
        .bind(&hash)
        .execute(&state.db)
        .await?;
    if deleted.rows_affected() != 1 || expires < now() {
        return Ok(None);
    }
    Ok(Some((user_id, uid)))
}

/// A small HTML page for errors in the browser tab of the sign-in.
fn error_page(status: StatusCode, message: &str) -> Response {
    let escaped = message
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    let html = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
         <title>Sign-in failed</title><style>body{{font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto;\
         padding:0 1rem;color:#222}}h1{{font-size:1.4rem}}</style></head><body><h1>Sign-in failed</h1>\
         <p>{escaped}</p><p>Close this tab and try again.</p></body></html>"
    );
    (
        status,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response()
}

fn redirect(location: &str) -> Response {
    (
        StatusCode::FOUND,
        [
            (header::LOCATION, location.to_string()),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
    )
        .into_response()
}

/// `FinalRedirectBaseUrl` if it is on one of this instance's apps.
fn allowed_final_base(config: &Config, products: &[&str], wanted: &str) -> Option<String> {
    let wanted_url = url::Url::parse(wanted).ok()?;
    let origin = wanted_url.origin();
    std::iter::once("account")
        .chain(products.iter().copied())
        .filter_map(|app| url::Url::parse(&config.app_url(app)).ok())
        .any(|u| u.origin() == origin)
        .then(|| wanted.trim_end_matches('/').to_string())
}

#[derive(Deserialize)]
pub struct StartQuery {
    #[serde(rename = "FinalRedirectBaseUrl")]
    pub final_redirect_base_url: Option<String>,
}

/// `GET auth/sso/{SSOChallengeToken}`: sends the browser to the provider.
pub async fn start(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Query(q): Query<StartQuery>,
) -> Response {
    match start_inner(&state, &token, q).await {
        Ok(location) => redirect(&location),
        Err(resp) => resp,
    }
}

#[allow(clippy::result_large_err)] // the error is the response itself
async fn start_inner(state: &AppState, token: &str, q: StartQuery) -> Result<String, Response> {
    let config = &state.config;
    if !config.oidc.enabled {
        return Err(error_page(
            StatusCode::NOT_FOUND,
            "Single sign-on is not enabled on this server.",
        ));
    }
    let internal = |e: ApiError| error_page(StatusCode::INTERNAL_SERVER_ERROR, &e.message);
    let row: Option<(i64, Option<String>)> =
        sqlx::query_as("SELECT created, state FROM oidc_challenges WHERE token = $1")
            .bind(token)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| internal(e.into()))?;
    match row {
        Some((created, None)) if created + CHALLENGE_TTL > now() => {}
        _ => {
            return Err(error_page(
                StatusCode::BAD_REQUEST,
                "This sign-in link is invalid or has expired.",
            ));
        }
    }
    let products: Vec<&str> = state.products.iter().map(|p| p.name()).collect();
    let final_base = q
        .final_redirect_base_url
        .as_deref()
        .and_then(|u| allowed_final_base(config, &products, u))
        .unwrap_or_else(|| config.app_url("account"));
    let metadata = state.oidc.metadata(config).await.map_err(|e| {
        tracing::warn!("OIDC: {e}");
        error_page(
            StatusCode::BAD_GATEWAY,
            "The sign-in provider cannot be reached.",
        )
    })?;
    let oauth_state = new_token(32);
    let nonce = new_token(32);
    let verifier = URL_SAFE_NO_PAD.encode(random_bytes(32));
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let purpose: (String,) = sqlx::query_as(
        "UPDATE oidc_challenges SET state = $1, nonce = $2, pkce_verifier = $3, final_base = $4 \
         WHERE token = $5 AND state IS NULL RETURNING purpose",
    )
    .bind(&oauth_state)
    .bind(&nonce)
    .bind(&verifier)
    .bind(&final_base)
    .bind(token)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal(e.into()))?
    .ok_or_else(|| {
        error_page(
            StatusCode::BAD_REQUEST,
            "This sign-in link was already used.",
        )
    })?;
    let mut url = url::Url::parse(&metadata.authorization_endpoint).map_err(|_| {
        error_page(
            StatusCode::BAD_GATEWAY,
            "The sign-in provider is misconfigured.",
        )
    })?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("response_type", "code")
            .append_pair("client_id", &config.oidc.client_id)
            .append_pair("redirect_uri", &redirect_uri(config))
            .append_pair("scope", &config.oidc.scopes.join(" "))
            .append_pair("state", &oauth_state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        if purpose.0 == PURPOSE_REAUTH {
            // Re-authentication means signing in again, not reusing the
            // provider's session.
            qp.append_pair("prompt", "login");
        }
    }
    Ok(url.into())
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

/// `GET auth/sso/callback`: the provider sends the browser back here.
pub async fn callback(State(state): State<AppState>, Query(q): Query<CallbackQuery>) -> Response {
    match callback_inner(&state, q).await {
        Ok(location) => redirect(&location),
        Err(resp) => resp,
    }
}

#[allow(clippy::result_large_err)] // the error is the response itself
async fn callback_inner(state: &AppState, q: CallbackQuery) -> Result<String, Response> {
    let config = &state.config;
    let bad = |m: &str| error_page(StatusCode::BAD_REQUEST, m);
    let internal = |e: ApiError| error_page(StatusCode::INTERNAL_SERVER_ERROR, &e.message);
    if !config.oidc.enabled {
        return Err(error_page(
            StatusCode::NOT_FOUND,
            "Single sign-on is not enabled on this server.",
        ));
    }
    let oauth_state = q.state.as_deref().unwrap_or_default();
    if oauth_state.is_empty() {
        return Err(bad("The sign-in response is missing its state."));
    }
    #[allow(clippy::type_complexity)]
    let row: Option<(
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
    )> = sqlx::query_as(
        "SELECT purpose, user_id, session_uid, nonce, pkce_verifier, final_base, created \
         FROM oidc_challenges WHERE state = $1",
    )
    .bind(oauth_state)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| internal(e.into()))?;
    // Each challenge is used once, whatever the outcome.
    sqlx::query("DELETE FROM oidc_challenges WHERE state = $1")
        .bind(oauth_state)
        .execute(&state.db)
        .await
        .map_err(|e| internal(e.into()))?;
    let Some((purpose, expected_user, uid, Some(nonce), Some(verifier), final_base, created)) = row
    else {
        return Err(bad(
            "This sign-in is unknown or was already completed. Start again from the app.",
        ));
    };
    if created + CHALLENGE_TTL < now() {
        return Err(bad("This sign-in took too long and has expired."));
    }
    if let Some(err) = q.error.as_deref() {
        return Err(error_page(
            StatusCode::FORBIDDEN,
            &format!(
                "The sign-in provider refused the sign-in: {}",
                q.error_description.as_deref().unwrap_or(err)
            ),
        ));
    }
    let code = q
        .code
        .as_deref()
        .ok_or_else(|| bad("The sign-in response has no code."))?;
    let provider_error = |e: String| {
        tracing::warn!("OIDC sign-in failed: {e}");
        error_page(StatusCode::BAD_GATEWAY, &e)
    };
    let metadata = state.oidc.metadata(config).await.map_err(provider_error)?;
    let id_token = state
        .oidc
        .exchange_code(config, &metadata, code, &verifier)
        .await
        .map_err(provider_error)?;
    let claims = state
        .oidc
        .validate_id_token(config, &metadata, &id_token, &nonce)
        .await
        .map_err(provider_error)?;
    let identity = Identity::from_claims(config, &metadata.issuer, &claims)
        .map_err(|e| error_page(StatusCode::FORBIDDEN, &e))?;
    let final_base = final_base.unwrap_or_else(|| config.app_url("account"));
    let (user_id, page) = if purpose == PURPOSE_REAUTH {
        let user_id = find_user(state, &identity).await.map_err(internal)?;
        if user_id.is_none() || user_id != expected_user {
            return Err(error_page(
                StatusCode::FORBIDDEN,
                "You signed in as a different user than the one signed in to the app.",
            ));
        }
        (user_id.unwrap_or_default(), "reauth")
    } else {
        let user_id = match find_user(state, &identity).await.map_err(internal)? {
            Some(id) => id,
            None => provision(state, &identity).await.map_err(internal)?,
        };
        (user_id, "login")
    };
    sync_admin(state, &user_id, &identity)
        .await
        .map_err(internal)?;
    let token = issue_token(state, &purpose, &user_id, uid.as_deref())
        .await
        .map_err(internal)?;
    let mut location = format!("{final_base}/sso/{page}#token={token}");
    if let Some(uid) = uid {
        location.push_str(&format!("&uid={uid}"));
    }
    Ok(location)
}

/// Who the provider says signed in.
#[derive(Debug, Clone)]
pub struct Identity {
    pub issuer: String,
    pub subject: String,
    pub username: String,
    pub display_name: Option<String>,
    /// `Some(is member)` when `oidc.admin_group` is set.
    pub admin: Option<bool>,
}

impl Identity {
    pub fn from_claims(
        config: &Config,
        issuer: &str,
        claims: &Map<String, Value>,
    ) -> Result<Self, String> {
        let oidc = &config.oidc;
        let claim_str = |name: &str| {
            claims
                .get(name)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        };
        let subject = claim_str(&oidc.subject_claim).ok_or_else(|| {
            format!(
                "The sign-in provider did not send the \"{}\" claim.",
                oidc.subject_claim
            )
        })?;
        let username = claim_str(&oidc.username_claim)
            .or_else(|| claim_str("email"))
            .or_else(|| claim_str("preferred_username"))
            .unwrap_or_else(|| subject.clone());
        let admin = oidc.admin_group.as_ref().map(|group| {
            claims
                .get(&oidc.groups_claim)
                .and_then(Value::as_array)
                .is_some_and(|groups| groups.iter().any(|g| g.as_str() == Some(group.as_str())))
        });
        Ok(Self {
            issuer: issuer.to_string(),
            subject,
            username,
            display_name: claim_str("name"),
            admin,
        })
    }
}

/// A username for a new account: the local part of the claim, reduced to
/// the characters usernames allow.
pub fn sanitize_username(raw: &str) -> String {
    let local = raw.split('@').next().unwrap_or_default().to_lowercase();
    let mut out = String::new();
    for c in local.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    let mut out: String = out.chars().take(36).collect();
    while out.ends_with(['-', '.', '_']) {
        out.pop();
    }
    if out.is_empty() { "user".into() } else { out }
}

async fn find_user(state: &AppState, identity: &Identity) -> ApiResult<Option<String>> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT id FROM users WHERE oidc_issuer = $1 AND oidc_subject = $2")
            .bind(&identity.issuer)
            .bind(&identity.subject)
            .fetch_optional(&state.db)
            .await?;
    Ok(row.map(|r| r.0))
}

/// Creates the account of someone signing in for the first time, with its
/// first address (`<username>@<mail_domain>`), like a signup.
async fn provision(state: &AppState, identity: &Identity) -> ApiResult<String> {
    let base = sanitize_username(&identity.username);
    let domain = state.config.mail_domain.to_lowercase();
    let mut name = base.clone();
    for i in 1.. {
        let taken: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM users WHERE name = $1 UNION SELECT id FROM addresses WHERE email = $2",
        )
        .bind(&name)
        .bind(format!("{name}@{domain}"))
        .fetch_optional(&state.db)
        .await?;
        if taken.is_none() {
            break;
        }
        name = format!("{base}{i}");
    }
    let email = format!("{name}@{domain}");
    let display_name = identity
        .display_name
        .clone()
        .unwrap_or_else(|| name.clone());
    let id = new_id();
    // Without an admin group, the first account is the admin, like signup.
    let is_admin = match identity.admin {
        Some(admin) => admin,
        None => {
            let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
                .fetch_one(&state.db)
                .await?;
            count == 0
        }
    };
    let vault_secret = (state.config.oidc.key_mode == OidcKeyMode::Server)
        .then(|| STANDARD.encode(random_bytes(32)));
    let mut tx = state.db.begin().await?;
    // No SRP verifier: OIDC accounts never sign in with a password.
    sqlx::query(
        "INSERT INTO users (id, name, display_name, email, srp_version, srp_modulus_id, srp_salt, srp_verifier, \
         is_admin, created, oidc_issuer, oidc_subject, vault_secret) \
         VALUES ($1,$2,$3,$4,4,$5,'','',$6,$7,$8,$9,$10)",
    )
    .bind(&id)
    .bind(&name)
    .bind(&display_name)
    .bind(&email)
    .bind(&state.modulus.id)
    .bind(is_admin as i64)
    .bind(now())
    .bind(&identity.issuer)
    .bind(&identity.subject)
    .bind(&vault_secret)
    .execute(&mut *tx)
    .await?;
    let address_id = new_id();
    sqlx::query(
        "INSERT INTO addresses (id, user_id, email, display_name, signature, ordering, created) VALUES ($1,$2,$3,$4,'',1,$5)",
    )
    .bind(&address_id)
    .bind(&id)
    .bind(&email)
    .bind(&display_name)
    .bind(now())
    .execute(&mut *tx)
    .await?;
    crate::events::push(
        &mut tx,
        &id,
        crate::events::kind::ADDRESS,
        None,
        Some(&address_id),
    )
    .await?;
    for product in &state.products {
        product.on_address_created(&mut tx, &email).await?;
    }
    tx.commit().await?;
    tracing::info!("OIDC: created account {name} for {}", identity.subject);
    Ok(id)
}

/// Admin status follows `oidc.admin_group`, unless it was set by hand.
async fn sync_admin(state: &AppState, user_id: &str, identity: &Identity) -> ApiResult<()> {
    if let Some(admin) = identity.admin {
        sqlx::query("UPDATE users SET is_admin = $1 WHERE id = $2 AND admin_override IS NULL")
            .bind(admin as i64)
            .bind(user_id)
            .execute(&state.db)
            .await?;
    }
    Ok(())
}

/// `key_mode = "server"`: the user's vault secret, created on first use.
pub async fn vault_secret(state: &AppState, user_id: &str) -> ApiResult<String> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT vault_secret FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&state.db)
            .await?;
    if let Some((Some(secret),)) = row {
        return Ok(secret);
    }
    let secret = STANDARD.encode(random_bytes(32));
    sqlx::query("UPDATE users SET vault_secret = $1 WHERE id = $2 AND vault_secret IS NULL")
        .bind(&secret)
        .bind(user_id)
        .execute(&state.db)
        .await?;
    // A concurrent sign-in may have stored its own first.
    let (stored,): (Option<String>,) =
        sqlx::query_as("SELECT vault_secret FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&state.db)
            .await?;
    Ok(stored.unwrap_or(secret))
}

/// Whether a user signs in with OIDC.
pub async fn is_oidc_user(state: &AppState, user_id: &str) -> ApiResult<bool> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT oidc_subject FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&state.db)
            .await?;
    Ok(matches!(row, Some((Some(_),))))
}

fn reauth_failed() -> Response {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        code::SCOPE_REAUTH_SSO,
        "Single sign-on re-authentication failed; sign in again",
    )
    .into_response()
}

/// JSON bodies larger than this are passed on without looking for a token.
const REAUTH_BODY_LIMIT: usize = 64 * 1024 * 1024;

/// Requests that need the password scope carry `SsoReauthToken` (from an SSO
/// re-authentication) in their JSON body instead of an SRP proof: a valid
/// token grants the session the password scope before the handler runs.
pub async fn reauth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let is_json = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("json"));
    if !is_json || req.method() == axum::http::Method::GET {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, REAUTH_BODY_LIMIT).await {
        Ok(b) => b,
        Err(_) => {
            return ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                code::INVALID_VALUE,
                "Request body too large",
            )
            .into_response();
        }
    };
    let token = memchr_contains(&bytes, b"SsoReauthToken")
        .then(|| serde_json::from_slice::<Value>(&bytes).ok())
        .flatten()
        .and_then(|v| {
            v.get("SsoReauthToken")
                .and_then(Value::as_str)
                .map(String::from)
        });
    if let Some(token) = token {
        let Ok(session) = super::extract::load_session(&parts.headers, &state).await else {
            return ApiError::unauthorized().into_response();
        };
        let Some(user_id) = session.user_id.clone() else {
            return ApiError::unauthorized().into_response();
        };
        match take_token(&state, &token, PURPOSE_REAUTH).await {
            Ok(Some((owner, uid)))
                if owner == user_id && uid.as_deref().is_none_or(|u| u == session.uid) =>
            {
                let granted =
                    sqlx::query("UPDATE sessions SET password_scope_until = $1 WHERE uid = $2")
                        .bind(now() + 600)
                        .bind(&session.uid)
                        .execute(&state.db)
                        .await;
                if let Err(e) = granted {
                    return ApiError::from(e).into_response();
                }
            }
            Ok(_) => return reauth_failed(),
            Err(e) => return e.into_response(),
        }
    }
    next.run(Request::from_parts(parts, axum::body::Body::from(bytes)))
        .await
}

fn memchr_contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        assert_eq!(sanitize_username("Alice.Smith@contoso.com"), "alice.smith");
        assert_eq!(sanitize_username("Jörg Müller"), "j-rg-m-ller");
        assert_eq!(sanitize_username("__x"), "x");
        assert_eq!(sanitize_username("@@@"), "user");
        assert_eq!(sanitize_username(&"a".repeat(80)).len(), 36);
        assert!(crate::core::users::valid_username(&sanitize_username(
            "-weird--name-"
        )));
    }

    #[test]
    fn final_base_must_be_an_app() {
        let config = Config {
            public_url: "https://pass.example.com".into(),
            ..Config::default()
        };
        assert_eq!(
            allowed_final_base(&config, &["pass"], "https://pass.example.com/"),
            Some("https://pass.example.com".into())
        );
        assert_eq!(
            allowed_final_base(&config, &["pass"], "https://account.example.com"),
            Some("https://account.example.com".into())
        );
        assert_eq!(
            allowed_final_base(&config, &["pass"], "https://evil.example.org"),
            None
        );
        assert_eq!(allowed_final_base(&config, &["pass"], "nonsense"), None);
    }

    #[test]
    fn identity_and_admin_group() {
        let mut config = Config::default();
        config.oidc.subject_claim = "oid".into();
        config.oidc.admin_group = Some("g-admins".into());
        let claims: Map<String, Value> = serde_json::from_value(json!({
            "oid": "1234", "preferred_username": "bob@contoso.com", "groups": ["x", "g-admins"]
        }))
        .unwrap();
        let id = Identity::from_claims(&config, "https://idp", &claims).unwrap();
        assert_eq!(id.subject, "1234");
        assert_eq!(id.username, "bob@contoso.com");
        assert_eq!(id.admin, Some(true));
        let claims: Map<String, Value> =
            serde_json::from_value(json!({ "oid": "1234", "groups": ["x"] })).unwrap();
        let id = Identity::from_claims(&config, "https://idp", &claims).unwrap();
        assert_eq!(id.admin, Some(false));
        assert_eq!(id.username, "1234");
        let claims: Map<String, Value> = serde_json::from_value(json!({ "sub": "1" })).unwrap();
        assert!(Identity::from_claims(&config, "https://idp", &claims).is_err());
    }
}
