//! OIDC sign-in against an in-process fake provider: Proton's SSO API shapes
//! (`auth/info` intents, `auth/sso/*`, `SSOResponseToken`, `SsoReauthToken`),
//! account provisioning, admin group sync, key modes and auth devices.

mod common;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    Form, Json, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use clap::Parser;
use common::{Client, TestServer, server_with, unique};
use leptiq::admin::AdminCommand;
use leptiq_core::config::OidcKeyMode;
use proton_srp::{RPGPVerifier, SRPAuth, SrpHashVersion};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const CLIENT_ID: &str = "leptiq-test";
const CLIENT_SECRET: &str = "s3cret";
/// Test-only RSA key of the fake provider.
const KEY_PEM: &str = include_str!("fixtures/oidc-test-key.pem");
const KEY_N: &str = "5-23CJ3V0L_mSQdRg0rNI6pM_XYdxTeRvQ-gEp23bCWFeInM8AA3Tj0xUcxafNQszGZKRS1i8mVP3KXZUUutSW8vkjdvEvgCjsFAW_2534wPucW3WCgg_xPeqs03xqKylYrHF7jNUgIF27Et2kLUvY3SYdq4bqAYMm6pbp3DDGKV_fZar8PGG8wSsVlZBFqNKWuOeufPIbKq-XvNykTWeXvW8QmiKnY7LpSsj-fJr1FVSFXem5_Qkrk8Ik9dl308hp93MJbfAoARF9rDxaZRI7sD-eCfklTzQrbrZuMbLTk6d8O0V5xlNbmUIgGDCgA4UU8FGF2dEF6hMrPm5wU13w";

// --- Fake OIDC provider ---------------------------------------------------

#[derive(Default)]
struct IdpState {
    /// Claims of the next sign-in (on top of iss/aud/exp/iat/nonce).
    claims: Value,
    /// Overrides of the standard claims, to test their checks.
    tamper: HashMap<String, Value>,
    /// Signs with this key ID instead of the published one.
    kid: Option<String>,
    /// code -> (nonce, code_challenge, redirect_uri)
    codes: HashMap<String, (String, String, String)>,
    /// Query of the last authorization request.
    last_authorize: HashMap<String, String>,
}

#[derive(Clone)]
struct Idp {
    base: String,
    state: Arc<Mutex<IdpState>>,
}

impl Idp {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/realms/test", listener.local_addr().unwrap());
        let idp = Idp {
            base: base.clone(),
            state: Arc::default(),
        };
        let router = Router::new()
            .route(
                "/realms/test/.well-known/openid-configuration",
                get(metadata),
            )
            .route("/realms/test/authorize", get(authorize))
            .route("/realms/test/token", post(token))
            .route("/realms/test/jwks", get(jwks))
            .with_state(idp.clone());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        idp
    }

    fn sign_in_as(&self, claims: Value) {
        let mut s = self.state.lock().unwrap();
        s.claims = claims;
        s.tamper.clear();
        s.kid = None;
    }

    fn tamper(&self, claim: &str, value: Value) {
        self.state
            .lock()
            .unwrap()
            .tamper
            .insert(claim.into(), value);
    }
}

async fn metadata(State(idp): State<Idp>) -> Json<Value> {
    let b = &idp.base;
    Json(json!({
        "issuer": b,
        "authorization_endpoint": format!("{b}/authorize"),
        "token_endpoint": format!("{b}/token"),
        "jwks_uri": format!("{b}/jwks"),
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }))
}

/// Auto-approves: straight back to the client with a code.
async fn authorize(State(idp): State<Idp>, Query(q): Query<HashMap<String, String>>) -> Response {
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["code_challenge_method"], "S256");
    let code = leptiq_core::util::new_token(16);
    let mut s = idp.state.lock().unwrap();
    s.codes.insert(
        code.clone(),
        (
            q["nonce"].clone(),
            q["code_challenge"].clone(),
            q["redirect_uri"].clone(),
        ),
    );
    s.last_authorize = q.clone();
    let mut url = url::Url::parse(&q["redirect_uri"]).unwrap();
    url.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q["state"]);
    (StatusCode::FOUND, [("location", url.to_string())]).into_response()
}

async fn token(
    State(idp): State<Idp>,
    headers: HeaderMap,
    Form(f): Form<HashMap<String, String>>,
) -> Response {
    let err = |e: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    // client_secret_basic
    let basic = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .map(|v| String::from_utf8(STANDARD.decode(v).unwrap()).unwrap());
    if basic.as_deref() != Some(&format!("{CLIENT_ID}:{CLIENT_SECRET}"))
        && (f.get("client_id").map(String::as_str) != Some(CLIENT_ID)
            || f.get("client_secret").map(String::as_str) != Some(CLIENT_SECRET))
    {
        return err("invalid_client");
    }
    let mut s = idp.state.lock().unwrap();
    let Some((nonce, challenge, redirect_uri)) = s.codes.remove(&f["code"]) else {
        return err("invalid_grant");
    };
    if f["redirect_uri"] != redirect_uri
        || URL_SAFE_NO_PAD.encode(Sha256::digest(f["code_verifier"].as_bytes())) != challenge
    {
        return err("invalid_grant");
    }
    let now = leptiq_core::util::now();
    let mut claims = json!({
        "iss": idp.base, "aud": CLIENT_ID, "exp": now + 300, "iat": now, "nonce": nonce,
    });
    for (k, v) in s.claims.as_object().unwrap() {
        claims[k] = v.clone();
    }
    for (k, v) in &s.tamper {
        claims[k] = v.clone();
    }
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(s.kid.clone().unwrap_or_else(|| "k1".into()));
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(KEY_PEM.as_bytes()).unwrap();
    let id_token = jsonwebtoken::encode(&header, &claims, &key).unwrap();
    Json(json!({ "access_token": "at", "token_type": "Bearer", "id_token": id_token }))
        .into_response()
}

async fn jwks() -> Json<Value> {
    Json(json!({ "keys": [
        { "kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256", "n": KEY_N, "e": "AQAB" }
    ] }))
}

// --- Helpers ------------------------------------------------------------------

async fn oidc_server(idp: &Idp, key_mode: OidcKeyMode) -> TestServer {
    let issuer = idp.base.clone();
    server_with(move |c| {
        c.oidc.enabled = true;
        c.oidc.name = "Test IdP".into();
        c.oidc.issuer = issuer;
        c.oidc.client_id = CLIENT_ID.into();
        c.oidc.client_secret = CLIENT_SECRET.into();
        c.oidc.admin_group = Some("admins".into());
        c.oidc.key_mode = key_mode;
    })
    .await
}

/// A client with an unauthenticated session, like the account app before sign-in.
async fn unauth_client(server: &TestServer) -> Client {
    let mut c = Client::new(server);
    let s = c.post("auth/v4/sessions", json!({})).await;
    c.uid = Some(s["UID"].as_str().unwrap().into());
    c.access = Some(s["AccessToken"].as_str().unwrap().into());
    c
}

fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// The browser tab: `auth/sso/<token>` → provider → callback. Returns the
/// final redirect, or the callback's (status, error page).
async fn browser_flow(server: &TestServer, challenge: &str) -> Result<url::Url, (u16, String)> {
    let b = browser();
    let r = b
        .get(format!("{}/auth/sso/{challenge}", server.base))
        .send()
        .await
        .unwrap();
    if r.status() != 302 {
        return Err((r.status().as_u16(), r.text().await.unwrap()));
    }
    let to_idp = r.headers()["location"].to_str().unwrap().to_string();
    let r = b.get(&to_idp).send().await.unwrap();
    assert_eq!(r.status(), 302, "provider did not redirect");
    let callback = r.headers()["location"].to_str().unwrap().to_string();
    assert!(callback.starts_with(&format!("{}/auth/sso/callback?", server.base)));
    let r = b.get(&callback).send().await.unwrap();
    if r.status() != 302 {
        return Err((r.status().as_u16(), r.text().await.unwrap()));
    }
    Ok(url::Url::parse(r.headers()["location"].to_str().unwrap()).unwrap())
}

fn fragment(url: &url::Url) -> HashMap<String, String> {
    url::form_urlencoded::parse(url.fragment().unwrap_or_default().as_bytes())
        .into_owned()
        .collect()
}

async fn challenge(c: &Client, username: &str, intent: &str) -> String {
    let info = c
        .post(
            "core/v4/auth/info",
            json!({ "Username": username, "Intent": intent }),
        )
        .await;
    info["SSOChallengeToken"].as_str().unwrap().to_string()
}

/// Runs the browser part of a sign-in and returns the `SSOResponseToken`.
async fn response_token(server: &TestServer, idp: &Idp, c: &Client, claims: Value) -> String {
    let token = challenge(c, "", "SSO").await;
    idp.sign_in_as(claims);
    let url = browser_flow(server, &token).await.unwrap();
    assert_eq!(url.path(), "/sso/login");
    let f = fragment(&url);
    assert_eq!(f.get("uid"), c.uid.as_ref());
    f["token"].clone()
}

/// A full sign-in, like the account app: returns the signed-in client and
/// the `auth` response.
async fn sso_sign_in(server: &TestServer, idp: &Idp, claims: Value) -> (Client, Value) {
    let mut c = unauth_client(server).await;
    let token = response_token(server, idp, &c, claims).await;
    let resp = c
        .post(
            "core/v4/auth",
            json!({ "SSOResponseToken": token, "PersistentCookies": 0 }),
        )
        .await;
    assert_eq!(
        resp["UID"],
        c.uid.clone().unwrap(),
        "session upgraded in place"
    );
    c.access = Some(resp["AccessToken"].as_str().unwrap().into());
    c.user_id = Some(resp["UserID"].as_str().unwrap().into());
    (c, resp)
}

fn claims(sub: &str, username: &str, groups: &[&str]) -> Value {
    json!({ "sub": sub, "preferred_username": username, "name": "Test User", "groups": groups })
}

async fn is_admin(server: &TestServer, user_id: &str) -> bool {
    let (v,): (i64,) = sqlx::query_as("SELECT is_admin FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    v == 1
}

async fn admin_cli(server: &TestServer, args: &[&str]) {
    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        cmd: AdminCommand,
    }
    let cli = Cli::try_parse_from(std::iter::once("admin").chain(args.iter().copied())).unwrap();
    leptiq::admin::run(&server.state, cli.cmd).await.unwrap();
}

// --- Tests --------------------------------------------------------------------

#[tokio::test]
async fn first_sign_in_creates_account_and_returning_user_signs_in() {
    let idp = Idp::start().await;
    let server = oidc_server(&idp, OidcKeyMode::Password).await;
    let sub = unique("sub-");
    let name = unique("alice");
    let (c, resp) = sso_sign_in(
        &server,
        &idp,
        claims(&sub, &format!("{name}@corp.example"), &[]),
    )
    .await;
    assert_eq!(resp["PasswordMode"], 1);
    assert_eq!(resp["2FA"]["Enabled"], 0);
    assert!(resp.get("ServerProof").is_none());
    assert!(resp.get("LeptiqVaultSecret").is_none(), "password key mode");
    assert!(resp["Scope"].as_str().unwrap().contains("full"));

    let user = c.get("core/v4/users").await["User"].clone();
    assert_eq!(user["Name"], name.to_lowercase());
    assert_eq!(user["DisplayName"], "Test User");
    assert_eq!(user["Flags"]["sso"], true);
    assert_eq!(user["Keys"].as_array().unwrap().len(), 0);
    let addresses = c.get("core/v4/addresses").await;
    assert_eq!(
        addresses["Addresses"][0]["Email"],
        format!("{}@example.test", name.to_lowercase())
    );
    // The provider's request: PKCE, nonce, configured scopes.
    {
        let s = idp.state.lock().unwrap();
        let q = &s.last_authorize;
        assert_eq!(q["scope"], "openid profile email");
        assert_eq!(
            q["redirect_uri"],
            format!("{}/auth/sso/callback", server.base)
        );
        assert!(!q.contains_key("prompt"));
    }

    // The account app's SSO key setup: a private member, with an organization to show.
    let unpriv = c.get("core/v4/members/me/unprivatize").await;
    assert_eq!(unpriv["PrivateIntent"], true);
    assert_eq!(unpriv["OrgPublicKey"], Value::Null);
    let org = c.get("core/v4/organizations").await;
    assert_eq!(org["Organization"]["Name"], "Test IdP");

    // Returning user: same account, no new one.
    let (c2, resp2) = sso_sign_in(&server, &idp, claims(&sub, "renamed@corp.example", &[])).await;
    assert_eq!(resp2["UserID"], resp["UserID"]);
    assert_eq!(
        c2.get("core/v4/users").await["User"]["Name"],
        name.to_lowercase()
    );
    // Existing OIDC user by name: Auto finds SSO, Proton (password) is refused.
    let anon = unauth_client(&server).await;
    let info = anon
        .post(
            "core/v4/auth/info",
            json!({ "Username": name, "Intent": "Auto" }),
        )
        .await;
    assert!(info["SSOChallengeToken"].is_string());
    let r = anon
        .req(
            "POST",
            "core/v4/auth/info",
            Some(json!({ "Username": name, "Intent": "Proton" })),
        )
        .await;
    assert_eq!(r.body["Code"], 8100, "{}", r.body);
    // Password users don't see an organization.
    let pw = Client::signup(&server, &unique("pw"), "pw-password").await;
    assert_eq!(
        pw.get("core/v4/organizations").await["Organization"],
        Value::Null
    );
}

#[tokio::test]
async fn username_conflicts_get_a_suffix() {
    let idp = Idp::start().await;
    let server = oidc_server(&idp, OidcKeyMode::Password).await;
    let name = unique("carol");
    Client::signup(&server, &name, "carol-password").await;
    let (c, _) = sso_sign_in(&server, &idp, claims(&unique("s"), &name, &[])).await;
    assert_eq!(
        c.get("core/v4/users").await["User"]["Name"],
        format!("{}1", name.to_lowercase())
    );
    let (c, _) = sso_sign_in(&server, &idp, claims(&unique("s"), &name, &[])).await;
    assert_eq!(
        c.get("core/v4/users").await["User"]["Name"],
        format!("{}2", name.to_lowercase())
    );
    // Odd characters are cleaned up.
    let raw = format!("{} Ünïcode!", unique("Dave"));
    let (c, _) = sso_sign_in(&server, &idp, claims(&unique("s"), &raw, &[])).await;
    let got = c.get("core/v4/users").await["User"]["Name"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(leptiq_core::core::users::valid_username(&got), "{got}");
}

#[tokio::test]
async fn admin_group_and_manual_override() {
    let idp = Idp::start().await;
    let server = oidc_server(&idp, OidcKeyMode::Password).await;
    let sub = unique("sub-");
    let name = unique("erin");
    let (c, _) = sso_sign_in(&server, &idp, claims(&sub, &name, &["staff", "admins"])).await;
    let user_id = c.user_id.clone().unwrap();
    assert!(is_admin(&server, &user_id).await, "group grants admin");
    sso_sign_in(&server, &idp, claims(&sub, &name, &["staff"])).await;
    assert!(
        !is_admin(&server, &user_id).await,
        "leaving the group revokes it"
    );

    // A manual grant wins over the group...
    let lname = name.to_lowercase();
    admin_cli(&server, &["set-admin", &lname]).await;
    assert!(is_admin(&server, &user_id).await);
    sso_sign_in(&server, &idp, claims(&sub, &name, &[])).await;
    assert!(is_admin(&server, &user_id).await, "override kept");
    // ...and so does a manual revoke.
    admin_cli(&server, &["set-admin", &lname, "--admin=false"]).await;
    sso_sign_in(&server, &idp, claims(&sub, &name, &["admins"])).await;
    assert!(!is_admin(&server, &user_id).await, "override kept");
    // Clearing the override follows the group again at the next sign-in.
    admin_cli(&server, &["clear-admin-override", &lname]).await;
    sso_sign_in(&server, &idp, claims(&sub, &name, &["admins"])).await;
    assert!(is_admin(&server, &user_id).await);
}

#[tokio::test]
async fn password_and_sso_accounts_stay_apart() {
    let idp = Idp::start().await;
    let server = oidc_server(&idp, OidcKeyMode::Password).await;
    // Password account: SSO intent is refused with "switch to SRP".
    let name = unique("frank");
    Client::signup(&server, &name, "frank-password").await;
    let anon = unauth_client(&server).await;
    let r = anon
        .req(
            "POST",
            "core/v4/auth/info",
            Some(json!({ "Username": name, "Intent": "SSO" })),
        )
        .await;
    assert_eq!(r.body["Code"], 8101, "{}", r.body);
    // Unknown user: Auto keeps the SRP decoy, SSO starts a sign-in.
    let ghost = unique("ghost");
    let info = anon
        .post(
            "core/v4/auth/info",
            json!({ "Username": ghost, "Intent": "Auto" }),
        )
        .await;
    assert!(info["Modulus"].is_string() && info.get("SSOChallengeToken").is_none());
    let info = anon
        .post(
            "core/v4/auth/info",
            json!({ "Username": ghost, "Intent": "SSO" }),
        )
        .await;
    assert!(info["SSOChallengeToken"].is_string());

    // OIDC account: SRP is refused, even with a verifier stored by keys/setup.
    let (c, _) = sso_sign_in(&server, &idp, claims(&unique("s"), &unique("gina"), &[])).await;
    let user = c.get("core/v4/users").await["User"].clone();
    let uname = user["Name"].as_str().unwrap().to_string();
    let m = c.get("core/v4/auth/modulus").await;
    let verifier: proton_srp::SRPVerifierB64 = SRPAuth::generate_verifier(
        &RPGPVerifier::default(),
        "backup-password",
        None,
        m["Modulus"].as_str().unwrap(),
    )
    .unwrap()
    .into();
    sqlx::query("UPDATE users SET srp_salt = $1, srp_verifier = $2 WHERE id = $3")
        .bind(&verifier.salt)
        .bind(&verifier.verifier)
        .bind(c.user_id.as_ref().unwrap())
        .execute(&server.state.db)
        .await
        .unwrap();
    let ch = server.state.modulus.challenge(&verifier.verifier).unwrap();
    let srp_session =
        leptiq_core::auth::login::store_challenge(&server.state, "login", &uname, &ch)
            .await
            .unwrap();
    let auth = SRPAuth::new(
        &RPGPVerifier::default(),
        None,
        "backup-password",
        SrpHashVersion::V4,
        &verifier.salt,
        server.state.modulus.signed.as_str(),
        &ch.server_ephemeral,
    )
    .unwrap();
    let proofs: proton_srp::SRPProofB64 = auth.generate_proofs().unwrap().into();
    let r = anon
        .req(
            "POST",
            "core/v4/auth",
            Some(json!({
                "Username": uname, "ClientEphemeral": proofs.client_ephemeral,
                "ClientProof": proofs.client_proof, "SRPSession": srp_session,
            })),
        )
        .await;
    assert_eq!(r.body["Code"], 8002, "{}", r.body);

    // With OIDC off, SSO is not offered.
    let plain = common::server().await;
    let anon = unauth_client(&plain).await;
    let r = anon
        .req(
            "POST",
            "core/v4/auth/info",
            Some(json!({ "Username": "x", "Intent": "SSO" })),
        )
        .await;
    assert_eq!(r.body["Code"], 2011, "{}", r.body);
}

#[tokio::test]
async fn response_token_is_single_use_bound_and_expires() {
    let idp = Idp::start().await;
    let server = oidc_server(&idp, OidcKeyMode::Password).await;
    let sub = unique("sub-");
    let name = unique("hank");
    let c = unauth_client(&server).await;
    let token = response_token(&server, &idp, &c, claims(&sub, &name, &[])).await;
    // Another session cannot use it.
    let other = unauth_client(&server).await;
    let body = json!({ "SSOResponseToken": token, "PersistentCookies": 0 });
    let r = other.req("POST", "core/v4/auth", Some(body.clone())).await;
    assert_eq!((r.status, r.body["Code"].clone()), (422, json!(2011)));
    assert!(r.body["Error"].is_string());
    // Used up by that attempt.
    let r = c.req("POST", "core/v4/auth", Some(body)).await;
    assert_eq!(r.body["Code"], 2011);

    let token = response_token(&server, &idp, &c, claims(&sub, &name, &[])).await;
    let body = json!({ "SSOResponseToken": token, "PersistentCookies": 0 });
    c.post("core/v4/auth", body.clone()).await;
    let r = c.req("POST", "core/v4/auth", Some(body)).await;
    assert_eq!(r.body["Code"], 2011, "single use");

    let c = unauth_client(&server).await;
    let token = response_token(&server, &idp, &c, claims(&sub, &name, &[])).await;
    sqlx::query("UPDATE oidc_tokens SET expires = $1")
        .bind(leptiq_core::util::now() - 1)
        .execute(&server.state.db)
        .await
        .unwrap();
    let r = c
        .req(
            "POST",
            "core/v4/auth",
            Some(json!({ "SSOResponseToken": token })),
        )
        .await;
    assert_eq!(r.body["Code"], 2011, "expired");

    // Native clients without a session get a new one.
    let c = Client::new(&server);
    let info = c
        .post(
            "core/v4/auth/info",
            json!({ "Username": "", "Intent": "SSO" }),
        )
        .await;
    idp.sign_in_as(claims(&sub, &name, &[]));
    let url = browser_flow(&server, info["SSOChallengeToken"].as_str().unwrap())
        .await
        .unwrap();
    let f = fragment(&url);
    assert!(!f.contains_key("uid"));
    let resp = c
        .post("core/v4/auth", json!({ "SSOResponseToken": f["token"] }))
        .await;
    assert!(resp["AccessToken"].is_string());
}

#[tokio::test]
async fn id_token_and_state_are_checked() {
    let idp = Idp::start().await;
    let server = oidc_server(&idp, OidcKeyMode::Password).await;
    let c = unauth_client(&server).await;
    let cases: Vec<(&str, Value, &str)> = vec![
        ("nonce", json!("not-the-nonce"), "nonce"),
        ("aud", json!("someone-else"), "invalid id token"),
        ("iss", json!("https://evil.example"), "invalid id token"),
        ("exp", json!(1000), "invalid id token"),
    ];
    for (claim, value, expected) in cases {
        let token = challenge(&c, "", "SSO").await;
        idp.sign_in_as(claims(&unique("s"), &unique("ivy"), &[]));
        idp.tamper(claim, value);
        let (status, page) = browser_flow(&server, &token).await.unwrap_err();
        assert_eq!(status, 502, "{claim}");
        assert!(page.to_lowercase().contains(expected), "{claim}: {page}");
    }
    // A token signed with an unknown key.
    let token = challenge(&c, "", "SSO").await;
    idp.sign_in_as(claims(&unique("s"), &unique("ivy"), &[]));
    idp.state.lock().unwrap().kid = Some("k2".into());
    let (status, page) = browser_flow(&server, &token).await.unwrap_err();
    assert_eq!(status, 502);
    assert!(page.contains("unknown key"), "{page}");
    // No account was created by any of these.
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users WHERE name LIKE 'ivy%'")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(n, 0);

    // Unknown state, and a replayed callback.
    let b = browser();
    let r = b
        .get(format!(
            "{}/auth/sso/callback?code=x&state=nope",
            server.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let token = challenge(&c, "", "SSO").await;
    idp.sign_in_as(claims(&unique("s"), &unique("jack"), &[]));
    let r = b
        .get(format!("{}/auth/sso/{token}", server.base))
        .send()
        .await
        .unwrap();
    let r = b
        .get(r.headers()["location"].to_str().unwrap())
        .send()
        .await
        .unwrap();
    let callback = r.headers()["location"].to_str().unwrap().to_string();
    assert_eq!(b.get(&callback).send().await.unwrap().status(), 302);
    assert_eq!(b.get(&callback).send().await.unwrap().status(), 400);
    // A challenge link works once.
    let r = b
        .get(format!("{}/auth/sso/{token}", server.base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    // Only this instance's apps are redirect targets.
    let token = challenge(&c, "", "SSO").await;
    let r = b
        .get(format!(
            "{}/auth/sso/{token}?FinalRedirectBaseUrl=https://evil.example",
            server.base
        ))
        .send()
        .await
        .unwrap();
    let r = b
        .get(r.headers()["location"].to_str().unwrap())
        .send()
        .await
        .unwrap();
    let r = b
        .get(r.headers()["location"].to_str().unwrap())
        .send()
        .await
        .unwrap();
    let to = r.headers()["location"].to_str().unwrap();
    assert!(
        to.starts_with(&format!(
            "{}/sso/login#",
            server.base.trim_end_matches("/api")
        )),
        "{to}"
    );
}

#[tokio::test]
async fn server_key_mode_returns_a_stable_vault_secret() {
    let idp = Idp::start().await;
    let server = oidc_server(&idp, OidcKeyMode::Server).await;
    let sub = unique("sub-");
    let (_, first) = sso_sign_in(&server, &idp, claims(&sub, &unique("kate"), &[])).await;
    let secret = first["LeptiqVaultSecret"].as_str().unwrap().to_string();
    assert_eq!(STANDARD.decode(&secret).unwrap().len(), 32);
    let (_, again) = sso_sign_in(&server, &idp, claims(&sub, "kate", &[])).await;
    assert_eq!(again["LeptiqVaultSecret"], secret.as_str());
    let (_, other) = sso_sign_in(&server, &idp, claims(&unique("s"), &unique("leo"), &[])).await;
    assert_ne!(other["LeptiqVaultSecret"], secret.as_str());
}

#[tokio::test]
async fn auth_devices_setup_approval_and_rejection() {
    let idp = Idp::start().await;
    let server = oidc_server(&idp, OidcKeyMode::Password).await;
    let sub = unique("sub-");
    let name = unique("mia");
    let (a, _) = sso_sign_in(&server, &idp, claims(&sub, &name, &[])).await;

    // First sign-in: the device, then keys/setup with its EncryptedSecret.
    let dev_a = a
        .post(
            "auth/v4/devices",
            json!({ "Name": "Firefox, Linux", "ConfirmationCodeVersion": 1 }),
        )
        .await["AuthDevice"]
        .clone();
    assert_eq!(dev_a["State"], 0);
    let token_a = dev_a["DeviceToken"].as_str().unwrap().to_string();
    let address_id = a.get("core/v4/addresses").await["Addresses"][0]["ID"]
        .as_str()
        .unwrap()
        .to_string();
    let (user_key, _) = common::gen_key(&name);
    let (addr_key, _) = common::gen_key(&name);
    let m = a.get("core/v4/auth/modulus").await;
    a.post(
        "core/v4/keys/setup",
        json!({
            "PrimaryKey": user_key, "KeySalt": STANDARD.encode([1u8; 16]),
            "AddressKeys": [{ "AddressID": address_id, "PrivateKey": addr_key, "Token": "t", "Signature": "s",
                              "SignedKeyList": { "Data": "[]", "Signature": "x" } }],
            "EncryptedSecret": "secret-for-a",
            "Auth": { "Version": 4, "ModulusID": m["ModulusID"], "Salt": "c2FsdA==", "Verifier": "dmVyaWZpZXI=" },
        }),
    )
    .await;
    let user = a.get("core/v4/users").await["User"].clone();
    assert_eq!(user["Keys"].as_array().unwrap().len(), 1);
    assert_eq!(user["Flags"]["sso"], true);
    let got = a
        .post(
            &format!(
                "auth/v4/devices/{}/associate",
                dev_a["ID"].as_str().unwrap()
            ),
            json!({ "DeviceToken": token_a }),
        )
        .await;
    assert_eq!(got["AuthDevice"]["EncryptedSecret"], "secret-for-a");

    // A new browser asks for approval.
    let (b, _) = sso_sign_in(&server, &idp, claims(&sub, &name, &[])).await;
    let event_id = a.get("core/v4/events/latest").await["EventID"]
        .as_str()
        .unwrap()
        .to_string();
    let dev_b = b
        .post(
            "auth/v4/devices",
            json!({ "Name": "Chrome, macOS", "ActivationToken": "-----BEGIN PGP MESSAGE-----", "ConfirmationCodeVersion": 1 }),
        )
        .await["AuthDevice"]
        .clone();
    let id_b = dev_b["ID"].as_str().unwrap().to_string();
    assert_eq!(dev_b["State"], 2);
    assert_eq!(dev_b["ActivationAddressID"], address_id.as_str());
    let token_b = dev_b["DeviceToken"].as_str().unwrap().to_string();
    let associate_b = |token: String| {
        let b = b.clone();
        let id = id_b.clone();
        async move {
            b.req(
                "POST",
                &format!("auth/v4/devices/{id}/associate"),
                Some(json!({ "DeviceToken": token })),
            )
            .await
        }
    };
    assert_eq!(associate_b(token_b.clone()).await.body["Code"], 10301);
    assert_eq!(associate_b("wrong".into()).await.body["Code"], 10302);

    // The other device sees it (list and event) and approves it.
    let list = a.get("auth/v4/devices").await["AuthDevices"].clone();
    let pending = list
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["ID"] == id_b.as_str())
        .unwrap();
    assert_eq!(pending["State"], 2);
    assert_eq!(pending["DeviceToken"], "", "tokens are not listed");
    let ev = a.get(&format!("core/v4/events/{event_id}")).await;
    assert!(
        ev["AuthDevices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["ID"] == id_b.as_str() && e["AuthDevice"]["State"] == 2),
        "{ev}"
    );
    a.post(
        &format!("auth/v4/devices/{id_b}"),
        json!({ "EncryptedSecret": "secret-for-b" }),
    )
    .await;
    let got = associate_b(token_b.clone()).await.ok();
    assert_eq!(got["AuthDevice"]["ID"], id_b.as_str());
    assert_eq!(got["AuthDevice"]["EncryptedSecret"], "secret-for-b");

    // Admin approval does not exist here.
    let r = b
        .req("PUT", &format!("auth/v4/devices/{id_b}/admin"), None)
        .await;
    assert_eq!(r.body["Code"], 2011);

    // A third browser is rejected.
    let (c, _) = sso_sign_in(&server, &idp, claims(&sub, &name, &[])).await;
    let dev_c = c
        .post(
            "auth/v4/devices",
            json!({ "Name": "Edge", "ActivationToken": "tok", "ConfirmationCodeVersion": 1 }),
        )
        .await["AuthDevice"]
        .clone();
    let id_c = dev_c["ID"].as_str().unwrap();
    a.put(&format!("auth/v4/devices/{id_c}/reject"), json!({}))
        .await;
    let r = c
        .req(
            "POST",
            &format!("auth/v4/devices/{id_c}/associate"),
            Some(json!({ "DeviceToken": dev_c["DeviceToken"] })),
        )
        .await;
    assert_eq!(r.body["Code"], 10303);
    let r = c
        .req(
            "POST",
            "auth/v4/devices/nope/associate",
            Some(json!({ "DeviceToken": "x" })),
        )
        .await;
    assert_eq!(r.body["Code"], 10300);

    // Signing out leaves A's device "signed out"; signing in again on A
    // gets its secret back.
    a.req("DELETE", "core/v4/auth", None).await;
    let d = b
        .get(&format!(
            "auth/v4/devices/{}",
            dev_a["ID"].as_str().unwrap()
        ))
        .await;
    assert_eq!(d["AuthDevice"]["State"], 5);
    let (a2, _) = sso_sign_in(&server, &idp, claims(&sub, &name, &[])).await;
    let got = a2
        .post(
            &format!(
                "auth/v4/devices/{}/associate",
                dev_a["ID"].as_str().unwrap()
            ),
            json!({ "DeviceToken": token_a }),
        )
        .await;
    assert_eq!(got["AuthDevice"]["EncryptedSecret"], "secret-for-a");

    // Forgetting the other devices.
    b.delete("auth/v4/devices", None).await;
    let left = b.get("auth/v4/devices").await["AuthDevices"].clone();
    assert_eq!(left.as_array().unwrap().len(), 1);
    assert_eq!(left[0]["ID"], id_b.as_str());
    b.delete(&format!("auth/v4/devices/{id_b}"), None).await;
    let r = b.req("GET", &format!("auth/v4/devices/{id_b}"), None).await;
    assert_eq!(r.body["Code"], 10300);
}

#[tokio::test]
async fn sso_reauth_grants_password_scope() {
    let idp = Idp::start().await;
    let server = oidc_server(&idp, OidcKeyMode::Password).await;
    let sub = unique("sub-");
    let name = unique("noah");
    let (c, _) = sso_sign_in(&server, &idp, claims(&sub, &name, &[])).await;
    let protected = json!({ "KeySalt": STANDARD.encode([2u8; 16]), "Keys": [] });
    let r = c
        .req("PUT", "core/v4/keys/private", Some(protected.clone()))
        .await;
    assert_eq!(r.body["Code"], 9101, "{}", r.body);
    // Without a token there is no way to unlock: no password.
    let r = c.req("PUT", "core/v4/users/unlock", Some(json!({}))).await;
    assert_eq!(r.body["Code"], 9107);
    // Proton intent (the password modal) says "use SSO".
    let r = c
        .req(
            "POST",
            "core/v4/auth/info",
            Some(json!({ "Intent": "Proton", "ReauthScope": "password" })),
        )
        .await;
    assert_eq!(r.body["Code"], 8100);

    let reauth = |c: Client, sub: String| {
        let server_base = server.base.clone();
        let idp = idp.clone();
        let state = &server;
        async move {
            let info = c
                .post(
                    "core/v4/auth/info",
                    json!({ "Intent": "SSO", "ReauthScope": "password" }),
                )
                .await;
            idp.sign_in_as(claims(&sub, "whatever", &[]));
            let r = browser_flow(state, info["SSOChallengeToken"].as_str().unwrap()).await;
            assert!(server_base.ends_with("/api"));
            r
        }
    };
    let url = reauth(c.clone(), sub.clone()).await.unwrap();
    assert_eq!(url.path(), "/sso/reauth");
    assert_eq!(
        idp.state.lock().unwrap().last_authorize["prompt"],
        "login",
        "re-authentication asks the provider to sign in again"
    );
    let f = fragment(&url);
    assert_eq!(f["uid"], c.uid.clone().unwrap());
    // SSOAuthModal sends the token with the protected request.
    c.put(
        "core/v4/users/unlock",
        json!({ "SsoReauthToken": f["token"] }),
    )
    .await;
    c.put("core/v4/keys/private", protected.clone()).await;
    c.put("core/v4/users/lock", json!({})).await;
    // The token was used up.
    let r = c
        .req(
            "PUT",
            "core/v4/users/unlock",
            Some(json!({ "SsoReauthToken": f["token"] })),
        )
        .await;
    assert_eq!(r.body["Code"], 9107);

    // The token also works directly on the protected request.
    let url = reauth(c.clone(), sub.clone()).await.unwrap();
    let mut body = protected.clone();
    body["SsoReauthToken"] = fragment(&url)["token"].clone().into();
    c.put("core/v4/keys/private", body).await;

    // Another session of the same user cannot use this session's token.
    let (other, _) = sso_sign_in(&server, &idp, claims(&sub, &name, &[])).await;
    let url = reauth(c.clone(), sub.clone()).await.unwrap();
    let r = other
        .req(
            "PUT",
            "core/v4/users/unlock",
            Some(json!({ "SsoReauthToken": fragment(&url)["token"] })),
        )
        .await;
    assert_eq!(r.body["Code"], 9107);

    // Signing in at the provider as someone else does not re-authenticate.
    let (status, page) = reauth(c.clone(), unique("intruder")).await.unwrap_err();
    assert_eq!(status, 403);
    assert!(page.contains("different user"), "{page}");
}
