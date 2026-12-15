//! Authentication: SRP login, sessions, tokens, cookies, session forking.

pub mod devices;
pub mod extract;
pub mod forks;
pub mod login;
pub mod oidc;
pub mod sessions;
pub mod twofa;

pub use extract::{AuthUser, MaybeSession, Session};

use axum::{
    Router,
    routing::{delete, get, post, put},
};

use crate::app::AppState;

pub fn routes() -> Router<AppState> {
    let mut r = Router::new();
    // Clients use both the legacy `auth/v4/*` and the `core/v4/auth/*` prefix.
    for prefix in ["/auth/v4", "/core/v4/auth"] {
        r = r
            .route(&format!("{prefix}/info"), post(login::info))
            .route(&format!("{prefix}/modulus"), get(login::modulus))
            .route(prefix, post(login::auth).delete(sessions::logout))
            .route(&format!("{prefix}/2fa"), post(twofa::submit_2fa))
            .route(&format!("{prefix}/refresh"), post(sessions::refresh))
            .route(&format!("{prefix}/cookies"), post(sessions::set_cookies))
            .route(&format!("{prefix}/scopes"), get(sessions::scopes));
    }
    r.route("/auth/refresh", post(sessions::refresh))
        .route(
            "/auth/v4/sessions",
            post(sessions::create_unauth)
                .get(sessions::list)
                .delete(sessions::revoke_others),
        )
        .route("/auth/v4/sessions/local", get(sessions::list_local))
        .route("/auth/v4/sessions/{uid}", delete(sessions::revoke_one))
        .route(
            "/auth/v4/sessions/local/key",
            get(sessions::get_local_key).put(sessions::set_local_key),
        )
        .route(
            "/auth/v4/sessions/forks",
            post(forks::push).get(forks::init_user_code),
        )
        .route("/auth/sessions/forks", get(forks::init_user_code))
        .route(
            "/auth/v4/sessions/forks/code/{code}",
            get(forks::code_location),
        )
        .route("/auth/v4/sessions/forks/{selector}", get(forks::pull))
        .route("/auth/sessions/forks/{selector}", get(forks::pull))
        .route("/core/v4/users/unlock", put(login::unlock_password_scope))
        // Newer account apps unlock 2FA and password changes here; same proof and scope.
        .route("/core/v4/users/password", put(login::unlock_password_scope))
        // OIDC sign-in (browser navigations, see `oidc`).
        .route("/auth/sso/callback", get(oidc::callback))
        .route("/auth/sso/{token}", get(oidc::start))
        // Auth devices of SSO accounts.
        .route(
            "/auth/v4/devices",
            post(devices::create)
                .get(devices::list)
                .delete(devices::delete_others),
        )
        .route(
            "/auth/v4/devices/{id}",
            post(devices::activate)
                .get(devices::get_one)
                .delete(devices::delete_one),
        )
        .route("/auth/v4/devices/{id}/associate", post(devices::associate))
        .route("/auth/v4/devices/{id}/reject", put(devices::reject))
        .route("/auth/v4/devices/{id}/admin", put(devices::ask_admin))
        .route("/core/v4/users/lock", put(sessions::lock_password_scope))
}
