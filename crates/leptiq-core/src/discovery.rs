//! Server discovery: `GET /.well-known/leptiq`.
//!
//! Clients with a server picker (browser extension, desktop apps) ask the user
//! for a domain and read `https://<domain>/.well-known/leptiq`. The document
//! tells them where the API and each client app live, so no address is built
//! into a client. When leptiq does not answer on that domain, operators copy
//! the document there as a static file or proxy the path to leptiq.

use axum::{Json, extract::State};
use serde_json::{Map, Value, json};

use crate::{app::AppState, config::SignupPolicy, util::ok};

pub const PATH: &str = "/.well-known/leptiq";

pub async fn discovery(State(state): State<AppState>) -> Json<Value> {
    ok(document(&state))
}

/// The discovery document of this instance.
pub fn document(state: &AppState) -> Value {
    let config = &state.config;
    let mut apps = Map::new();
    apps.insert("account".into(), config.app_url("account").into());
    for product in &state.products {
        apps.insert(product.name().into(), config.app_url(product.name()).into());
    }
    json!({
        "Server": "leptiq",
        "Version": env!("CARGO_PKG_VERSION"),
        "MinClientVersions": config.min_client_versions,
        "ApiUrl": config.api_url(),
        "Apps": apps,
        "Products": state.products.iter().map(|p| p.name()).collect::<Vec<_>>(),
        "Signup": {
            "Invite": config.signup == SignupPolicy::Invite,
            "Oidc": crate::auth::oidc::discovery(state),
        },
        "SrpModulusKey": state.modulus.custom_signing_key(),
        "SupportUrl": config.support_url,
    })
}
