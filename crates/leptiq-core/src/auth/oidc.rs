//! Sign-in with an OpenID Connect provider (Entra ID, Keycloak...).
//!
//! The provider is the gatekeeper: anyone it authenticates gets an account
//! on first sign-in. Members of `oidc.admin_group` are instance admins.

use serde_json::{Value, json};

use crate::{app::AppState, config::OidcKeyMode};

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
