use figment::{
    Figment,
    providers::{Env, Format, Serialized, Toml},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Who may create an account. There is no open self-registration: accounts
/// come from invites or, when configured, from OIDC sign-in.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignupPolicy {
    /// Accounts need an invite code (`leptiq admin invite`, or an emailed invite link).
    Invite,
    /// No invites are accepted; new accounts only come from OIDC sign-in.
    Closed,
}

/// Where the client apps are served.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppLayout {
    /// One host per app: `account.example.com`, `pass.example.com`...
    Subdomain,
    /// One host, one path per app: `leptiq.example.com/account`, `/pass`...
    Path,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Address to listen on.
    pub bind: String,
    /// sqlx database URL: `sqlite://data/leptiq.db?mode=rwc` or `postgres://...`.
    pub database_url: String,
    /// Path prefixes the API is served under. Clients use `/api` on the web
    /// and a bare host for `api.<domain>` style deployments; both work.
    pub base_paths: Vec<String>,
    /// Public URL of this instance (used for links in emails, public links...).
    pub public_url: String,
    /// How the client apps are laid out, for the URLs reported by discovery.
    pub layout: AppLayout,
    /// Explicit client app URLs (`account`, `pass`, `drive`...), overriding
    /// the ones derived from `public_url` and `layout`.
    pub app_urls: BTreeMap<String, String>,
    /// Oldest client versions accepted, by client name as sent in
    /// `x-pm-appversion` (e.g. `"web-pass-extension" = "1.44.0"`).
    pub min_client_versions: BTreeMap<String, String>,
    /// Where users get help; shown by clients instead of Proton's support pages.
    pub support_url: Option<String>,
    /// The mail domain users get addresses on (`user@<mail_domain>`).
    pub mail_domain: String,
    pub signup: SignupPolicy,
    /// Reject requests without an `x-pm-appversion` header (like Proton does).
    pub require_app_version: bool,
    /// Optional path to an armored, clearsigned SRP modulus. Defaults to the
    /// publicly known modulus signed by Proton, which unmodified clients accept.
    pub srp_modulus_file: Option<String>,
    /// The armored public key that signed `srp_modulus_file`. Required with it:
    /// clients show it to the user, who decides whether to trust it.
    pub srp_modulus_key_file: Option<String>,
    /// Directory for attachments and other blobs.
    pub data_dir: String,
    /// Access token lifetime in seconds.
    pub access_token_ttl: i64,
    /// Refresh token lifetime in seconds.
    pub refresh_token_ttl: i64,
    /// Secret used for HMAC signatures (alias suffixes, ...). Generated if empty.
    pub secret_key: String,
    /// Allowed CORS origins ("*" for any).
    pub cors_origins: Vec<String>,
    /// Per-user storage quota (attachments, files...), in bytes.
    pub storage_quota_bytes: i64,
    /// Outbound mail relay, shared by all products.
    pub smtp: SmtpConfig,
    /// Sign-in with an OpenID Connect provider (Entra ID, Keycloak...).
    pub oidc: OidcConfig,
    /// WebAuthn relying party id (usually the parent domain of account/pass apps).
    pub webauthn_rp_id: String,
    /// Product sections (`[pass]`, ...), read by each product with
    /// [`Config::section`].
    #[serde(flatten)]
    pub sections: Map<String, Value>,
}

/// How OIDC accounts unlock their encryption keys.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OidcKeyMode {
    /// Users set a vault password, like a password account's second
    /// password. They can also approve new devices from their own trusted
    /// devices. Zero-knowledge.
    Password,
    /// The server keeps a random secret per user and releases it after OIDC
    /// sign-in: users never type a vault password. NOT zero-knowledge:
    /// whoever runs the server can decrypt these accounts.
    Server,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OidcConfig {
    pub enabled: bool,
    /// Shown on the sign-in button ("Sign in with <name>").
    pub name: String,
    /// The provider's issuer URL; its `/.well-known/openid-configuration`
    /// is read at startup. Entra ID: `https://login.microsoftonline.com/<tenant>/v2.0`.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: Vec<String>,
    /// Claim that identifies a user for good (Entra ID: `oid`).
    pub subject_claim: String,
    /// Claim used to pick the username of a new account.
    pub username_claim: String,
    /// Claim listing the user's group IDs.
    pub groups_claim: String,
    /// Members of this group are instance admins (checked at every sign-in,
    /// unless an admin set the user's status by hand).
    pub admin_group: Option<String>,
    pub key_mode: OidcKeyMode,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name: "SSO".into(),
            issuer: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            subject_claim: "sub".into(),
            username_claim: "preferred_username".into(),
            groups_claim: "groups".into(),
            admin_group: None,
            key_mode: OidcKeyMode::Password,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpConfig {
    /// Outbound relay host. Empty disables sending mail (codes are logged instead).
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub from: String,
    /// "starttls", "tls" or "none".
    pub security: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0:8080".into(),
            database_url: "sqlite://leptiq.db?mode=rwc".into(),
            base_paths: vec!["/api".into(), "".into()],
            public_url: "http://localhost:8080".into(),
            layout: AppLayout::Subdomain,
            app_urls: BTreeMap::new(),
            min_client_versions: BTreeMap::new(),
            support_url: None,
            mail_domain: "leptiq.local".into(),
            signup: SignupPolicy::Invite,
            require_app_version: true,
            srp_modulus_file: None,
            srp_modulus_key_file: None,
            data_dir: "data".into(),
            access_token_ttl: 24 * 3600,
            refresh_token_ttl: 180 * 24 * 3600,
            secret_key: String::new(),
            cors_origins: vec!["*".into()],
            storage_quota_bytes: 10 * 1024 * 1024 * 1024,
            smtp: SmtpConfig {
                host: String::new(),
                port: 587,
                username: String::new(),
                password: String::new(),
                from: "leptiq@localhost".into(),
                security: "starttls".into(),
            },
            oidc: OidcConfig::default(),
            webauthn_rp_id: "localhost".into(),
            sections: Map::new(),
        }
    }
}

impl Config {
    /// A product's own config section (e.g. `[pass]`); missing keys take the
    /// section type's defaults.
    pub fn section<T: DeserializeOwned>(&self, name: &str) -> anyhow::Result<T> {
        let value = self
            .sections
            .get(name)
            .cloned()
            .unwrap_or(Value::Object(Map::new()));
        serde_json::from_value(value).map_err(|e| anyhow::anyhow!("invalid [{name}] config: {e}"))
    }

    /// Replaces a product's config section (mostly for tests).
    pub fn set_section(&mut self, name: &str, value: impl Serialize) {
        let value = serde_json::to_value(value).expect("serializable config section");
        self.sections.insert(name.to_string(), value);
    }

    /// The API root clients use: `public_url` under the first non-empty base path.
    pub fn api_url(&self) -> String {
        let base = self
            .base_paths
            .iter()
            .map(|b| b.trim_end_matches('/'))
            .find(|b| !b.is_empty())
            .unwrap_or("");
        format!("{}{base}", self.public_url.trim_end_matches('/'))
    }

    /// URL of a client app (`account`, `pass`, `drive`...): from `app_urls`,
    /// else derived from `public_url`:
    /// - `layout = "subdomain"`: `<app>.<parent domain>` (`https://pass.example.com`
    ///   gives `https://account.example.com`); a host without a subdomain
    ///   (`example.com`, an IP) is used as the parent itself.
    /// - `layout = "path"`: `<public_url>/<app>`.
    pub fn app_url(&self, app: &str) -> String {
        if let Some(url) = self.app_urls.get(app) {
            return url.trim_end_matches('/').to_string();
        }
        let public = self.public_url.trim_end_matches('/');
        if self.layout == AppLayout::Path {
            return format!("{public}/{app}");
        }
        let Ok(mut url) = url::Url::parse(public) else {
            return public.to_string();
        };
        let Some(url::Host::Domain(host)) = url.host() else {
            return public.to_string();
        };
        let parent = match host.split_once('.') {
            Some((_, rest)) if rest.contains('.') => rest.to_string(),
            _ => host.to_string(),
        };
        if url.set_host(Some(&format!("{app}.{parent}"))).is_err() {
            return public.to_string();
        }
        url.set_path("");
        url.as_str().trim_end_matches('/').to_string()
    }

    pub fn load(path: &str) -> anyhow::Result<Self> {
        let config: Config = Figment::from(Serialized::defaults(Config::default()))
            .merge(Toml::file(path))
            .merge(Env::prefixed("LEPTIQ_").split("__"))
            .extract()?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_public(url: &str) -> Config {
        Config {
            public_url: url.into(),
            ..Config::default()
        }
    }

    #[test]
    fn subdomain_layout() {
        let c = with_public("https://pass.example.com/");
        assert_eq!(c.app_url("account"), "https://account.example.com");
        assert_eq!(c.api_url(), "https://pass.example.com/api");
        let c = with_public("https://pass.example.test:8443");
        assert_eq!(c.app_url("drive"), "https://drive.example.test:8443");
        // No subdomain: the host is the parent domain.
        assert_eq!(
            with_public("https://example.com").app_url("account"),
            "https://account.example.com"
        );
        // An IP cannot have subdomains: everything is on it.
        assert_eq!(
            with_public("https://10.0.0.2:8443").app_url("account"),
            "https://10.0.0.2:8443"
        );
    }

    #[test]
    fn path_layout_and_overrides() {
        let mut c = with_public("https://leptiq.example.com/");
        c.layout = AppLayout::Path;
        assert_eq!(c.app_url("pass"), "https://leptiq.example.com/pass");
        c.app_urls
            .insert("account".into(), "https://login.example.org/".into());
        assert_eq!(c.app_url("account"), "https://login.example.org");
    }

    #[test]
    fn open_signup_is_gone() {
        let err = Figment::from(Serialized::defaults(Config::default()))
            .merge(Toml::string(r#"signup = "open""#))
            .extract::<Config>()
            .unwrap_err();
        assert!(err.to_string().contains("open"), "{err}");
    }
}
