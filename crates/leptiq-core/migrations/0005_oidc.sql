-- OIDC sign-in, SSO tokens and auth devices.

-- An account signs in either with a password (SRP) or with the OIDC
-- provider: OIDC accounts have their provider identity here.
ALTER TABLE users ADD COLUMN oidc_issuer TEXT;
ALTER TABLE users ADD COLUMN oidc_subject TEXT;
-- NULL: admin status follows `oidc.admin_group`; 0/1: set by hand
-- (`leptiq admin set-admin`).
ALTER TABLE users ADD COLUMN admin_override BIGINT;
-- `oidc.key_mode = "server"`: the random secret that unlocks the account's
-- keys, released after each OIDC sign-in (base64).
ALTER TABLE users ADD COLUMN vault_secret TEXT;

CREATE UNIQUE INDEX users_oidc ON users(oidc_issuer, oidc_subject);

-- An OIDC sign-in in progress: created by `auth/info` (the SSOChallengeToken),
-- sent to the provider by `auth/sso/<token>`, finished by the callback.
CREATE TABLE oidc_challenges (
    token TEXT PRIMARY KEY,
    purpose TEXT NOT NULL,                -- 'login' or 'reauth'
    user_id TEXT,                         -- reauth: the signed-in user
    session_uid TEXT,                     -- the client session that asked
    state TEXT UNIQUE,
    nonce TEXT,
    pkce_verifier TEXT,
    final_base TEXT,
    created BIGINT NOT NULL
);

-- Single-use results of an OIDC sign-in: SSOResponseToken (purpose 'login')
-- and SsoReauthToken ('reauth').
CREATE TABLE oidc_tokens (
    token_hash TEXT PRIMARY KEY,
    purpose TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_uid TEXT,
    expires BIGINT NOT NULL
);

-- Proton "auth devices": a browser's secret that unlocks an SSO account's
-- keys (EncryptedSecret is the key password encrypted with the device's
-- secret, which never leaves the device).
CREATE TABLE auth_devices (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_uid TEXT,
    name TEXT NOT NULL,
    client_id TEXT NOT NULL DEFAULT '',
    state BIGINT NOT NULL,
    token_hash TEXT NOT NULL,
    activation_token TEXT,
    activation_address_id TEXT,
    encrypted_secret TEXT,
    confirmation_code_version BIGINT,
    created BIGINT NOT NULL,
    activated BIGINT,
    rejected BIGINT,
    last_activity BIGINT NOT NULL
);

CREATE INDEX auth_devices_user ON auth_devices(user_id);
