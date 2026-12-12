-- Hosted keyring unlock: the user key wrapped under the Vault keyring subkey (97-byte keyring/1
-- envelope, base64), never anything that opens it. Its own table: `users` is at diesel's 32 columns.
CREATE TABLE user_keyrings (
    user_uuid         TEXT NOT NULL PRIMARY KEY REFERENCES users (uuid),
    keyring_user_key  TEXT NOT NULL,
    key_version       INTEGER NOT NULL
);
-- The X-Wing public key of a keyring sign-in.
ALTER TABLE sso_auth ADD COLUMN keyring_pk TEXT;

-- 60 s single-use binding a device claims after a keyring sign-in.
CREATE TABLE sso_keyring_bindings (
    device_uuid  TEXT NOT NULL,
    user_uuid    TEXT NOT NULL,
    session_id   TEXT NOT NULL,
    binding      TEXT NOT NULL,
    delivered    BOOLEAN NOT NULL,
    expires_at   TIMESTAMP NOT NULL,
    PRIMARY KEY (device_uuid, user_uuid)
);

-- 60 s first-key allowance a delivered claim grants an uninitialised account.
CREATE TABLE sso_key_setup (
    device_uuid  TEXT NOT NULL,
    user_uuid    TEXT NOT NULL,
    session_id   TEXT NOT NULL,
    expires_at   TIMESTAMP NOT NULL,
    PRIMARY KEY (device_uuid, user_uuid)
);

-- A KyIdentity re-authentication for one device; verified once its ID token is fresh.
CREATE TABLE sso_stepup (
    device_uuid  TEXT NOT NULL,
    user_uuid    TEXT NOT NULL,
    session_id   TEXT NOT NULL,
    state        TEXT NOT NULL UNIQUE,
    verifier     TEXT NOT NULL,
    verified     BOOLEAN NOT NULL,
    created_at   TIMESTAMP NOT NULL,
    expires_at   TIMESTAMP NOT NULL,
    PRIMARY KEY (device_uuid, user_uuid)
);

-- SHA-256 (hex) of a deleted device's refresh token, kept 100 days.
CREATE TABLE device_revocations (
    refresh_token_hash  TEXT NOT NULL PRIMARY KEY,
    user_uuid           TEXT,
    revoked_at          TIMESTAMP NOT NULL,
    expires_at          TIMESTAMP NOT NULL
);
