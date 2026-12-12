-- Hosted keyring unlock: the user key wrapped under the Vault keyring subkey (97-byte keyring/1
-- envelope, base64), never anything that opens it. Its own table: `users` is at diesel's 32 columns.
CREATE TABLE user_keyrings (
    user_uuid         CHAR(36) NOT NULL PRIMARY KEY REFERENCES users (uuid),
    keyring_user_key  TEXT NOT NULL,
    key_version       INTEGER NOT NULL
);
-- The X-Wing public key of a keyring sign-in.
ALTER TABLE sso_auth ADD COLUMN keyring_pk TEXT;

-- 60 s single-use binding a device claims after a keyring sign-in.
CREATE TABLE sso_keyring_bindings (
    device_uuid  VARCHAR(255) NOT NULL,
    user_uuid    VARCHAR(255) NOT NULL,
    session_id   VARCHAR(255) NOT NULL,
    binding      TEXT NOT NULL,
    delivered    BOOLEAN NOT NULL,
    expires_at   DATETIME NOT NULL,
    PRIMARY KEY (device_uuid, user_uuid)
);

-- 60 s first-key allowance a delivered claim grants an uninitialised account.
CREATE TABLE sso_key_setup (
    device_uuid  VARCHAR(255) NOT NULL,
    user_uuid    VARCHAR(255) NOT NULL,
    session_id   VARCHAR(255) NOT NULL,
    expires_at   DATETIME NOT NULL,
    PRIMARY KEY (device_uuid, user_uuid)
);

-- A KyIdentity re-authentication for one device; verified once its ID token is fresh.
CREATE TABLE sso_stepup (
    device_uuid  VARCHAR(255) NOT NULL,
    user_uuid    VARCHAR(255) NOT NULL,
    session_id   VARCHAR(255) NOT NULL,
    state        VARCHAR(255) NOT NULL UNIQUE,
    verifier     TEXT NOT NULL,
    verified     BOOLEAN NOT NULL,
    created_at   DATETIME NOT NULL,
    expires_at   DATETIME NOT NULL,
    PRIMARY KEY (device_uuid, user_uuid)
);

-- SHA-256 (hex) of a deleted device's refresh token, kept 100 days.
CREATE TABLE device_revocations (
    refresh_token_hash  CHAR(64) NOT NULL PRIMARY KEY,
    user_uuid           VARCHAR(255),
    revoked_at          DATETIME NOT NULL,
    expires_at          DATETIME NOT NULL
);
