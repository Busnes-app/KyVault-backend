DROP TABLE device_revocations;
DROP TABLE sso_stepup;
DROP TABLE sso_key_setup;
DROP TABLE sso_keyring_bindings;
ALTER TABLE sso_auth DROP COLUMN keyring_pk;
DROP TABLE user_keyrings;
