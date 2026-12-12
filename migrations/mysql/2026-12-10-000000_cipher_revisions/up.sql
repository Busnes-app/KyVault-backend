-- Hosted only: bounded, immutable copies of a cipher's stored ciphertext from before an overwrite.
-- The server never decrypts them; they count against the tenant's storage.
CREATE TABLE cipher_revisions (
    id VARCHAR(64) PRIMARY KEY NOT NULL,
    cipher_uuid CHAR(36) NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    atype INTEGER NOT NULL,
    name TEXT NOT NULL,
    notes TEXT,
    fields TEXT,
    data TEXT NOT NULL,
    password_history TEXT,
    `key` TEXT
);
CREATE INDEX idx_cipher_revisions_cipher ON cipher_revisions (cipher_uuid);
CREATE INDEX idx_cipher_revisions_tenant ON cipher_revisions (tenant_id);
