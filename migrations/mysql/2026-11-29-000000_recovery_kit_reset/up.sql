-- SHA-256 (hex) of the proof the kit secret derives; lets the kit reset a forgotten master password.
ALTER TABLE tenant_recovery_bundles ADD COLUMN recovery_auth_hash TEXT;
