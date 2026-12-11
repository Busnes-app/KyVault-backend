//! Tests for sealed and hashed secrets. They live in their own top-level module because
//! `http_client::tests::dns_setup_does_not_initialize_config` needs `CONFIG` untouched and only passes
//! when it starts before the other tests have run; test names starting before `http_client` delay it.
use crate::crypto::*;

mod crypto_tests {
    use super::*;

    #[test]
    fn seal_round_trip_and_stored_bytes_differ() {
        let sealed = seal("users", "api_key", "u1", "SECRETSECRET");
        assert!(is_sealed(&sealed));
        assert!(!sealed.contains("SECRETSECRET"));
        assert_eq!(open("users", "api_key", "u1", &sealed).as_deref(), Some("SECRETSECRET"));
        // A fresh nonce every time
        assert_ne!(sealed, seal("users", "api_key", "u1", "SECRETSECRET"));
    }

    #[test]
    fn sealed_value_does_not_open_on_another_row_column_or_table() {
        let sealed = seal("users", "api_key", "u1", "k");
        assert_eq!(open("users", "api_key", "u2", &sealed), None);
        assert_eq!(open("users", "totp_recover", "u1", &sealed), None);
        assert_eq!(open("twofactor", "api_key", "u1", &sealed), None);
    }

    #[test]
    fn tampered_or_truncated_blob_is_refused() {
        let sealed = seal("users", "api_key", "u1", "k");
        let mut bytes = sealed.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' {
            b'B'
        } else {
            b'A'
        };
        assert_eq!(open("users", "api_key", "u1", &String::from_utf8(bytes).unwrap()), None);
        assert_eq!(open("users", "api_key", "u1", "kvs1:AAAA"), None);
    }

    #[test]
    fn sealing_is_never_applied_twice() {
        let sealed = seal("users", "api_key", "u1", "k");
        assert_eq!(seal("users", "api_key", "u1", &sealed), sealed);
    }

    #[test]
    fn unsealed_legacy_value_is_read_as_is() {
        assert_eq!(open("users", "api_key", "u1", "legacyplaintext").as_deref(), Some("legacyplaintext"));
    }

    #[test]
    fn token_hash_is_stable_and_idempotent() {
        let h = hash_token("tok");
        assert!(is_hashed(&h));
        assert!(!h.contains("tok"));
        assert_eq!(hash_token("tok"), h);
        assert_eq!(hash_token(&h), h);
    }
}

#[cfg(sqlite)]
mod stored_secret_tests {
    use diesel::prelude::*;

    use crate::{
        crypto,
        db::{
            DbConnInner,
            models::{Device, OrganizationApiKey, upgrade_legacy_secrets_tx as upgrade_tx},
            schema::{devices, organization_api_key, users},
            test_sqlite_conn,
        },
    };

    fn exec(c: &mut DbConnInner, sql: &str) {
        diesel::sql_query(sql).execute(c).unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    fn user(c: &mut DbConnInner, uid: &str, recover: &str, api_key: &str) {
        exec(
            c,
            &format!(
                "INSERT INTO users (uuid, enabled, created_at, updated_at, email, name, password_hash, salt, \
                 password_iterations, akey, security_stamp, equivalent_domains, excluded_globals, client_kdf_type, \
                 client_kdf_iter, totp_recover, api_key) VALUES ('{uid}', 1, '2025-01-01 00:00:00', \
                 '2025-01-01 00:00:00', '{uid}@example.com', '{uid}', x'00', x'00', 600000, 'akey', 'stamp', '[]', \
                 '[]', 0, 600000, '{recover}', '{api_key}')"
            ),
        );
        exec(
            c,
            &format!(
                "INSERT INTO devices (uuid, created_at, updated_at, user_uuid, name, atype, refresh_token) VALUES \
                 ('dev-{uid}', '2025-01-01 00:00:00', '2025-01-01 00:00:00', '{uid}', 'd', 0, 'rt-{uid}')"
            ),
        );
        exec(
            c,
            &format!(
                "INSERT INTO twofactor (uuid, user_uuid, atype, enabled, data, last_used) VALUES ('tf-{uid}', '{uid}', 0, 1, 'TOTPSECRET-{uid}', 0)"
            ),
        );
    }

    fn load_user(c: &mut DbConnInner, uid: &str) -> crate::db::models::User {
        users::table.find(uid).first(c).unwrap()
    }

    fn stored(c: &mut DbConnInner, table: &str, col: &str, key: &str, id: &str) -> String {
        #[derive(QueryableByName)]
        struct R {
            #[diesel(sql_type = diesel::sql_types::Text)]
            v: String,
        }
        let r: R =
            diesel::sql_query(format!("SELECT {col} AS v FROM {table} WHERE {key} = '{id}'")).get_result(c).unwrap();
        r.v
    }

    #[test]
    fn upgrade_seals_old_rows_and_is_idempotent() {
        let c = &mut test_sqlite_conn();
        user(c, "u1", "RECOVERCODE1", "APIKEYAPIKEY1");
        exec(c, "INSERT INTO organizations (uuid, name, billing_email) VALUES ('o1', 'o', 'b@e.c')");
        exec(
            c,
            "INSERT INTO organization_api_key (uuid, org_uuid, atype, api_key, revision_date) VALUES ('k1', 'o1', 0, 'ORGKEYORGKEY', '2025-01-01 00:00:00')",
        );

        assert_eq!(upgrade_tx(c).unwrap(), 5);
        for (t, col, k, id, plain) in [
            ("users", "api_key", "uuid", "u1", "APIKEYAPIKEY1"),
            ("users", "totp_recover", "uuid", "u1", "RECOVERCODE1"),
            ("twofactor", "data", "uuid", "tf-u1", "TOTPSECRET-u1"),
            ("organization_api_key", "api_key", "uuid", "k1", "ORGKEYORGKEY"),
        ] {
            let s = stored(c, t, col, k, id);
            assert!(crypto::is_sealed(&s) && !s.contains(plain), "{t}.{col}");
            assert_eq!(crypto::open(t, col, id, &s).as_deref(), Some(plain));
        }
        let rt = stored(c, "devices", "refresh_token", "uuid", "dev-u1");
        assert_eq!(rt, crypto::hash_token("rt-u1"));

        // The model reads the sealed values back
        let u = load_user(c, "u1");
        assert_eq!(u.api_key().as_deref(), Some("APIKEYAPIKEY1"));
        assert!(u.check_valid_api_key("APIKEYAPIKEY1") && !u.check_valid_api_key("other"));
        assert!(u.check_valid_recovery_code("recovercode1"));
        let org: OrganizationApiKey = organization_api_key::table.first(c).unwrap();
        assert!(org.check_valid_api_key("ORGKEYORGKEY"));

        // A rerun changes nothing
        let before = stored(c, "users", "api_key", "uuid", "u1");
        assert_eq!(upgrade_tx(c).unwrap(), 0);
        assert_eq!(stored(c, "users", "api_key", "uuid", "u1"), before);
    }

    #[test]
    fn rerun_after_partial_upgrade_finishes_without_double_sealing() {
        let c = &mut test_sqlite_conn();
        user(c, "u1", "RECOVERCODE1", "APIKEYAPIKEY1");
        // A crash after the first row: only the api key was sealed
        let sealed = crypto::seal("users", "api_key", "u1", "APIKEYAPIKEY1");
        exec(c, &format!("UPDATE users SET api_key = '{sealed}'"));
        assert_eq!(upgrade_tx(c).unwrap(), 3);
        assert_eq!(stored(c, "users", "api_key", "uuid", "u1"), sealed);
        assert_eq!(load_user(c, "u1").api_key().as_deref(), Some("APIKEYAPIKEY1"));
        assert!(load_user(c, "u1").check_valid_recovery_code("recovercode1"));
    }

    #[test]
    fn sealed_value_copied_to_another_row_does_not_open() {
        let c = &mut test_sqlite_conn();
        user(c, "u1", "RECOVERCODE1", "APIKEYAPIKEY1");
        user(c, "u2", "RECOVERCODE2", "APIKEYAPIKEY2");
        upgrade_tx(c).unwrap();
        let s1 = stored(c, "users", "api_key", "uuid", "u1");
        let t1 = stored(c, "twofactor", "data", "uuid", "tf-u1");
        exec(c, &format!("UPDATE users SET api_key = '{s1}' WHERE uuid = 'u2'"));
        exec(c, &format!("UPDATE twofactor SET data = '{t1}' WHERE uuid = 'tf-u2'"));
        let u2 = load_user(c, "u2");
        assert_eq!(u2.api_key(), None);
        assert!(!u2.check_valid_api_key("APIKEYAPIKEY1"));
        assert_eq!(crypto::open("twofactor", "data", "tf-u2", &stored(c, "twofactor", "data", "uuid", "tf-u2")), None);
    }

    fn refresh(c: &mut DbConnInner, token: &str) -> Result<Device, crate::error::Error> {
        let now = chrono::Utc::now().naive_utc();
        Device::load_and_touch_for_refresh_tx(c, token, None, now, false, &[], 0, 0).map(|(d, _)| d)
    }

    #[test]
    fn old_refresh_token_keeps_working_and_is_hashed_on_use() {
        let c = &mut test_sqlite_conn();
        user(c, "u1", "R", "A");
        // Not swept yet: the plaintext row still refreshes, and is hashed by the refresh itself
        let d = refresh(c, "rt-u1").unwrap();
        assert_eq!(d.refresh_token, "rt-u1", "the JWT is built from the presented token");
        assert_eq!(stored(c, "devices", "refresh_token", "uuid", "dev-u1"), crypto::hash_token("rt-u1"));
        // and again, now through the hash
        assert!(refresh(c, "rt-u1").is_ok());
    }

    #[test]
    fn stored_hash_is_not_a_refresh_token() {
        let c = &mut test_sqlite_conn();
        user(c, "u1", "R", "A");
        upgrade_tx(c).unwrap();
        let hash = stored(c, "devices", "refresh_token", "uuid", "dev-u1");
        assert!(refresh(c, &hash).is_err(), "a DB reader must not turn the stored value into a session");
        assert!(refresh(c, "rt-u1").is_ok());
        assert!(refresh(c, "rt-other").is_err());
    }

    #[test]
    fn login_rotates_the_token_and_revocation_wins() {
        let c = &mut test_sqlite_conn();
        user(c, "u1", "R", "A");
        upgrade_tx(c).unwrap();
        let now = chrono::Utc::now().naive_utc();
        let mut device: Device = devices::table.first(c).unwrap();
        let loaded = device.rotate_refresh_token();
        let new_token = device.refresh_token.clone();
        // A revocation after the login loaded the device wins
        exec(c, "UPDATE devices SET refresh_token = 'sha256:revoked'");
        assert!(Device::touch_authenticated_tx(c, &device, now, false, &loaded).is_err());
        exec(c, &format!("UPDATE devices SET refresh_token = '{loaded}'"));
        Device::touch_authenticated_tx(c, &device, now, false, &loaded).unwrap();
        assert!(refresh(c, &new_token).is_ok());
        assert!(refresh(c, "rt-u1").is_err(), "the replaced token is dead");
        assert_ne!(stored(c, "devices", "refresh_token", "uuid", "dev-u1"), new_token);
    }
}

mod two_factor_tests {
    use crate::{
        crypto,
        db::models::{TwoFactor, TwoFactorType, UserId},
    };

    #[test]
    fn data_is_sealed_for_its_row_and_opens_back() {
        let tf = TwoFactor::new(UserId::from("u1".to_owned()), TwoFactorType::Authenticator, "BASE32SECRET".into());
        let sealed = tf.sealed();
        assert!(crypto::is_sealed(&sealed.data) && !sealed.data.contains("BASE32SECRET"));
        assert_eq!(sealed.sealed().opened().data, "BASE32SECRET");
        // Moved to another row it does not open, and yields no data rather than someone else's
        let moved = TwoFactor {
            data: sealed.data,
            ..TwoFactor::new(UserId::from("u1".to_owned()), TwoFactorType::Authenticator, String::new())
        };
        let moved = moved.opened();
        assert_eq!((moved.data.as_str(), moved.enabled), ("", false));
    }

    #[test]
    fn tampered_authenticator_fails_closed() {
        let tf = TwoFactor::new(UserId::from("u1".to_owned()), TwoFactorType::Authenticator, "JBSWY3DPEHPK3PXP".into());
        let mut sealed = tf.sealed();
        sealed.data.push('A');
        let opened = sealed.opened();
        assert!(!opened.enabled && opened.data.is_empty() && opened.is_unopenable());
    }
}
