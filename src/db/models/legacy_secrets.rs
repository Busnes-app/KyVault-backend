//! Startup upgrade of rows written before secrets were sealed or hashed. Each row is updated on its
//! own and only while it still holds the value that was read, so a rerun after a crash, or a replica
//! still writing the old format, can never double-seal or overwrite a newer value.
use diesel::prelude::*;

use crate::{
    api::EmptyResult,
    crypto,
    db::{
        DbConn, DbConnInner,
        schema::{devices, organization_api_key, twofactor, users},
    },
};

pub fn upgrade_tx(conn: &mut DbConnInner) -> QueryResult<usize> {
    let mut n = 0;

    let rows: Vec<(String, String, String)> = devices::table
        .filter(devices::refresh_token.not_like("sha256:%"))
        .select((devices::uuid, devices::user_uuid, devices::refresh_token))
        .load(conn)?;
    for (uuid, user, old) in rows {
        n += diesel::update(
            devices::table
                .filter(devices::uuid.eq(uuid))
                .filter(devices::user_uuid.eq(user))
                .filter(devices::refresh_token.eq(&old)),
        )
        .set(devices::refresh_token.eq(crypto::hash_token(&old)))
        .execute(conn)?;
    }

    let rows: Vec<(String, String)> = twofactor::table
        .filter(twofactor::data.not_like("kvs1:%"))
        .select((twofactor::uuid, twofactor::data))
        .load(conn)?;
    for (uuid, old) in rows {
        let sealed = crypto::seal("twofactor", "data", &uuid, &old);
        n += diesel::update(twofactor::table.filter(twofactor::uuid.eq(&uuid)).filter(twofactor::data.eq(&old)))
            .set(twofactor::data.eq(sealed))
            .execute(conn)?;
    }

    let rows: Vec<(String, Option<String>, Option<String>)> = users::table
        .filter(users::totp_recover.not_like("kvs1:%").or(users::api_key.not_like("kvs1:%")))
        .select((users::uuid, users::totp_recover, users::api_key))
        .load(conn)?;
    for (uuid, recover, api_key) in rows {
        if let Some(old) = recover.filter(|v| !crypto::is_sealed(v)) {
            n += diesel::update(users::table.filter(users::uuid.eq(&uuid)).filter(users::totp_recover.eq(&old)))
                .set(users::totp_recover.eq(crypto::seal("users", "totp_recover", &uuid, &old)))
                .execute(conn)?;
        }
        if let Some(old) = api_key.filter(|v| !crypto::is_sealed(v)) {
            n += diesel::update(users::table.filter(users::uuid.eq(&uuid)).filter(users::api_key.eq(&old)))
                .set(users::api_key.eq(crypto::seal("users", "api_key", &uuid, &old)))
                .execute(conn)?;
        }
    }

    let rows: Vec<(String, String)> = organization_api_key::table
        .filter(organization_api_key::api_key.not_like("kvs1:%"))
        .select((organization_api_key::uuid, organization_api_key::api_key))
        .load(conn)?;
    for (uuid, old) in rows {
        n += diesel::update(
            organization_api_key::table
                .filter(organization_api_key::uuid.eq(&uuid))
                .filter(organization_api_key::api_key.eq(&old)),
        )
        .set(organization_api_key::api_key.eq(crypto::seal("organization_api_key", "api_key", &uuid, &old)))
        .execute(conn)?;
    }
    Ok(n)
}

pub async fn upgrade(conn: &DbConn) -> EmptyResult {
    let n = conn.run(|conn| upgrade_tx(conn).map_err(crate::error::Error::from)).await?;
    if n > 0 {
        info!("Sealed or hashed {n} stored secrets");
    }
    Ok(())
}

#[cfg(all(test, sqlite))]
mod tests {
    use super::*;
    use crate::db::{
        models::{Device, OrganizationApiKey},
        test_sqlite_conn,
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
