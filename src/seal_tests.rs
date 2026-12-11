//! Tests for sealed and hashed secrets. They live in their own top-level module because
//! `http_client::tests::dns_setup_does_not_initialize_config` needs `CONFIG` untouched and only passes
//! when it starts before the other tests have run; test names starting before `http_client` delay it.
use crate::crypto::*;

mod crypto_tests {
    use jsonwebtoken::EncodingKey;
    use openssl::{ec::EcGroup, ec::EcKey, nid::Nid, pkey::PKey, rsa::Rsa};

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

    fn rewrap_pem(pem: &str, width: usize) -> Vec<u8> {
        let mut lines = pem.lines();
        let header = lines.next().unwrap();
        let mut body = String::new();
        let mut footer = "";
        for line in lines {
            if line.starts_with("-----END ") {
                footer = line;
                break;
            }
            body.push_str(line.trim());
        }
        let mut out = format!("{header}\n");
        for chunk in body.as_bytes().chunks(width) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(footer);
        out.push('\n');
        out.into_bytes()
    }

    #[test]
    fn equivalent_pem_encodings_derive_the_same_seal_key() {
        let rsa = Rsa::generate(2048).unwrap();
        let pkcs1_lf = rsa.private_key_to_pem().unwrap();
        let pkcs1_str = String::from_utf8(pkcs1_lf.clone()).unwrap();
        let pkcs1_crlf = format!("\r\n{}\r\n", pkcs1_str.replace('\n', "\r\n")).into_bytes();
        let pkcs1_rewrapped = rewrap_pem(&pkcs1_str, 76);

        let pkey = PKey::from_rsa(rsa).unwrap();
        let pkcs8_lf = pkey.private_key_to_pem_pkcs8().unwrap();
        let pkcs8_crlf = String::from_utf8(pkcs8_lf.clone()).unwrap().replace('\n', "\r\n").into_bytes();

        // Confirm JWT encoding also accepts PKCS#8 PEM so re-encoding rsa_key.pem works end to end.
        assert!(EncodingKey::from_rsa_pem(&pkcs8_lf).is_ok());
        assert!(EncodingKey::from_rsa_pem(&pkcs8_crlf).is_ok());

        let sealed_from_pkcs1 = seal_with_rsa_pem(&pkcs1_lf, "twofactor", "data", "tf-1", "JBSWY3DPEHPK3PXP").unwrap();
        let sealed_from_pkcs8 = seal_with_rsa_pem(&pkcs8_lf, "twofactor", "data", "tf-1", "JBSWY3DPEHPK3PXP").unwrap();

        for pem in [&pkcs1_lf, &pkcs1_crlf, &pkcs1_rewrapped, &pkcs8_lf, &pkcs8_crlf] {
            assert_eq!(
                open_with_rsa_pem(pem, "twofactor", "data", "tf-1", &sealed_from_pkcs1).unwrap().as_deref(),
                Some("JBSWY3DPEHPK3PXP")
            );
            assert_eq!(
                open_with_rsa_pem(pem, "twofactor", "data", "tf-1", &sealed_from_pkcs8).unwrap().as_deref(),
                Some("JBSWY3DPEHPK3PXP")
            );
        }

        // A different RSA key must derive a different AES key and fail to open the ciphertext.
        let other_pem = Rsa::generate(2048).unwrap().private_key_to_pem().unwrap();
        assert_eq!(open_with_rsa_pem(&other_pem, "twofactor", "data", "tf-1", &sealed_from_pkcs1).unwrap(), None);

        // Invalid PEM and non-RSA keys must be rejected.
        assert!(seal_with_rsa_pem(b"not a pem", "users", "api_key", "u1", "k").is_err());
        let ec = EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap();
        let ec_pem = PKey::from_ec_key(ec).unwrap().private_key_to_pem_pkcs8().unwrap();
        assert!(seal_with_rsa_pem(&ec_pem, "users", "api_key", "u1", "k").is_err());
    }
}

#[cfg(any(sqlite, postgresql, mysql))]
mod db_suite {
    use std::sync::{Arc, Barrier};

    use chrono::NaiveDate;
    use diesel::prelude::*;

    use crate::{
        api::core::two_factor::webauthn::{U2FRegistration, WebauthnRegistration},
        crypto,
        db::{
            DbConn, DbConnInner,
            models::{
                Device, OrganizationApiKey, OrganizationId, TwoFactor, TwoFactorType, User, UserId,
                upgrade_legacy_secrets, upgrade_legacy_secrets_tx as upgrade_tx,
            },
            schema::{devices, organization_api_key, organizations, twofactor, users},
        },
    };

    fn test_uuid(n: u32) -> String {
        format!("00000000-0000-4000-8000-{n:012x}")
    }

    fn ts() -> chrono::NaiveDateTime {
        NaiveDate::from_ymd_opt(2025, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap()
    }

    pub fn seed_user(
        c: &mut DbConnInner,
        idx: u32,
        recover: &str,
        api_key: &str,
        tf_data: &str,
    ) -> (String, String, String) {
        let uid = test_uuid(idx * 10 + 1);
        let dev_id = test_uuid(idx * 10 + 2);
        let tf_id = test_uuid(idx * 10 + 3);
        let now = ts();
        diesel::insert_into(users::table)
            .values((
                users::uuid.eq(&uid),
                users::enabled.eq(true),
                users::created_at.eq(now),
                users::updated_at.eq(now),
                users::email.eq(format!("user-{idx}@example.com")),
                users::name.eq(format!("user-{idx}")),
                users::password_hash.eq(vec![0u8]),
                users::salt.eq(vec![0u8]),
                users::password_iterations.eq(600_000),
                users::akey.eq("akey"),
                users::security_stamp.eq("stamp"),
                users::equivalent_domains.eq("[]"),
                users::excluded_globals.eq("[]"),
                users::client_kdf_type.eq(0),
                users::client_kdf_iter.eq(600_000),
                users::totp_recover.eq(Some(recover)),
                users::api_key.eq(Some(api_key)),
            ))
            .execute(c)
            .unwrap();
        diesel::insert_into(devices::table)
            .values((
                devices::uuid.eq(&dev_id),
                devices::created_at.eq(now),
                devices::updated_at.eq(now),
                devices::user_uuid.eq(&uid),
                devices::name.eq("d"),
                devices::atype.eq(0),
                devices::refresh_token.eq(format!("rt-{idx}")),
            ))
            .execute(c)
            .unwrap();
        diesel::insert_into(twofactor::table)
            .values((
                twofactor::uuid.eq(&tf_id),
                twofactor::user_uuid.eq(&uid),
                twofactor::atype.eq(0),
                twofactor::enabled.eq(true),
                twofactor::data.eq(tf_data),
                twofactor::last_used.eq(0_i64),
            ))
            .execute(c)
            .unwrap();
        (uid, dev_id, tf_id)
    }

    pub fn seed_org_api_key(c: &mut DbConnInner, org_id: &str, key_id: &str, api_key: &str) {
        diesel::insert_into(organizations::table)
            .values((
                organizations::uuid.eq(org_id),
                organizations::name.eq("o"),
                organizations::billing_email.eq("b@e.c"),
            ))
            .execute(c)
            .unwrap();
        diesel::insert_into(organization_api_key::table)
            .values((
                organization_api_key::uuid.eq(key_id),
                organization_api_key::org_uuid.eq(org_id),
                organization_api_key::atype.eq(0),
                organization_api_key::api_key.eq(api_key),
                organization_api_key::revision_date.eq(ts()),
            ))
            .execute(c)
            .unwrap();
    }

    fn load_user(c: &mut DbConnInner, uid: &str) -> User {
        users::table.find(uid).first(c).unwrap()
    }

    fn user_api_key(c: &mut DbConnInner, uid: &str) -> String {
        users::table.find(uid).select(users::api_key).first::<Option<String>>(c).unwrap().unwrap()
    }

    fn user_totp_recover(c: &mut DbConnInner, uid: &str) -> String {
        users::table.find(uid).select(users::totp_recover).first::<Option<String>>(c).unwrap().unwrap()
    }

    pub fn twofactor_data(c: &mut DbConnInner, tf_id: &str) -> String {
        twofactor::table.find(tf_id).select(twofactor::data).first(c).unwrap()
    }

    fn org_api_key(c: &mut DbConnInner, key_id: &str) -> String {
        organization_api_key::table
            .filter(organization_api_key::uuid.eq(key_id))
            .select(organization_api_key::api_key)
            .first(c)
            .unwrap()
    }

    fn device_refresh_token(c: &mut DbConnInner, dev_id: &str, uid: &str) -> String {
        devices::table
            .filter(devices::uuid.eq(dev_id))
            .filter(devices::user_uuid.eq(uid))
            .select(devices::refresh_token)
            .first(c)
            .unwrap()
    }

    fn refresh(c: &mut DbConnInner, token: &str) -> Result<Device, crate::error::Error> {
        let now = chrono::Utc::now().naive_utc();
        Device::load_and_touch_for_refresh_tx(c, token, None, now, false, &[], 0, 0).map(|(d, _)| d)
    }

    pub fn upgrade_seals_old_rows_and_is_idempotent(c: &mut DbConnInner) {
        let (u1, dev1, tf1) = seed_user(c, 1, "RECOVERCODE1", "APIKEYAPIKEY1", "TOTPSECRET-1");
        let org1 = test_uuid(100);
        let key1 = test_uuid(101);
        seed_org_api_key(c, &org1, &key1, "ORGKEYORGKEY");

        assert_eq!(upgrade_tx(c).unwrap(), 5);
        for (t, col, id, stored, plain) in [
            ("users", "api_key", u1.as_str(), user_api_key(c, &u1), "APIKEYAPIKEY1"),
            ("users", "totp_recover", u1.as_str(), user_totp_recover(c, &u1), "RECOVERCODE1"),
            ("twofactor", "data", tf1.as_str(), twofactor_data(c, &tf1), "TOTPSECRET-1"),
            ("organization_api_key", "api_key", key1.as_str(), org_api_key(c, &key1), "ORGKEYORGKEY"),
        ] {
            assert!(crypto::is_sealed(&stored) && !stored.contains(plain), "{t}.{col}");
            assert_eq!(crypto::open(t, col, id, &stored).as_deref(), Some(plain));
        }
        assert_eq!(device_refresh_token(c, &dev1, &u1), crypto::hash_token("rt-1"));

        // The model reads the sealed values back
        let u = load_user(c, &u1);
        assert_eq!(u.api_key().as_deref(), Some("APIKEYAPIKEY1"));
        assert!(u.check_valid_api_key("APIKEYAPIKEY1") && !u.check_valid_api_key("other"));
        assert!(u.check_valid_recovery_code("recovercode1"));
        let org: OrganizationApiKey = organization_api_key::table.first(c).unwrap();
        assert!(org.check_valid_api_key("ORGKEYORGKEY"));

        // A rerun changes nothing
        let before = user_api_key(c, &u1);
        assert_eq!(upgrade_tx(c).unwrap(), 0);
        assert_eq!(user_api_key(c, &u1), before);
    }

    pub fn rerun_after_partial_upgrade_finishes_without_double_sealing(c: &mut DbConnInner) {
        let (u1, _, _) = seed_user(c, 1, "RECOVERCODE1", "APIKEYAPIKEY1", "TOTPSECRET-1");
        // A crash after the first row: only the api key was sealed
        let sealed = crypto::seal("users", "api_key", &u1, "APIKEYAPIKEY1");
        diesel::update(users::table.find(&u1)).set(users::api_key.eq(Some(&sealed))).execute(c).unwrap();
        assert_eq!(upgrade_tx(c).unwrap(), 3);
        assert_eq!(user_api_key(c, &u1), sealed);
        assert_eq!(load_user(c, &u1).api_key().as_deref(), Some("APIKEYAPIKEY1"));
        assert!(load_user(c, &u1).check_valid_recovery_code("recovercode1"));
    }

    pub fn sealed_value_copied_to_another_row_does_not_open(c: &mut DbConnInner) {
        let (u1, _, tf1) = seed_user(c, 1, "RECOVERCODE1", "APIKEYAPIKEY1", "TOTPSECRET-1");
        let (u2, _, tf2) = seed_user(c, 2, "RECOVERCODE2", "APIKEYAPIKEY2", "TOTPSECRET-2");
        upgrade_tx(c).unwrap();
        let s1 = user_api_key(c, &u1);
        let t1 = twofactor_data(c, &tf1);
        diesel::update(users::table.find(&u2)).set(users::api_key.eq(Some(&s1))).execute(c).unwrap();
        diesel::update(twofactor::table.find(&tf2)).set(twofactor::data.eq(&t1)).execute(c).unwrap();
        let u2_model = load_user(c, &u2);
        assert_eq!(u2_model.api_key(), None);
        assert!(!u2_model.check_valid_api_key("APIKEYAPIKEY1"));
        assert_eq!(crypto::open("twofactor", "data", &tf2, &twofactor_data(c, &tf2)), None);
    }

    pub fn old_refresh_token_keeps_working_and_is_hashed_on_use(c: &mut DbConnInner) {
        let (u1, dev1, _) = seed_user(c, 1, "R", "A", "T");
        // Not swept yet: the plaintext row still refreshes, and is hashed by the refresh itself
        let d = refresh(c, "rt-1").unwrap();
        assert_eq!(d.refresh_token, "rt-1", "the JWT is built from the presented token");
        assert_eq!(device_refresh_token(c, &dev1, &u1), crypto::hash_token("rt-1"));
        // and again, now through the hash
        assert!(refresh(c, "rt-1").is_ok());
    }

    pub fn stored_hash_is_not_a_refresh_token(c: &mut DbConnInner) {
        let (u1, dev1, _) = seed_user(c, 1, "R", "A", "T");
        upgrade_tx(c).unwrap();
        let hash = device_refresh_token(c, &dev1, &u1);
        assert!(refresh(c, &hash).is_err(), "a DB reader must not turn the stored value into a session");
        assert!(refresh(c, "rt-1").is_ok());
        assert!(refresh(c, "rt-other").is_err());
    }

    pub fn login_rotates_the_token_and_revocation_wins(c: &mut DbConnInner) {
        let (u1, dev1, _) = seed_user(c, 1, "R", "A", "T");
        upgrade_tx(c).unwrap();
        let now = chrono::Utc::now().naive_utc();
        let mut device: Device = devices::table.first(c).unwrap();
        let loaded = device.rotate_refresh_token();
        let new_token = device.refresh_token.clone();
        // A revocation after the login loaded the device wins
        diesel::update(devices::table.filter(devices::uuid.eq(&dev1)).filter(devices::user_uuid.eq(&u1)))
            .set(devices::refresh_token.eq("sha256:revoked"))
            .execute(c)
            .unwrap();
        assert!(Device::touch_authenticated_tx(c, &device, now, false, &loaded).is_err());
        diesel::update(devices::table.filter(devices::uuid.eq(&dev1)).filter(devices::user_uuid.eq(&u1)))
            .set(devices::refresh_token.eq(&loaded))
            .execute(c)
            .unwrap();
        Device::touch_authenticated_tx(c, &device, now, false, &loaded).unwrap();
        assert!(refresh(c, &new_token).is_ok());
        assert!(refresh(c, "rt-1").is_err(), "the replaced token is dead");
        assert_ne!(device_refresh_token(c, &dev1, &u1), new_token);
    }

    pub fn concurrent_upgrade_seals_each_row_once<F>(connect: F)
    where
        F: Fn() -> DbConnInner + Sync,
    {
        let mut setup = connect();
        let mut seeded = Vec::new();
        for i in 1..=8_u32 {
            let recover = format!("RECOVERCODE-{i}");
            let api_key = format!("APIKEY-{i:020}");
            let tf_data = format!("TOTPSECRET-{i}");
            let ids = seed_user(&mut setup, i, &recover, &api_key, &tf_data);
            seeded.push((i, ids, recover, api_key, tf_data));
        }
        let org1 = test_uuid(500);
        let key1 = test_uuid(501);
        seed_org_api_key(&mut setup, &org1, &key1, "ORGKEY-CONCURRENT");
        drop(setup);

        let workers = 4;
        let barrier = Arc::new(Barrier::new(workers));
        let total: usize = std::thread::scope(|s| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    let barrier = Arc::clone(&barrier);
                    let connect = &connect;
                    s.spawn(move || {
                        let mut conn = connect();
                        barrier.wait();
                        upgrade_tx(&mut conn).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).sum()
        });

        let expected_updates = seeded.len() * 4 + 1;
        assert_eq!(total, expected_updates, "each plaintext field must be upgraded exactly once across racing workers");

        let mut verify = connect();
        assert_eq!(upgrade_tx(&mut verify).unwrap(), 0);
        for (i, (uid, dev_id, tf_id), recover, api_key, tf_data) in seeded {
            let s_key = user_api_key(&mut verify, &uid);
            assert!(crypto::is_sealed(&s_key));
            assert_eq!(crypto::open("users", "api_key", &uid, &s_key).as_deref(), Some(api_key.as_str()));

            let s_rec = user_totp_recover(&mut verify, &uid);
            assert!(crypto::is_sealed(&s_rec));
            assert_eq!(crypto::open("users", "totp_recover", &uid, &s_rec).as_deref(), Some(recover.as_str()));

            let s_tf = twofactor_data(&mut verify, &tf_id);
            assert!(crypto::is_sealed(&s_tf));
            assert_eq!(crypto::open("twofactor", "data", &tf_id, &s_tf).as_deref(), Some(tf_data.as_str()));

            assert_eq!(device_refresh_token(&mut verify, &dev_id, &uid), crypto::hash_token(&format!("rt-{i}")));
        }
        let s_org = org_api_key(&mut verify, &key1);
        assert!(crypto::is_sealed(&s_org));
        assert_eq!(
            crypto::open("organization_api_key", "api_key", &key1, &s_org).as_deref(),
            Some("ORGKEY-CONCURRENT")
        );
    }

    pub fn near_limit_twofactor_data_seals_and_opens(c: &mut DbConnInner) -> (String, String) {
        // 60,000 bytes fits in legacy MySQL TEXT (65,535 bytes), but sealing expands it to ~80,043 bytes.
        let large_plain = "A".repeat(60_000);
        let (_, _, tf_id) = seed_user(c, 9, "RECOVER9", "APIKEY9", &large_plain);

        assert_eq!(upgrade_tx(c).unwrap(), 4);
        let stored = twofactor_data(c, &tf_id);
        assert!(crypto::is_sealed(&stored));
        assert!(stored.len() > 65_535, "sealed near-limit data must exceed MySQL TEXT limit");
        assert_eq!(crypto::open("twofactor", "data", &tf_id, &stored).as_deref(), Some(large_plain.as_str()));
        (tf_id, large_plain)
    }

    fn valid_u2f_json(name: &str) -> String {
        let mut pub_key = vec![4u8];
        pub_key.extend(std::iter::repeat_n(0x11u8, 32));
        pub_key.extend(std::iter::repeat_n(0x22u8, 32));
        serde_json::json!([{
            "id": 1,
            "name": name,
            "reg": {
                "keyHandle": [1, 2, 3, 4],
                "pubKey": pub_key,
                "attestationCert": null,
                "deviceName": null
            },
            "counter": 0,
            "compromised": false,
            "migrated": null
        }])
        .to_string()
    }

    fn tamper_sealed(sealed: &str) -> String {
        let mut bytes = sealed.as_bytes().to_vec();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' {
            b'B'
        } else {
            b'A'
        };
        String::from_utf8(bytes).unwrap()
    }

    fn insert_twofactor_row(c: &mut DbConnInner, tf_id: &str, uid: &str, atype: TwoFactorType, data: &str) {
        diesel::insert_into(twofactor::table)
            .values((
                twofactor::uuid.eq(tf_id),
                twofactor::user_uuid.eq(uid),
                twofactor::atype.eq(atype as i32),
                twofactor::enabled.eq(true),
                twofactor::data.eq(data),
                twofactor::last_used.eq(0_i64),
            ))
            .execute(c)
            .unwrap();
    }

    pub async fn startup_migrations_skip_unopenable_and_corrupt_sealed_rows(conn: &DbConn) {
        let u1_tf_u2f = test_uuid(910);
        let u2_tf_u2f = test_uuid(920);
        let u3_tf_u2f = test_uuid(930);
        let u3_tf_wa = test_uuid(935);
        let u4_tf_u2f = test_uuid(940);
        let u4_tf_wa = test_uuid(945);
        let u5_tf_u2f = test_uuid(950);

        let u1_bad_u2f = tamper_sealed(&crypto::seal("twofactor", "data", &u1_tf_u2f, &valid_u2f_json("Bad U2F")));
        let u2_good_u2f = crypto::seal("twofactor", "data", &u2_tf_u2f, &valid_u2f_json("Good U2F"));
        let u3_corrupt_u2f = crypto::seal("twofactor", "data", &u3_tf_u2f, "{not valid u2f json");
        let u3_bad_wa = tamper_sealed(&crypto::seal("twofactor", "data", &u3_tf_wa, "[]"));
        let u4_good_u2f = crypto::seal("twofactor", "data", &u4_tf_u2f, &valid_u2f_json("Blocked By Existing WA"));
        let u4_bad_wa = tamper_sealed(&crypto::seal("twofactor", "data", &u4_tf_wa, "[]"));
        let u5_bad_pubkey_u2f = crypto::seal(
            "twofactor",
            "data",
            &u5_tf_u2f,
            &serde_json::json!([{
                "id": 1,
                "name": "Short PubKey",
                "reg": {
                    "keyHandle": [1, 2],
                    "pubKey": [4, 1, 2],
                    "attestationCert": null,
                    "deviceName": null
                },
                "counter": 0,
                "compromised": false,
                "migrated": null
            }])
            .to_string(),
        );

        let org1 = test_uuid(960);
        let key1 = test_uuid(961);
        let bad_org_key = tamper_sealed(&crypto::seal("organization_api_key", "api_key", &key1, "ORGSECRET"));

        let (u1, u2, u3, u4, u5, u1_bad_u2f_check, u3_bad_wa_check, u4_bad_wa_check) = {
            let u1_bad_u2f_c = u1_bad_u2f.clone();
            let u3_bad_wa_c = u3_bad_wa.clone();
            let u4_bad_wa_c = u4_bad_wa.clone();
            let org1_c = org1.clone();
            let key1_c = key1.clone();
            let u1_tf_u2f_c = u1_tf_u2f.clone();
            let u2_tf_u2f_c = u2_tf_u2f.clone();
            let u3_tf_u2f_c = u3_tf_u2f.clone();
            let u3_tf_wa_c = u3_tf_wa.clone();
            let u4_tf_u2f_c = u4_tf_u2f.clone();
            let u4_tf_wa_c = u4_tf_wa.clone();
            let u5_tf_u2f_c = u5_tf_u2f.clone();
            conn.run(move |c| {
                // User 1: unopenable U2F, unopenable recovery code + API key, plus a valid TOTP authenticator
                let u1_id = test_uuid(91 * 10 + 1);
                let bad_rec = tamper_sealed(&crypto::seal("users", "totp_recover", &u1_id, "RECOVER1"));
                let bad_api = tamper_sealed(&crypto::seal("users", "api_key", &u1_id, "APIKEY1"));
                let (u1, _, u1_totp_tf) = seed_user(c, 91, &bad_rec, &bad_api, "JBSWY3DPEHPK3PXP");
                assert_eq!(u1, u1_id);
                let sealed_totp = crypto::seal("twofactor", "data", &u1_totp_tf, "JBSWY3DPEHPK3PXP");
                diesel::update(twofactor::table.find(&u1_totp_tf))
                    .set(twofactor::data.eq(sealed_totp))
                    .execute(c)
                    .unwrap();
                insert_twofactor_row(c, &u1_tf_u2f_c, &u1, TwoFactorType::U2f, &u1_bad_u2f);

                // User 2: valid sealed unmigrated U2F row (must still migrate cleanly)
                let (u2, _, _) = seed_user(c, 92, "PLAINREC2", "PLAINAPI2", "TOTP2");
                insert_twofactor_row(c, &u2_tf_u2f_c, &u2, TwoFactorType::U2f, &u2_good_u2f);

                // User 3: openable corrupt-JSON U2F row + unopenable WebAuthn row
                let (u3, _, _) = seed_user(c, 93, "PLAINREC3", "PLAINAPI3", "TOTP3");
                insert_twofactor_row(c, &u3_tf_u2f_c, &u3, TwoFactorType::U2f, &u3_corrupt_u2f);
                insert_twofactor_row(c, &u3_tf_wa_c, &u3, TwoFactorType::Webauthn, &u3_bad_wa);

                // User 4: valid U2F row + existing unopenable WebAuthn row (must not overwrite existing WebAuthn)
                let (u4, _, _) = seed_user(c, 94, "PLAINREC4", "PLAINAPI4", "TOTP4");
                insert_twofactor_row(c, &u4_tf_u2f_c, &u4, TwoFactorType::U2f, &u4_good_u2f);
                insert_twofactor_row(c, &u4_tf_wa_c, &u4, TwoFactorType::Webauthn, &u4_bad_wa);

                // User 5: U2F row with truncated pub_key (must not panic)
                let (u5, _, _) = seed_user(c, 95, "PLAINREC5", "PLAINAPI5", "TOTP5");
                insert_twofactor_row(c, &u5_tf_u2f_c, &u5, TwoFactorType::U2f, &u5_bad_pubkey_u2f);

                // Org 1: unopenable sealed org API key
                seed_org_api_key(c, &org1_c, &key1_c, &bad_org_key);

                (u1, u2, u3, u4, u5, u1_bad_u2f_c, u3_bad_wa_c, u4_bad_wa_c)
            })
            .await
        };

        // Run the full startup migration sequence; none of the bad rows may abort startup.
        TwoFactor::migrate_u2f_to_webauthn(conn).await.unwrap();
        TwoFactor::migrate_credential_to_passkey(conn).await.unwrap();
        upgrade_legacy_secrets(conn).await.unwrap();

        // User 1: unopenable U2F row is disabled with ciphertext preserved; valid TOTP stays working.
        let (u1_u2f_enabled, u1_u2f_stored): (bool, String) = conn
            .run({
                let id = u1_tf_u2f.clone();
                move |c| twofactor::table.find(&id).select((twofactor::enabled, twofactor::data)).first(c).unwrap()
            })
            .await;
        assert!(!u1_u2f_enabled, "unopenable U2F row must be disabled");
        assert_eq!(u1_u2f_stored, u1_bad_u2f_check, "unopenable ciphertext must not be overwritten");
        assert!(TwoFactor::find_by_user_and_type(&UserId::from(u1.clone()), TwoFactorType::U2f, conn).await.is_none());
        assert!(
            TwoFactor::find_by_user_and_type(&UserId::from(u1.clone()), TwoFactorType::Webauthn, conn).await.is_none()
        );
        let u1_totp = TwoFactor::find_by_user_and_type(&UserId::from(u1.clone()), TwoFactorType::Authenticator, conn)
            .await
            .expect("valid authenticator must remain usable");
        assert!(u1_totp.enabled && u1_totp.data == "JBSWY3DPEHPK3PXP");
        let ip = crate::auth::ClientIp {
            ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        };
        let now = chrono::Utc::now().timestamp().cast_unsigned();
        let empty_code = totp_lite::totp_custom::<totp_lite::Sha1>(30, 6, b"", now);
        assert!(
            crate::api::core::two_factor::authenticator::validate_totp_code_str(
                &UserId::from(u1.clone()),
                &empty_code,
                "",
                &ip,
                conn,
            )
            .await
            .is_err(),
            "empty TOTP secret must always be rejected"
        );
        let legacy_decoded = data_encoding::BASE32.decode(u1_totp.data.as_bytes()).unwrap();
        let legacy_code = totp_lite::totp_custom::<totp_lite::Sha1>(30, 6, &legacy_decoded, now);
        crate::api::core::two_factor::authenticator::validate_totp_code_str(
            &UserId::from(u1.clone()),
            &legacy_code,
            &u1_totp.data,
            &ip,
            conn,
        )
        .await
        .expect("existing non-20-byte non-empty TOTP secret must keep authenticating");
        let u1_model = User::find_by_uuid(&UserId::from(u1.clone()), conn).await.unwrap();
        assert_eq!(u1_model.api_key(), None);
        assert_eq!(u1_model.recovery_code(), None);

        // User 2: valid U2F row still migrated to WebAuthn and legacy plaintext secrets were upgraded.
        let u2_wa = TwoFactor::find_by_user_and_type(&UserId::from(u2.clone()), TwoFactorType::Webauthn, conn)
            .await
            .expect("valid U2F row must migrate to WebAuthn");
        let u2_wa_regs: Vec<WebauthnRegistration> = serde_json::from_str(&u2_wa.data).unwrap();
        assert_eq!(u2_wa_regs.len(), 1);
        assert!(u2_wa_regs[0].migrated && u2_wa_regs[0].name == "Good U2F");
        let u2_u2f = TwoFactor::find_by_user_and_type(&UserId::from(u2.clone()), TwoFactorType::U2f, conn)
            .await
            .expect("migrated U2F row remains readable");
        let u2_u2f_regs: Vec<U2FRegistration> = serde_json::from_str(&u2_u2f.data).unwrap();
        assert_eq!(u2_u2f_regs[0].migrated, Some(true));
        let u2_model = User::find_by_uuid(&UserId::from(u2.clone()), conn).await.unwrap();
        assert_eq!(u2_model.api_key().as_deref(), Some("PLAINAPI2"));
        assert_eq!(u2_model.recovery_code().as_deref(), Some("PLAINREC2"));

        // User 3: corrupt U2F row disabled; unopenable WebAuthn row untouched and fails closed on load.
        let u3_u2f_enabled: bool = conn
            .run({
                let id = u3_tf_u2f.clone();
                move |c| twofactor::table.find(&id).select(twofactor::enabled).first(c).unwrap()
            })
            .await;
        assert!(!u3_u2f_enabled, "corrupt U2F row must be disabled");
        let u3_wa_stored: String = conn
            .run({
                let id = u3_tf_wa.clone();
                move |c| twofactor::table.find(&id).select(twofactor::data).first(c).unwrap()
            })
            .await;
        assert_eq!(u3_wa_stored, u3_bad_wa_check);
        assert!(
            TwoFactor::find_by_user_and_type(&UserId::from(u3.clone()), TwoFactorType::Webauthn, conn).await.is_none()
        );
        let u3_factors = TwoFactor::find_by_user(&UserId::from(u3.clone()), conn).await;
        let u3_wa_loaded = u3_factors.iter().find(|tf| tf.atype == TwoFactorType::Webauthn as i32).unwrap();
        assert!(!u3_wa_loaded.enabled && u3_wa_loaded.data.is_empty());

        // User 4: existing unopenable WebAuthn row was not clobbered by U2F migration.
        let u4_wa_stored: String = conn
            .run({
                let id = u4_tf_wa.clone();
                move |c| twofactor::table.find(&id).select(twofactor::data).first(c).unwrap()
            })
            .await;
        assert_eq!(u4_wa_stored, u4_bad_wa_check);
        assert!(
            TwoFactor::find_by_user_and_type(&UserId::from(u4.clone()), TwoFactorType::Webauthn, conn).await.is_none()
        );

        // User 5: invalid pub_key U2F row was disabled instead of panicking.
        let u5_u2f_enabled: bool = conn
            .run({
                let id = u5_tf_u2f.clone();
                move |c| twofactor::table.find(&id).select(twofactor::enabled).first(c).unwrap()
            })
            .await;
        assert!(!u5_u2f_enabled, "invalid pub_key U2F row must be disabled");
        assert!(
            TwoFactor::find_by_user_and_type(&UserId::from(u5.clone()), TwoFactorType::Webauthn, conn).await.is_none()
        );

        // Org 1: unopenable org API key fails closed without affecting startup.
        let org1_key = OrganizationApiKey::find_by_org_uuid(&OrganizationId::from(org1), conn).await.unwrap();
        assert_eq!(org1_key.api_key(), None);
    }

    /// `TwoFactor::swap_data` must compare against opened data, seal updated rows, and reject stale callers.
    pub async fn twofactor_swap_data_works_on_sealed_rows(conn: &DbConn) {
        let (uid_str, _, _) = conn.run(|c| seed_user(c, 99, "RECOVER99", "APIKEY99", "TOTP99")).await;
        let uid = UserId::from(uid_str);

        let tf = TwoFactor::new(uid.clone(), TwoFactorType::StepUp, "state-1".to_owned());
        tf.save(conn).await.unwrap();

        let (tf_id, raw1): (String, String) = conn
            .run({
                let uid = uid.clone();
                move |c| {
                    twofactor::table
                        .filter(twofactor::user_uuid.eq(&uid))
                        .filter(twofactor::atype.eq(TwoFactorType::StepUp as i32))
                        .select((twofactor::uuid, twofactor::data))
                        .first(c)
                        .unwrap()
                }
            })
            .await;
        assert!(crypto::is_sealed(&raw1), "saved step-up row must be sealed at rest");

        let loaded = TwoFactor::find_by_user_and_type(&uid, TwoFactorType::StepUp, conn).await.unwrap();
        assert_eq!(loaded.data, "state-1");

        assert!(loaded.swap_data(Some("state-2".to_owned()), conn).await.unwrap());
        assert!(
            !loaded.swap_data(Some("state-stale".to_owned()), conn).await.unwrap(),
            "stale swap_data must not overwrite newer state",
        );

        let raw2 = conn
            .run({
                let id = tf_id.clone();
                move |c| twofactor_data(c, &id)
            })
            .await;
        assert!(crypto::is_sealed(&raw2), "updated step-up row must stay sealed at rest");
        assert_eq!(crypto::open("twofactor", "data", &tf_id, &raw2).as_deref(), Some("state-2"));

        let loaded2 = TwoFactor::find_by_user_and_type(&uid, TwoFactorType::StepUp, conn).await.unwrap();
        assert_eq!(loaded2.data, "state-2");
        assert!(loaded2.swap_data(None, conn).await.unwrap());
        assert!(!loaded2.swap_data(None, conn).await.unwrap(), "second delete must return false");
        assert!(TwoFactor::find_by_user_and_type(&uid, TwoFactorType::StepUp, conn).await.is_none());
    }
}

#[cfg(any(postgresql, mysql))]
fn external_test_dsn(var: &str) -> Option<String> {
    if let Ok(dsn) = std::env::var(var)
        && !dsn.is_empty()
    {
        return Some(dsn);
    }
    assert!(
        std::env::var("KY_TEST_REQUIRE_EXTERNAL_DB").as_deref() != Ok("1"),
        "{var} must be set when KY_TEST_REQUIRE_EXTERNAL_DB=1"
    );
    None
}

#[cfg(sqlite)]
mod sqlite_stored_secret_tests {
    use diesel::RunQueryDsl;

    use super::db_suite;
    use crate::db::{test_sqlite_conn, test_sqlite_conn_at, test_sqlite_pool};

    #[test]
    fn upgrade_seals_old_rows_and_is_idempotent() {
        db_suite::upgrade_seals_old_rows_and_is_idempotent(&mut test_sqlite_conn());
    }

    #[test]
    fn rerun_after_partial_upgrade_finishes_without_double_sealing() {
        db_suite::rerun_after_partial_upgrade_finishes_without_double_sealing(&mut test_sqlite_conn());
    }

    #[test]
    fn sealed_value_copied_to_another_row_does_not_open() {
        db_suite::sealed_value_copied_to_another_row_does_not_open(&mut test_sqlite_conn());
    }

    #[test]
    fn old_refresh_token_keeps_working_and_is_hashed_on_use() {
        db_suite::old_refresh_token_keeps_working_and_is_hashed_on_use(&mut test_sqlite_conn());
    }

    #[test]
    fn stored_hash_is_not_a_refresh_token() {
        db_suite::stored_hash_is_not_a_refresh_token(&mut test_sqlite_conn());
    }

    #[test]
    fn login_rotates_the_token_and_revocation_wins() {
        db_suite::login_rotates_the_token_and_revocation_wins(&mut test_sqlite_conn());
    }

    #[test]
    fn concurrent_upgrade_seals_each_row_once() {
        let dir = std::env::temp_dir().join(format!("kv-seal-{}", crate::crypto::generate_id::<8>()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.sqlite3");
        let url = format!("sqlite://{}", db_path.display());
        let mut init = test_sqlite_conn_at(&url);
        diesel::sql_query("PRAGMA journal_mode = WAL").execute(&mut init).unwrap();
        drop(init);

        db_suite::concurrent_upgrade_seals_each_row_once(|| test_sqlite_conn_at(&url));
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn near_limit_twofactor_data_seals_and_opens() {
        db_suite::near_limit_twofactor_data_seals_and_opens(&mut test_sqlite_conn());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn startup_migrations_skip_unopenable_and_corrupt_sealed_rows() {
        let pool = test_sqlite_pool().await;
        let conn = pool.get_test().await;
        db_suite::startup_migrations_skip_unopenable_and_corrupt_sealed_rows(&conn).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn twofactor_swap_data_works_on_sealed_rows() {
        let pool = test_sqlite_pool().await;
        let conn = pool.get_test().await;
        db_suite::twofactor_swap_data_works_on_sealed_rows(&conn).await;
    }
}

#[cfg(postgresql)]
mod postgresql_stored_secret_tests {
    use super::{db_suite, external_test_dsn};
    use crate::db::TestPgDb;

    fn with_pg<F: FnOnce(&TestPgDb)>(f: F) {
        let Some(dsn) = external_test_dsn("KY_TEST_POSTGRES_DSN") else {
            return;
        };
        let db = TestPgDb::create(&dsn);
        f(&db);
    }

    #[test]
    fn upgrade_seals_old_rows_and_is_idempotent() {
        with_pg(|db| db_suite::upgrade_seals_old_rows_and_is_idempotent(&mut db.connect()));
    }

    #[test]
    fn rerun_after_partial_upgrade_finishes_without_double_sealing() {
        with_pg(|db| db_suite::rerun_after_partial_upgrade_finishes_without_double_sealing(&mut db.connect()));
    }

    #[test]
    fn sealed_value_copied_to_another_row_does_not_open() {
        with_pg(|db| db_suite::sealed_value_copied_to_another_row_does_not_open(&mut db.connect()));
    }

    #[test]
    fn old_refresh_token_keeps_working_and_is_hashed_on_use() {
        with_pg(|db| db_suite::old_refresh_token_keeps_working_and_is_hashed_on_use(&mut db.connect()));
    }

    #[test]
    fn stored_hash_is_not_a_refresh_token() {
        with_pg(|db| db_suite::stored_hash_is_not_a_refresh_token(&mut db.connect()));
    }

    #[test]
    fn login_rotates_the_token_and_revocation_wins() {
        with_pg(|db| db_suite::login_rotates_the_token_and_revocation_wins(&mut db.connect()));
    }

    #[test]
    fn concurrent_upgrade_seals_each_row_once() {
        with_pg(|db| db_suite::concurrent_upgrade_seals_each_row_once(|| db.connect()));
    }

    #[test]
    fn near_limit_twofactor_data_seals_and_opens() {
        with_pg(|db| {
            db_suite::near_limit_twofactor_data_seals_and_opens(&mut db.connect());
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn startup_migrations_skip_unopenable_and_corrupt_sealed_rows() {
        let Some(dsn) = external_test_dsn("KY_TEST_POSTGRES_DSN") else {
            return;
        };
        let db = TestPgDb::create(&dsn);
        let pool = db.pool();
        let conn = pool.get_test().await;
        db_suite::startup_migrations_skip_unopenable_and_corrupt_sealed_rows(&conn).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn twofactor_swap_data_works_on_sealed_rows() {
        let Some(dsn) = external_test_dsn("KY_TEST_POSTGRES_DSN") else {
            return;
        };
        let db = TestPgDb::create(&dsn);
        let pool = db.pool();
        let conn = pool.get_test().await;
        db_suite::twofactor_swap_data_works_on_sealed_rows(&conn).await;
    }
}

#[cfg(mysql)]
mod mysql_stored_secret_tests {
    use super::{db_suite, external_test_dsn};
    use crate::{crypto, db::TestMysqlDb};

    fn with_mysql<F: FnOnce(&TestMysqlDb)>(f: F) {
        let Some(dsn) = external_test_dsn("KY_TEST_MYSQL_DSN") else {
            return;
        };
        let db = TestMysqlDb::create(&dsn);
        f(&db);
    }

    #[test]
    fn upgrade_seals_old_rows_and_is_idempotent() {
        with_mysql(|db| db_suite::upgrade_seals_old_rows_and_is_idempotent(&mut db.connect()));
    }

    #[test]
    fn rerun_after_partial_upgrade_finishes_without_double_sealing() {
        with_mysql(|db| db_suite::rerun_after_partial_upgrade_finishes_without_double_sealing(&mut db.connect()));
    }

    #[test]
    fn sealed_value_copied_to_another_row_does_not_open() {
        with_mysql(|db| db_suite::sealed_value_copied_to_another_row_does_not_open(&mut db.connect()));
    }

    #[test]
    fn old_refresh_token_keeps_working_and_is_hashed_on_use() {
        with_mysql(|db| db_suite::old_refresh_token_keeps_working_and_is_hashed_on_use(&mut db.connect()));
    }

    #[test]
    fn stored_hash_is_not_a_refresh_token() {
        with_mysql(|db| db_suite::stored_hash_is_not_a_refresh_token(&mut db.connect()));
    }

    #[test]
    fn login_rotates_the_token_and_revocation_wins() {
        with_mysql(|db| db_suite::login_rotates_the_token_and_revocation_wins(&mut db.connect()));
    }

    #[test]
    fn concurrent_upgrade_seals_each_row_once() {
        with_mysql(|db| db_suite::concurrent_upgrade_seals_each_row_once(|| db.connect()));
    }

    #[test]
    fn near_limit_twofactor_data_seals_and_rollback_keeps_mediumtext() {
        with_mysql(|db| {
            let mut conn = db.connect();
            let (tf_id, large_plain) = db_suite::near_limit_twofactor_data_seals_and_opens(&mut conn);
            drop(conn);

            // Rolling back the widening migration must not narrow or truncate sealed values over 65,535 bytes.
            db.revert_last_migration().expect("revert twofactor.data widening migration");
            let mut conn = db.connect();
            let stored = db_suite::twofactor_data(&mut conn, &tf_id);
            assert!(stored.len() > 65_535);
            assert_eq!(crypto::open("twofactor", "data", &tf_id, &stored).as_deref(), Some(large_plain.as_str()));
            drop(conn);

            db.run_pending_migrations().expect("reapply twofactor.data widening migration");
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn startup_migrations_skip_unopenable_and_corrupt_sealed_rows() {
        let Some(dsn) = external_test_dsn("KY_TEST_MYSQL_DSN") else {
            return;
        };
        let db = TestMysqlDb::create(&dsn);
        let pool = db.pool();
        let conn = pool.get_test().await;
        db_suite::startup_migrations_skip_unopenable_and_corrupt_sealed_rows(&conn).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn twofactor_swap_data_works_on_sealed_rows() {
        let Some(dsn) = external_test_dsn("KY_TEST_MYSQL_DSN") else {
            return;
        };
        let db = TestMysqlDb::create(&dsn);
        let pool = db.pool();
        let conn = pool.get_test().await;
        db_suite::twofactor_swap_data_works_on_sealed_rows(&conn).await;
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
