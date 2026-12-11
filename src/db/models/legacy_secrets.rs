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
