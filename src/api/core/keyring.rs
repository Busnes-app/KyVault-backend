//! Hosted Vault keyring unlock (KyIdentity #420, "Krotri Vault: Unlock with the Suite Keyring").
//!
//! The server stores the user key wrapped under the Vault keyring subkey (`keyring/1`, 97 bytes)
//! and three short-lived single-use records per login session: the sign-in binding, the first-key
//! allowance and the step-up proof. It never receives the subkey, a KEK, the seed or the `#kh=`
//! fragment. A binding carries a spent code and nonce: never log one.

use chrono::{DateTime, NaiveDateTime, TimeDelta, Utc};
use diesel::prelude::*;
use openidconnect::{PkceCodeChallenge, PkceCodeVerifier};
use rocket::{
    Request, Route,
    http::{CookieJar, Status},
    request::{FromRequest, Outcome},
    response::{self, Responder, Response, content::RawHtml},
    serde::json::Json,
};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{
        EmptyResult, JsonResult,
        core::accounts::{KDFData, clean_password_hint, enforce_password_hint_setting, set_kdf_data},
    },
    auth::{BindingHeaders, Headers, Secure},
    crypto,
    db::{
        DbConn, DbConnInner, DbPool,
        models::{Device, OIDCAuthenticatedUser, SsoAuth, SsoUser, User, lock_tenant},
        schema::{device_revocations, sso_key_setup, sso_keyring_bindings, sso_stepup, user_keyrings, users},
    },
    error::{Error, MapResult},
    sso::{OIDCCode, OIDCCodeChallenge, OIDCCodeVerifier, OIDCIdentifier, OIDCState},
    sso_client::Client,
};

pub const FINISH_SETUP: &str = "Finish setting up Krotri Vault in the web vault or the Krotri Vault app.";
/// The `400` message the web vault keys on to open the KyIdentity step-up (MULTI_TENANCY.md).
pub const STEP_UP_REQUIRED: &str = "Confirm it's you with Krotri Account to continue";
/// The step-up result page's script: same-origin, so the vault's CSP allows it.
pub const STEP_UP_SCRIPT: &str = "window.opener&&window.opener.postMessage({type:\"ky-keyring-step-up\",\
ok:document.documentElement.dataset.ok===\"1\"},location.origin);window.close();\n";

const STEP_UP_PREFIX: &str = "kykeyring.";
const ACR_PASSWORD: &str = "urn:kysignon:acr:password";
const ACR_MFA: &str = "urn:kysignon:acr:mfa";
/// `0x01 | key_version[4, BE] | nonce[12] | AES-256-GCM(user key[64]) | tag[16]`.
const ENVELOPE_LEN: usize = 97;
const KEY_VERSION: i32 = 1;
const BINDING_SECS: i64 = 60;
const STEP_UP_SECS: i64 = 300;
const MAX_KEY_LEN: usize = 16_384;

pub fn routes() -> Vec<Route> {
    routes![claim_binding, get_keyring, initialize, put_wrap, delete_wrap, set_master_password, step_up_start]
}

/// Mounts a route only in multi-tenant mode: single-tenant answers `404` before any other guard.
pub struct Hosted;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Hosted {
    type Error = ();

    async fn from_request(_: &'r Request<'_>) -> Outcome<Self, ()> {
        if CONFIG.is_multi_tenant() {
            Outcome::Success(Hosted)
        } else {
            Outcome::Forward(Status::NotFound)
        }
    }
}

/// Hosted: a stock client never writes the first key of an account. Spec §2.3 fixes `403`: the
/// stock client signs out, and the only way on is the web vault or the Krotri Vault app.
pub fn refuse_stock_first_key(hosted: bool, user: &User) -> EmptyResult {
    if hosted && user.is_uninitialised() {
        err_code!(FINISH_SETUP, 403)
    }
    Ok(())
}

/// Port of `ky-primitives/keyringhandoff.ValidatePublicKey`: the canonical unpadded base64url of a
/// 1216-byte X-Wing public key (ML-KEM-768 then X25519) whose ML-KEM part decodes canonically,
/// every 12-bit coefficient below q = 3329 (FIPS 203 §7.2). Any 32-byte X25519 key parses.
pub fn valid_keyring_pk(pk: &str) -> bool {
    let Ok(raw) = data_encoding::BASE64URL_NOPAD.decode(pk.as_bytes()) else {
        return false;
    };
    raw.len() == 1216
        && raw[..1152].as_chunks::<3>().0.iter().all(|b| {
            let (b0, b1, b2) = (u16::from(b[0]), u16::from(b[1]), u16::from(b[2]));
            (b0 | (b1 & 0x0f) << 8) < 3329 && (b1 >> 4 | b2 << 4) < 3329
        })
}

pub fn is_step_up_state(state: &str) -> bool {
    CONFIG.is_multi_tenant() && state.starts_with(STEP_UP_PREFIX)
}

/// `POST /connect/authorize/keyring` accepts only `web`, whose callback is the same-origin
/// connector page: a custom-scheme or localhost callback would receive `#kh=`.
pub fn check_keyring_start(client_id: &str, method: &str, state: &str, pk: Option<&str>) -> Result<String, Error> {
    if client_id != "web" || method != "S256" || state.starts_with(STEP_UP_PREFIX) {
        err_code!("Unsupported keyring authorize request", 400)
    }
    let Some(pk) = pk.filter(|pk| valid_keyring_pk(pk)) else {
        err_code!("Invalid keyring_pk", 400)
    };
    Ok(pk.to_owned())
}

/// Hosted `oidc-signin`: every callback but a keyring sign-in ends its `Location` with an explicit
/// empty fragment, which replaces any `#kh=` the browser would otherwise carry over.
pub fn seal_fragment(url: &mut url::Url, sso_auth: &SsoAuth) {
    if sso_auth.keyring_pk.is_none() {
        url.set_fragment(Some(""));
    }
}

fn valid_envelope(envelope: &str, version: i32) -> bool {
    version == KEY_VERSION
        && data_encoding::BASE64
            .decode(envelope.as_bytes())
            .is_ok_and(|e| e.len() == ENVELOPE_LEN && e[0] == 1 && e[1..5] == version.to_be_bytes())
}

fn ids(headers: &Headers, missing_status: u16) -> Result<(String, String, String), Error> {
    let Some(sid) = headers.session_id.as_deref().filter(|s| !s.trim().is_empty()) else {
        err_code!("Token missing session identifier", missing_status)
    };
    Ok((headers.device.uuid.to_string(), headers.user.uuid.to_string(), sid.to_owned()))
}

fn now() -> NaiveDateTime {
    Utc::now().naive_utc()
}

/// An account with no key of any kind (spec §2.3).
macro_rules! uninitialised {
    () => {
        users::private_key
            .is_null()
            .and(users::public_key.is_null())
            .and(users::password_hash.eq(Vec::<u8>::new()))
            .and(users::akey.eq(""))
            .and(diesel::dsl::not(diesel::dsl::exists(
                user_keyrings::table.filter(user_keyrings::user_uuid.eq(users::uuid)),
            )))
    };
}

/// Whether the account has a keyring wrap. Checked after locking the `users` row so MySQL's
/// InnoDB never takes a shared gap lock on `user_keyrings` inside an `UPDATE users` subquery.
fn user_has_wrap(c: &mut DbConnInner, user: &str) -> QueryResult<bool> {
    diesel::select(diesel::dsl::exists(user_keyrings::table.find(user))).get_result(c)
}

fn insert_wrap(c: &mut DbConnInner, user: &str, envelope: &str) -> QueryResult<usize> {
    diesel::insert_into(user_keyrings::table)
        .values((
            user_keyrings::user_uuid.eq(user),
            user_keyrings::keyring_user_key.eq(envelope),
            user_keyrings::key_version.eq(KEY_VERSION),
        ))
        .execute(c)
}

/// A transaction that takes SQLite's write lock up front, so a racing writer waits for it instead of
/// failing to upgrade its read lock. Other backends serialise on the guarded `UPDATE`.
fn write_tx<T>(conn: &mut DbConnInner, f: impl FnOnce(&mut DbConnInner) -> Result<T, Error>) -> Result<T, Error> {
    #[cfg(sqlite)]
    #[allow(irrefutable_let_patterns, reason = "single-variant when only sqlite is compiled in")]
    if let DbConnInner::Sqlite(c) = conn {
        use diesel::connection::{AnsiTransactionManager, TransactionManager};
        AnsiTransactionManager::begin_transaction_sql(c, "BEGIN IMMEDIATE")?;
        let res = f(conn);
        #[allow(irrefutable_let_patterns, reason = "single-variant when only sqlite is compiled in")]
        if let DbConnInner::Sqlite(c) = conn {
            match res {
                Ok(_) => AnsiTransactionManager::commit_transaction(c)?,
                Err(_) => AnsiTransactionManager::rollback_transaction(c)?,
            }
        }
        return res;
    }
    conn.transaction(f)
}

// ---- Sign-in binding (§2.1 steps 4-5) ----

/// What a keyring sign-in needs for its binding, taken before `redeem` spends `sso_auth`.
pub struct KeyringFlow {
    keyring_pk: String,
    nonce: String,
    code: String,
    delivered: bool,
}

/// Hosted token exchange: a delivered handoff is accepted only on a keyring sign-in (the `web`
/// start is the only one that stores `keyring_pk`), and the claim must name the token's org.
pub fn check_handoff_claim(sso_auth: &SsoAuth, user: &OIDCAuthenticatedUser) -> Result<Option<KeyringFlow>, Error> {
    let claim = user.keyring.as_ref();
    if claim.is_some_and(|k| k.org_id.is_none() || k.org_id != user.org_id) {
        err_code!("The keyring handoff names another organization", 403)
    }
    let delivered = claim.is_some_and(|k| k.delivered);
    match (&sso_auth.keyring_pk, &sso_auth.code_response) {
        (Some(pk), Some(code)) => Ok(Some(KeyringFlow {
            keyring_pk: pk.clone(),
            nonce: sso_auth.nonce.clone(),
            code: code.to_string(),
            delivered,
        })),
        _ if delivered => err_code!("A keyring handoff arrived on a sign-in that did not ask for one", 403),
        _ => Ok(None),
    }
}

pub struct PendingBinding {
    binding: String,
    delivered: bool,
}

/// The binding ky-ui's `consumeHandoff` rebuilds the handoff transcript from (`HandoffBinding`).
pub fn binding_for(
    flow: &KeyringFlow,
    has_wrap: bool,
    auth: &OIDCAuthenticatedUser,
    export_only: bool,
) -> PendingBinding {
    let redirect_uri = CONFIG.sso_redirect_url().map(|u| u.as_str().to_owned()).unwrap_or_default();
    binding_with(flow, has_wrap, auth, export_only, &CONFIG.sso_client_id(), &redirect_uri)
}

/// `binding_for` without CONFIG, so unit tests never initialise it.
fn binding_with(
    flow: &KeyringFlow,
    has_wrap: bool,
    auth: &OIDCAuthenticatedUser,
    export_only: bool,
    client_id: &str,
    redirect_uri: &str,
) -> PendingBinding {
    // An export-only session expects a handoff only when there is a keyring wrap to open (§5.4).
    // `delivered` never affects `handoff_expected`: KyIdentity may send either `true` or `false`
    // for export-only handoffs, and `claim_binding_tx` never grants an allowance for export-only.
    let handoff_expected = !auth.is_staff_admin && (!export_only || has_wrap);
    let binding = json!({
        "handoff_expected": handoff_expected,
        "issuer": auth.issuer,
        "org_id": auth.org_id,
        "user_id": auth.subject,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code": flow.code,
        "nonce": flow.nonce,
        "keyring_pk": flow.keyring_pk,
    });
    PendingBinding {
        binding: binding.to_string(),
        delivered: flow.delivered,
    }
}

impl PendingBinding {
    pub async fn save(self, device: &Device, session_id: &str, conn: &DbConn) -> EmptyResult {
        let (dev, user, sid, ts) =
            (device.uuid.to_string(), device.user_uuid.to_string(), session_id.to_owned(), now());
        conn.run(move |c| record_binding_tx(c, &dev, &user, &sid, &self.binding, self.delivered, ts)).await
    }
}

/// Replaces the device's binding with a new one that can be claimed for 60 s by the same login session.
fn record_binding_tx(
    conn: &mut DbConnInner,
    device: &str,
    user: &str,
    session_id: &str,
    binding: &str,
    delivered: bool,
    now: NaiveDateTime,
) -> EmptyResult {
    if session_id.trim().is_empty() {
        err_code!("Session identifier missing", 400)
    }
    let expires = now + TimeDelta::seconds(BINDING_SECS);
    let values = (
        sso_keyring_bindings::device_uuid.eq(device),
        sso_keyring_bindings::user_uuid.eq(user),
        sso_keyring_bindings::session_id.eq(session_id),
        sso_keyring_bindings::binding.eq(binding),
        sso_keyring_bindings::delivered.eq(delivered),
        sso_keyring_bindings::expires_at.eq(expires),
    );
    let update = (
        sso_keyring_bindings::session_id.eq(session_id),
        sso_keyring_bindings::binding.eq(binding),
        sso_keyring_bindings::delivered.eq(delivered),
        sso_keyring_bindings::expires_at.eq(expires),
    );
    match conn {
        #[cfg(mysql)]
        DbConnInner::Mysql(c) => diesel::insert_into(sso_keyring_bindings::table)
            .values(values)
            .on_conflict(diesel::dsl::DuplicatedKeys)
            .do_update()
            .set(update)
            .execute(c),
        #[cfg(postgresql)]
        DbConnInner::Postgresql(c) => diesel::insert_into(sso_keyring_bindings::table)
            .values(values)
            .on_conflict((sso_keyring_bindings::device_uuid, sso_keyring_bindings::user_uuid))
            .do_update()
            .set(update)
            .execute(c),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(c) => diesel::insert_into(sso_keyring_bindings::table)
            .values(values)
            .on_conflict((sso_keyring_bindings::device_uuid, sso_keyring_bindings::user_uuid))
            .do_update()
            .set(update)
            .execute(c),
    }
    .map_res("Error recording keyring binding")
}

/// Claims the login session's binding once: the row goes in this transaction only when the
/// initiating session matches. A delivered, ordinary claim on an uninitialised account grants
/// the 60 s first-key allowance bound to the same session. Returns `(binding, delivered, allowance)`.
fn claim_binding_tx(
    conn: &mut DbConnInner,
    device: &str,
    user: &str,
    session_id: &str,
    export_only: bool,
    now: NaiveDateTime,
) -> QueryResult<Option<(String, bool, bool)>> {
    if session_id.trim().is_empty() {
        return Ok(None);
    }
    conn.transaction(|c| {
        let mine =
            || sso_keyring_bindings::table.find((device, user)).filter(sso_keyring_bindings::session_id.eq(session_id));
        let row: Option<(String, bool, NaiveDateTime)> = mine()
            .select((sso_keyring_bindings::binding, sso_keyring_bindings::delivered, sso_keyring_bindings::expires_at))
            .first(c)
            .optional()?;
        let deleted = diesel::delete(mine()).execute(c)?;
        let Some((binding, delivered, _)) = row.filter(|r| deleted == 1 && r.2 > now) else {
            return Ok(None);
        };
        let allowance = delivered
            && !export_only
            && diesel::select(diesel::dsl::exists(users::table.find(user).filter(uninitialised!()))).get_result(c)?;
        if allowance {
            let expires = now + TimeDelta::seconds(BINDING_SECS);
            let values = (
                sso_key_setup::device_uuid.eq(device),
                sso_key_setup::user_uuid.eq(user),
                sso_key_setup::session_id.eq(session_id),
                sso_key_setup::expires_at.eq(expires),
            );
            let update = (sso_key_setup::session_id.eq(session_id), sso_key_setup::expires_at.eq(expires));
            match c {
                #[cfg(mysql)]
                DbConnInner::Mysql(c) => diesel::insert_into(sso_key_setup::table)
                    .values(values)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set(update)
                    .execute(c)?,
                #[cfg(postgresql)]
                DbConnInner::Postgresql(c) => diesel::insert_into(sso_key_setup::table)
                    .values(values)
                    .on_conflict((sso_key_setup::device_uuid, sso_key_setup::user_uuid))
                    .do_update()
                    .set(update)
                    .execute(c)?,
                #[cfg(sqlite)]
                DbConnInner::Sqlite(c) => diesel::insert_into(sso_key_setup::table)
                    .values(values)
                    .on_conflict((sso_key_setup::device_uuid, sso_key_setup::user_uuid))
                    .do_update()
                    .set(update)
                    .execute(c)?,
            };
        }
        Ok(Some((binding, delivered, allowance)))
    })
}

#[post("/tenancy/keyring/binding")]
async fn claim_binding(headers: BindingHeaders, conn: DbConn) -> JsonResult {
    let (device, user, sid) = ids(&headers.headers, 403)?;
    let (export_only, ts) = (headers.export_only, now());
    let claimed: Option<(String, bool, bool)> = conn
        .run(move |c| claim_binding_tx(c, &device, &user, &sid, export_only, ts))
        .await
        .map_res("Error claiming keyring binding")?;
    let Some((binding, delivered, allowance)) = claimed else {
        err_code!("Keyring binding not found", 404)
    };
    let mut v: Value = serde_json::from_str(&binding)?;
    v["delivered"] = delivered.into();
    v["allowance"] = allowance.into();
    Ok(Json(v))
}

#[get("/tenancy/keyring")]
async fn get_keyring(_hosted: Hosted, headers: Headers, conn: DbConn) -> JsonResult {
    let user = headers.user;
    let Some((key, version)) = user.keyring_wrap(&conn).await else {
        err_code!("This account has no keyring wrap", 404)
    };
    Ok(Json(json!({
        "keyVersion": version,
        "keyringUserKey": key,
        "hasMasterPassword": !user.password_hash.is_empty(),
    })))
}

// ---- The one initializer (§2.3) ----

#[derive(Clone, Copy, PartialEq, Eq)]
enum Proof {
    AllowanceOrStepUp,
    StepUp,
}

/// Spends the login session's live allowance (when `proof` allows one), else its verified step-up.
fn consume_proof(
    c: &mut DbConnInner,
    device: &str,
    user: &str,
    session_id: &str,
    proof: Proof,
    now: NaiveDateTime,
) -> QueryResult<bool> {
    if session_id.trim().is_empty() {
        return Ok(false);
    }
    if proof == Proof::AllowanceOrStepUp
        && diesel::delete(
            sso_key_setup::table
                .find((device, user))
                .filter(sso_key_setup::session_id.eq(session_id))
                .filter(sso_key_setup::expires_at.gt(now)),
        )
        .execute(c)?
            == 1
    {
        return Ok(true);
    }
    let spent = diesel::delete(
        sso_stepup::table
            .find((device, user))
            .filter(sso_stepup::session_id.eq(session_id))
            .filter(sso_stepup::verified.eq(true))
            .filter(sso_stepup::expires_at.gt(now)),
    )
    .execute(c)?;
    Ok(spent == 1)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InitializeData {
    keyring_user_key: String,
    key_version: i32,
    public_key: String,
    encrypted_private_key: String,
}

/// The only first-key write in hosted mode. It spends the proof and inserts the keys in one
/// transaction; the `<uninitialised>` predicate is the serialisation point, so of two racing
/// initializers the second changes no row and answers `409`.
fn initialize_hosted_account(
    conn: &mut DbConnInner,
    device: &str,
    user: &str,
    session_id: &str,
    keys: &InitializeData,
    now: NaiveDateTime,
) -> EmptyResult {
    write_tx(conn, |c| {
        if !consume_proof(c, device, user, session_id, Proof::AllowanceOrStepUp, now)? {
            err_code!(STEP_UP_REQUIRED, 400)
        }
        let set = diesel::update(
            users::table
                .find(user)
                .filter(users::private_key.is_null())
                .filter(users::public_key.is_null())
                .filter(users::password_hash.eq(Vec::<u8>::new()))
                .filter(users::akey.eq("")),
        )
        .set((
            users::public_key.eq(&keys.public_key),
            users::private_key.eq(&keys.encrypted_private_key),
            users::updated_at.eq(now),
        ))
        .execute(c)?;
        if set != 1 || user_has_wrap(c, user)? {
            err_code!("This vault is already set up", 409)
        }
        insert_wrap(c, user, &keys.keyring_user_key)?;
        Ok(())
    })
}

#[post("/tenancy/keyring/initialize", data = "<data>")]
async fn initialize(_hosted: Hosted, data: Json<InitializeData>, headers: Headers, conn: DbConn) -> JsonResult {
    let keys = data.into_inner();
    let bounded = |s: &str| !s.trim().is_empty() && s.len() <= MAX_KEY_LEN;
    if !valid_envelope(&keys.keyring_user_key, keys.key_version)
        || !bounded(&keys.public_key)
        || data_encoding::BASE64.decode(keys.public_key.as_bytes()).is_err()
        || !bounded(&keys.encrypted_private_key)
    {
        err_code!("Invalid keys", 400)
    }
    let (device, user, sid) = ids(&headers, 401)?;
    let ts = now();
    conn.run(move |c| initialize_hosted_account(c, &device, &user, &sid, &keys, ts)).await?;
    Ok(Json(json!({})))
}

// ---- Later changes (§3.2) ----

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WrapData {
    keyring_user_key: String,
    key_version: i32,
    master_password_hash: String,
}

/// Rotation takes the tenant lock before the user lock, as hosted cipher writes do.
pub(super) fn lock_key_rotation(c: &mut DbConnInner, user: &User) -> EmptyResult {
    let tid = crate::tenancy::require_user_tenant(user)?;
    if lock_tenant(c, tid)?.is_none() {
        err_code!("Vault tenant not found", 403)
    }
    let account = users::table
        .find(&user.uuid)
        .filter(users::tenant_id.eq(tid))
        .filter(users::enabled.eq(true))
        .filter(users::security_stamp.eq(&user.security_stamp))
        .select(users::uuid);
    let locked = match c {
        #[cfg(postgresql)]
        DbConnInner::Postgresql(pg) => account.for_update().first::<String>(pg).optional()?,
        #[cfg(mysql)]
        DbConnInner::Mysql(mysql) => account.for_update().first::<String>(mysql).optional()?,
        #[cfg(sqlite)]
        DbConnInner::Sqlite(sqlite) => account.first::<String>(sqlite).optional()?,
    };
    if locked.is_none() {
        err_code!("The account changed; sign in again", 409)
    }
    if user_has_wrap(c, &user.uuid)? {
        err_code!("Remove Krotri Account unlock before rotating your encryption key", 409)
    }
    Ok(())
}

/// Rotation changes the stamp even when it keeps the same master password.
fn put_wrap_tx(c: &mut DbConnInner, user: &User, envelope: &str, now: NaiveDateTime) -> EmptyResult {
    write_tx(c, |c| {
        let same = diesel::update(
            users::table
                .find(&user.uuid)
                .filter(users::enabled.eq(true))
                .filter(users::security_stamp.eq(&user.security_stamp))
                .filter(users::password_hash.eq(&user.password_hash))
                .filter(users::akey.ne("")),
        )
        .set(users::updated_at.eq(now))
        .execute(c)?;
        if same != 1 || user_has_wrap(c, &user.uuid)? {
            err_code!("This account already has a keyring wrap", 409)
        }
        insert_wrap(c, &user.uuid.to_string(), envelope)?;
        Ok(())
    })
}

/// Removes the wrap only while the account still has the master password the route checked.
fn delete_wrap_tx(c: &mut DbConnInner, user: &User, now: NaiveDateTime) -> EmptyResult {
    write_tx(c, |c| {
        let same = diesel::update(
            users::table
                .find(&user.uuid)
                .filter(users::enabled.eq(true))
                .filter(users::security_stamp.eq(&user.security_stamp))
                .filter(users::password_hash.eq(&user.password_hash))
                .filter(users::password_hash.ne(Vec::<u8>::new()))
                .filter(users::akey.ne("")),
        )
        .set(users::updated_at.eq(now))
        .execute(c)?;
        if same != 1 || diesel::delete(user_keyrings::table.find(&user.uuid)).execute(c)? != 1 {
            err_code!("No keyring wrap to remove, or no master password to keep", 400)
        }
        Ok(())
    })
}

/// D3: a master-password account adds a keyring wrap of the user key it already holds.
#[put("/tenancy/keyring/wrap", data = "<data>")]
async fn put_wrap(_hosted: Hosted, data: Json<WrapData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data = data.into_inner();
    let user = headers.user;
    if !user.check_valid_password(&data.master_password_hash) {
        err_code!("Invalid master password", 400)
    }
    if !valid_envelope(&data.keyring_user_key, data.key_version) {
        err_code!("Invalid keyringUserKey", 400)
    }
    conn.run(move |c| put_wrap_tx(c, &user, &data.keyring_user_key, now())).await?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordData {
    master_password_hash: String,
}

/// D5: a master-password holder removes the keyring wrap. An account never ends with no wrap.
#[delete("/tenancy/keyring/wrap", data = "<data>")]
async fn delete_wrap(_hosted: Hosted, data: Json<PasswordData>, headers: Headers, conn: DbConn) -> JsonResult {
    let user = headers.user;
    if !user.check_valid_password(&data.master_password_hash) {
        err_code!("Invalid master password", 400)
    }
    conn.run(move |c| delete_wrap_tx(c, &user, now())).await?;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MasterPasswordData {
    #[serde(flatten)]
    kdf: KDFData,
    /// The existing user key, wrapped under the new master key.
    key: String,
    master_password_hash: String,
    master_password_hint: Option<String>,
}

/// Adds the optional master password to a keyring-only account, insert-only, after a step-up.
fn set_master_password_tx(
    conn: &mut DbConnInner,
    device: &str,
    session_id: &str,
    user: &User,
    now: NaiveDateTime,
) -> EmptyResult {
    let uid = user.uuid.to_string();
    write_tx(conn, |c| {
        if !consume_proof(c, device, &uid, session_id, Proof::StepUp, now)? {
            err_code!(STEP_UP_REQUIRED, 400)
        }
        let set = diesel::update(
            users::table.find(&uid).filter(users::password_hash.eq(Vec::<u8>::new())).filter(users::akey.eq("")),
        )
        .set((
            users::password_hash.eq(&user.password_hash),
            users::akey.eq(&user.akey),
            users::password_hint.eq(&user.password_hint),
            users::client_kdf_type.eq(user.client_kdf_type),
            users::client_kdf_iter.eq(user.client_kdf_iter),
            users::client_kdf_memory.eq(user.client_kdf_memory),
            users::client_kdf_parallelism.eq(user.client_kdf_parallelism),
            users::updated_at.eq(now),
        ))
        .execute(c)?;
        if set != 1 || !user_has_wrap(c, &uid)? {
            err_code!("This account already has a master password", 409)
        }
        Ok(())
    })
}

#[post("/tenancy/keyring/master-password", data = "<data>")]
async fn set_master_password(
    _hosted: Hosted,
    data: Json<MasterPasswordData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let (device, _, sid) = ids(&headers, 401)?;
    let data = data.into_inner();
    let mut user = headers.user;
    if !user.password_hash.is_empty() || !user.akey.is_empty() || user.keyring_wrap(&conn).await.is_none() {
        err_code!("This account already has a master password or has no keyring wrap", 409)
    }
    if data.master_password_hash.is_empty() || data.key.trim().is_empty() || data.key.len() > MAX_KEY_LEN {
        err_code!("A master password hash and key are required", 400)
    }
    let hint = clean_password_hint(data.master_password_hint.as_ref());
    enforce_password_hint_setting(hint.as_ref())?;
    set_kdf_data(&mut user, &data.kdf)?;
    user.password_hint = hint;
    // In memory only: no stamp reset, so the write below is the only one.
    user.set_password(&data.master_password_hash, Some(data.key), false, None, &conn).await?;
    let ts = now();
    conn.run(move |c| set_master_password_tx(c, &device, &sid, &user, ts)).await?;
    Ok(Json(json!({})))
}

// ---- Step-up (§3.1): a fresh KyIdentity password sign-in, recorded once against the login session ----

#[allow(clippy::too_many_arguments)]
fn start_step_up_tx(
    conn: &mut DbConnInner,
    device: &str,
    user: &str,
    session_id: &str,
    state: &str,
    verifier: &str,
    now: NaiveDateTime,
) -> EmptyResult {
    if session_id.trim().is_empty() {
        err_code!("Session identifier missing", 400)
    }
    let expires = now + TimeDelta::seconds(STEP_UP_SECS);
    let values = (
        sso_stepup::device_uuid.eq(device),
        sso_stepup::user_uuid.eq(user),
        sso_stepup::session_id.eq(session_id),
        sso_stepup::state.eq(state),
        sso_stepup::verifier.eq(verifier),
        sso_stepup::verified.eq(false),
        sso_stepup::created_at.eq(now),
        sso_stepup::expires_at.eq(expires),
    );
    let update = (
        sso_stepup::session_id.eq(session_id),
        sso_stepup::state.eq(state),
        sso_stepup::verifier.eq(verifier),
        sso_stepup::verified.eq(false),
        sso_stepup::created_at.eq(now),
        sso_stepup::expires_at.eq(expires),
    );
    match conn {
        #[cfg(mysql)]
        DbConnInner::Mysql(c) => diesel::insert_into(sso_stepup::table)
            .values(values)
            .on_conflict(diesel::dsl::DuplicatedKeys)
            .do_update()
            .set(update)
            .execute(c),
        #[cfg(postgresql)]
        DbConnInner::Postgresql(c) => diesel::insert_into(sso_stepup::table)
            .values(values)
            .on_conflict((sso_stepup::device_uuid, sso_stepup::user_uuid))
            .do_update()
            .set(update)
            .execute(c),
        #[cfg(sqlite)]
        DbConnInner::Sqlite(c) => diesel::insert_into(sso_stepup::table)
            .values(values)
            .on_conflict((sso_stepup::device_uuid, sso_stepup::user_uuid))
            .do_update()
            .set(update)
            .execute(c),
    }
    .map_res("Error starting keyring step-up")
}

/// Starts a KyIdentity re-authentication for this device; the SPA opens `url` in a popup.
#[post("/tenancy/keyring/step-up/start")]
async fn step_up_start(
    _hosted: Hosted,
    headers: Headers,
    cookies: &CookieJar<'_>,
    secure: Secure,
    conn: DbConn,
) -> JsonResult {
    let (device, user, sid) = ids(&headers, 401)?;
    let random = || data_encoding::BASE64URL_NOPAD.encode(&crypto::get_random_bytes::<32>());
    let verifier = random();
    let challenge = PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(verifier.clone()));
    let state = format!("{STEP_UP_PREFIX}{}", random());
    let binding_hash = crate::api::identity::set_binding_cookie(cookies, secure.https);
    let (mut url, sso_auth) = Client::authorize_url(
        OIDCState::from(state.clone()),
        OIDCCodeChallenge::from(challenge.as_str().to_owned()),
        CONFIG.domain(),
        Some(binding_hash),
    )
    .await?;
    url.query_pairs_mut()
        .append_pair("prompt", "login")
        .append_pair("max_age", "0")
        .append_pair("acr_values", ACR_PASSWORD);
    sso_auth.save(&conn).await?;
    let ts = now();
    conn.run(move |c| start_step_up_tx(c, &device, &user, &sid, &state, &verifier, ts)).await?;
    Ok(Json(json!({ "url": url.to_string() })))
}

/// Notes' `FreshProof`: a password sign-in after the step-up started, within 5 minutes.
fn fresh_proof(auth_time: i64, issued_at: i64, started: i64, now: i64, amr: &[String], acr: Option<&str>) -> bool {
    if auth_time < started || auth_time > now || auth_time > issued_at || now - auth_time > STEP_UP_SECS {
        return false;
    }
    let has = |m: &str| amr.iter().any(|a| a == m);
    if has("urn:kysignon:amr:recovery") || !has("pwd") {
        return false;
    }
    let factor = ["otp", "urn:kysignon:amr:push", "urn:kysignon:amr:webauthn"].iter().any(|m| has(m));
    acr == Some(ACR_PASSWORD) || (acr == Some(ACR_MFA) && has("mfa") && factor)
}

/// The tiny same-origin page that tells the opener the outcome; it carries no code or token.
pub struct StepUpPage(bool);

impl<'r> Responder<'r, 'static> for StepUpPage {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        let html = format!(
            "<!doctype html><html lang=en data-ok={}><meta charset=utf-8><title>Krotri Vault</title>\
             <script src=keyring-step-up.js></script><p>You can close this window.</p></html>",
            u8::from(self.0)
        );
        Response::build_from(RawHtml(html).respond_to(req)?).raw_header("Cache-Control", "no-store").ok()
    }
}

/// `oidc-signin` for a step-up state. Never answers an error page with details.
pub async fn step_up_callback(
    state: OIDCState,
    code: Option<OIDCCode>,
    cookies: &CookieJar<'_>,
    conn: &DbConn,
) -> StepUpPage {
    match verify_step_up(&state, code, cookies, conn).await {
        Ok(()) => StepUpPage(true),
        Err(e) => {
            warn!("Keyring step-up refused: {e}");
            StepUpPage(false)
        }
    }
}

async fn verify_step_up(
    state: &OIDCState,
    code: Option<OIDCCode>,
    cookies: &CookieJar<'_>,
    conn: &DbConn,
) -> EmptyResult {
    let Some(sso_auth) = SsoAuth::find(state, conn).await else {
        err!("Unknown step-up")
    };
    let bound = crate::api::identity::check_binding_cookie(&sso_auth, cookies);
    let st = state.to_string();
    let row: Option<(String, String, NaiveDateTime)> = conn
        .run(move |c| {
            sso_stepup::table
                .filter(sso_stepup::state.eq(st))
                .filter(sso_stepup::verified.eq(false))
                .select((sso_stepup::user_uuid, sso_stepup::verifier, sso_stepup::created_at))
                .first(c)
                .optional()
        })
        .await
        .map_res("Error reading keyring step-up")?;
    let exchanged = match (bound, code, row.as_ref()) {
        (Ok(()), Some(code), Some((_, verifier, _))) => {
            let client = Client::cached().await?;
            client.exchange_code(code, OIDCCodeVerifier::from(verifier.clone()), &sso_auth).await
        }
        _ => Err(Error::new("Step-up refused", "Step-up refused")),
    };
    sso_auth.delete(conn).await?; // single use, whatever the outcome
    let (_, claims) = exchanged?;
    let Some((user_uuid, _, started)) = row else {
        err!("Unknown step-up")
    };

    let identifier = OIDCIdentifier::new(claims.issuer().as_str(), claims.subject().as_str());
    let Some((user, _)) = SsoUser::find_by_identifier(&identifier, conn).await else {
        err!("Step-up subject has no vault")
    };
    let extra = claims.additional_claims();
    if user.uuid.to_string() != user_uuid
        || !user.enabled
        || extra.org_id.is_none()
        || extra.org_id != user.tenant_id
        || extra.export_only == Some(true)
    {
        err!("Step-up for another account or session")
    }
    crate::tenancy::check_tenant_active(crate::tenancy::require_user_tenant(&user)?, conn).await?;
    let amr: Vec<String> =
        claims.auth_method_refs().map(|v| v.iter().map(|a| a.to_string()).collect()).unwrap_or_default();
    let acr = claims.auth_context_ref().map(|a| a.as_str().to_owned());
    let Some(auth_time) = claims.auth_time().map(|t| t.timestamp()) else {
        err!("Step-up ID token has no auth_time")
    };
    let now = Utc::now();
    if !fresh_proof(
        auth_time,
        claims.issue_time().timestamp(),
        started.and_utc().timestamp(),
        now.timestamp(),
        &amr,
        acr.as_deref(),
    ) {
        err!("Step-up was not a fresh password sign-in")
    }
    let expires = DateTime::from_timestamp(auth_time + STEP_UP_SECS, 0).unwrap_or_default().naive_utc();
    let (st, n) = (state.to_string(), now.naive_utc());
    let verified: usize = conn
        .run(move |c| {
            diesel::update(
                sso_stepup::table
                    .filter(sso_stepup::state.eq(st))
                    .filter(sso_stepup::verified.eq(false))
                    .filter(sso_stepup::expires_at.gt(n)),
            )
            .set((sso_stepup::verified.eq(true), sso_stepup::expires_at.eq(expires)))
            .execute(c)
        })
        .await
        .map_res("Error recording keyring step-up")?;
    if verified != 1 {
        err!("Step-up expired")
    }
    Ok(())
}

/// Scheduled beside `SsoAuth::delete_expired`: spent records and tombstones past their life.
pub async fn purge_expired(pool: DbPool) -> EmptyResult {
    let Ok(conn) = pool.get().await else {
        err!("Failed to get DB connection while purging keyring records")
    };
    let n = now();
    conn.run(move |c| {
        diesel::delete(sso_keyring_bindings::table.filter(sso_keyring_bindings::expires_at.le(n))).execute(c)?;
        diesel::delete(sso_key_setup::table.filter(sso_key_setup::expires_at.le(n))).execute(c)?;
        diesel::delete(sso_stepup::table.filter(sso_stepup::expires_at.le(n))).execute(c)?;
        diesel::delete(device_revocations::table.filter(device_revocations::expires_at.le(n))).execute(c)
    })
    .await
    .map_res("Error purging keyring records")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sso_client::KeyringHandoffClaim;

    const VECTORS: &str = include_str!("testdata/keyringhandoff_vectors.json");

    fn vector_keys() -> Vec<String> {
        let v: Value = serde_json::from_str(VECTORS).unwrap();
        v["valid_keyring_pk"].as_array().unwrap().iter().map(|k| k.as_str().unwrap().to_owned()).collect()
    }

    #[test]
    fn keyring_pk_validator_matches_ky_primitives() {
        const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        for pk in vector_keys() {
            assert_eq!(pk.len(), 1622);
            assert!(valid_keyring_pk(&pk));
            let raw = data_encoding::BASE64URL_NOPAD.decode(pk.as_bytes()).unwrap();
            // The cases of keyringhandoff's TestValidatePublicKey, plus a non-canonical ML-KEM coefficient.
            let last = B64.find(pk.chars().last().unwrap()).unwrap();
            let mut over_q = raw.clone();
            over_q[0] = 0xff;
            over_q[1] |= 0x0f;
            for bad in [
                String::new(),
                data_encoding::BASE64URL_NOPAD.encode(&[4u8; 65]),
                data_encoding::BASE64URL.encode(&raw) + "==",
                data_encoding::BASE64.encode(&raw),
                pk[..pk.len() - 4].to_owned(),
                format!("{pk}AAAA"),
                format!("{}\n{}", &pk[..10], &pk[10..]),
                format!("{}{}", &pk[..pk.len() - 1], &B64[last ^ 1..=last ^ 1]),
                pk.replace('-', "%2D"),
                data_encoding::BASE64URL_NOPAD.encode(&over_q),
            ] {
                if bad != pk {
                    assert!(!valid_keyring_pk(&bad), "accepted {:?}", &bad[..bad.len().min(16)]);
                }
            }
        }
    }

    #[test]
    fn keyring_start_accepts_only_web_with_a_valid_key() {
        let pk = vector_keys().remove(0);
        assert_eq!(check_keyring_start("web", "S256", "s1", Some(&pk)).unwrap(), pk);
        for client in ["browser", "desktop", "mobile", "cli", ""] {
            assert_eq!(check_keyring_start(client, "S256", "s1", Some(&pk)).unwrap_err().error_code(), 400);
        }
        assert!(check_keyring_start("web", "plain", "s1", Some(&pk)).is_err());
        assert!(check_keyring_start("web", "S256", "kykeyring.x", Some(&pk)).is_err());
        assert!(check_keyring_start("web", "S256", "s1", None).is_err());
        assert!(check_keyring_start("web", "S256", "s1", Some("AAAA")).is_err());
    }

    fn sso_auth(redirect: &str, keyring_pk: Option<&str>) -> SsoAuth {
        let mut a = SsoAuth::new(
            OIDCState::from("s"),
            OIDCCodeChallenge::from("c".to_owned()),
            "n".into(),
            redirect.into(),
            None,
        );
        a.keyring_pk = keyring_pk.map(str::to_owned);
        a.code_response = Some(OIDCCode::from("ky-code"));
        a
    }

    #[test]
    fn only_a_keyring_callback_may_keep_the_fragment() {
        for (redirect, pk) in [
            ("bitwarden://sso-callback", None),
            ("http://localhost:8065", None),
            ("https://vault.example.test/sso-connector.html", None),
        ] {
            let mut url = url::Url::parse(&format!("{redirect}?code=c&state=s")).unwrap();
            seal_fragment(&mut url, &sso_auth(redirect, pk));
            assert!(url.as_str().ends_with('#'), "{url}");
        }
        let redirect = "https://vault.example.test/sso-connector.html";
        let mut url = url::Url::parse(&format!("{redirect}?code=c")).unwrap();
        seal_fragment(&mut url, &sso_auth(redirect, Some("pk")));
        assert!(!url.as_str().contains('#'));
    }

    fn oidc_user(org: &str, claim: Option<(&str, bool)>) -> OIDCAuthenticatedUser {
        OIDCAuthenticatedUser {
            refresh_token: None,
            access_token: String::new(),
            expires_in: None,
            identifier: "https://id.example.test/usr-1".to_owned().into(),
            email: "a@example.test".into(),
            email_verified: Some(true),
            user_name: None,
            org_id: Some(org.into()),
            export_only: false,
            issuer: "https://id.example.test".into(),
            subject: "usr-1".into(),
            is_staff_admin: false,
            keyring: claim.map(|(o, delivered)| KeyringHandoffClaim {
                org_id: Some(o.into()),
                delivered,
            }),
        }
    }

    #[test]
    fn token_exchange_refuses_stray_or_foreign_handoffs() {
        let web = "https://vault.example.test/sso-connector.html";
        let code =
            |r: Result<Option<KeyringFlow>, Error>| r.map(|f| f.map(|f| f.delivered)).map_err(|e| e.error_code());
        // A delivered handoff on a row that never asked for one (stock or non-keyring) is refused.
        for redirect in ["bitwarden://sso-callback", web] {
            assert_eq!(
                code(check_handoff_claim(&sso_auth(redirect, None), &oidc_user("o1", Some(("o1", true))))),
                Err(403)
            );
        }
        assert_eq!(
            code(check_handoff_claim(&sso_auth(web, Some("pk")), &oidc_user("o1", Some(("o1", true))))),
            Ok(Some(true))
        );
        assert_eq!(code(check_handoff_claim(&sso_auth(web, Some("pk")), &oidc_user("o1", None))), Ok(Some(false)));
        assert_eq!(code(check_handoff_claim(&sso_auth(web, None), &oidc_user("o1", Some(("o1", false))))), Ok(None));
        // The claim must name the token's org.
        assert_eq!(
            code(check_handoff_claim(&sso_auth(web, Some("pk")), &oidc_user("o1", Some(("o2", true))))),
            Err(403)
        );
    }

    #[test]
    fn step_up_needs_a_fresh_password_sign_in() {
        let pwd = vec!["pwd".to_owned()];
        let (start, now) = (1_000, 1_100);
        assert!(fresh_proof(1_050, 1_050, start, now, &pwd, Some(ACR_PASSWORD)));
        assert!(!fresh_proof(999, 1_050, start, now, &pwd, Some(ACR_PASSWORD)), "before the step-up started");
        assert!(!fresh_proof(1_050, 1_050, start, 1_050 + STEP_UP_SECS + 1, &pwd, Some(ACR_PASSWORD)), "stale");
        assert!(!fresh_proof(1_101, 1_101, start, now, &pwd, Some(ACR_PASSWORD)), "in the future");
        assert!(!fresh_proof(1_050, 1_040, start, now, &pwd, Some(ACR_PASSWORD)), "after iat");
        assert!(!fresh_proof(1_050, 1_050, start, now, &[], Some(ACR_PASSWORD)), "no password");
        let recovery = vec!["pwd".to_owned(), "urn:kysignon:amr:recovery".to_owned()];
        assert!(!fresh_proof(1_050, 1_050, start, now, &recovery, Some(ACR_PASSWORD)));
        assert!(!fresh_proof(1_050, 1_050, start, now, &pwd, Some(ACR_MFA)), "mfa without a factor");
        let mfa = vec!["pwd".to_owned(), "mfa".to_owned(), "otp".to_owned()];
        assert!(fresh_proof(1_050, 1_050, start, now, &mfa, Some(ACR_MFA)));
        assert!(!fresh_proof(1_050, 1_050, start, now, &pwd, None));
    }

    #[test]
    fn envelope_is_97_bytes_of_keyring_v1() {
        let mut e = vec![0u8; ENVELOPE_LEN];
        e[0] = 1;
        e[4] = 1;
        assert!(valid_envelope(&data_encoding::BASE64.encode(&e), 1));
        assert!(!valid_envelope(&data_encoding::BASE64.encode(&e), 2));
        assert!(!valid_envelope(&data_encoding::BASE64.encode(&e[..96]), 1));
        e[0] = 2;
        assert!(!valid_envelope(&data_encoding::BASE64.encode(&e), 1));
    }
}

/// Spec tests run on SQLite and, where CI provides them, PostgreSQL and MySQL (`TestDb`).
#[cfg(all(test, any(sqlite, postgresql, mysql)))]
pub(crate) mod db_tests {
    use std::sync::{Arc, Barrier};

    use super::*;
    use crate::{
        auth::{Scope, session_scope},
        db::{
            TestDb,
            models::{TENANT_STATUS_ACTIVE, Tenant, insert_keypair_tx},
            schema::{devices, tenants},
        },
        tenancy::{TENANT_STATUS_DELETION_SCHEDULED, check_tenant_for_cells},
        util::get_uuid,
    };

    pub(crate) const CELL: &str = "us-east-1";

    pub(crate) fn tenant(c: &mut DbConnInner, status: &str) -> String {
        let id = format!("org-{}", get_uuid());
        let mut t = Tenant::new(id.clone(), CELL.to_owned());
        t.app_enabled = true;
        t.authority_refreshed_at = Some(Utc::now().timestamp());
        t.status = status.to_owned();
        diesel::insert_into(tenants::table).values(&t).execute(c).unwrap();
        id
    }

    /// A hosted user with no keys and the given devices (`refresh_token` = `rt-<device>-<user>`).
    pub(crate) fn user(c: &mut DbConnInner, tid: &str, devices: &[&str]) -> String {
        let (uid, t0) = (get_uuid(), Utc::now().naive_utc());
        diesel::insert_into(users::table)
            .values((
                users::uuid.eq(&uid),
                users::enabled.eq(true),
                users::created_at.eq(t0),
                users::updated_at.eq(t0),
                users::email.eq(format!("{uid}@example.test")),
                users::name.eq(&uid),
                users::password_hash.eq(Vec::<u8>::new()),
                users::salt.eq(vec![7u8; 64]),
                users::password_iterations.eq(600_000),
                users::akey.eq(""),
                users::security_stamp.eq("stamp"),
                users::equivalent_domains.eq("[]"),
                users::excluded_globals.eq("[]"),
                users::client_kdf_type.eq(0),
                users::client_kdf_iter.eq(600_000),
                users::tenant_id.eq(tid),
            ))
            .execute(c)
            .unwrap();
        for d in devices {
            diesel::insert_into(devices::table)
                .values((
                    devices::uuid.eq(*d),
                    devices::created_at.eq(t0),
                    devices::updated_at.eq(t0),
                    devices::user_uuid.eq(&uid),
                    devices::name.eq("d"),
                    devices::atype.eq(9),
                    devices::refresh_token.eq(format!("rt-{d}-{uid}")),
                ))
                .execute(c)
                .unwrap();
        }
        uid
    }

    fn load(c: &mut DbConnInner, uid: &str) -> User {
        users::table.find(uid).first::<User>(c).unwrap()
    }

    fn wrap_of(c: &mut DbConnInner, uid: &str) -> Option<String> {
        user_keyrings::table.find(uid).select(user_keyrings::keyring_user_key).first(c).optional().unwrap()
    }

    fn envelope(tag: u8) -> String {
        let mut e = vec![tag; ENVELOPE_LEN];
        e[..5].copy_from_slice(&[1, 0, 0, 0, 1]);
        data_encoding::BASE64.encode(&e)
    }

    fn keys(tag: u8) -> InitializeData {
        InitializeData {
            keyring_user_key: envelope(tag),
            key_version: 1,
            public_key: format!("pub-{tag}"),
            encrypted_private_key: format!("priv-{tag}"),
        }
    }

    fn grant(c: &mut DbConnInner, device: &str, uid: &str, sid: &str, now: NaiveDateTime) {
        record_binding_tx(c, device, uid, sid, "{}", true, now).unwrap();
        assert_eq!(claim_binding_tx(c, device, uid, sid, false, now).unwrap().map(|r| r.2), Some(true));
    }

    fn verified_step_up(c: &mut DbConnInner, device: &str, uid: &str, sid: &str, now: NaiveDateTime) {
        start_step_up_tx(c, device, uid, sid, &format!("{STEP_UP_PREFIX}{}", get_uuid()), "v", now).unwrap();
        diesel::update(sso_stepup::table.find((device, uid))).set(sso_stepup::verified.eq(true)).execute(c).unwrap();
    }

    fn code<T>(r: Result<T, Error>) -> Result<T, u16> {
        r.map_err(|e| e.error_code())
    }

    /// Status and text: the web vault keys on both, and stock clients sign out on any 401/403.
    fn answer<T>(r: Result<T, Error>) -> Result<T, (u16, String)> {
        r.map_err(|e| (e.error_code(), e.message().to_owned()))
    }

    fn step_up_required() -> Result<(), (u16, String)> {
        Err((400, STEP_UP_REQUIRED.to_owned()))
    }

    /// Spec test 5 and 15 (server half): single use, 60 s, device-bound; export-only expectations.
    #[test]
    fn binding_is_single_use_device_bound_and_short_lived() {
        for db in TestDb::all() {
            let c = &mut db.open();
            let tid = tenant(c, TENANT_STATUS_ACTIVE);
            let (d1, d2) = (get_uuid(), get_uuid());
            let (s1, s2) = (get_uuid(), get_uuid());
            let uid = user(c, &tid, &[&d1, &d2]);
            let other = user(c, &tid, &[&d1]);
            let now = Utc::now().naive_utc();
            record_binding_tx(c, &d1, &uid, &s1, r#"{"code":"c"}"#, false, now).unwrap();
            assert_eq!(claim_binding_tx(c, &d2, &uid, &s1, false, now).unwrap(), None, "another device");
            assert_eq!(claim_binding_tx(c, &d1, &other, &s1, false, now).unwrap(), None, "another user");
            assert_eq!(claim_binding_tx(c, &d1, &uid, &s2, false, now).unwrap(), None, "another session");
            assert_eq!(claim_binding_tx(c, &d1, &uid, "", false, now).unwrap(), None, "empty session");
            assert_eq!(
                claim_binding_tx(c, &d1, &uid, &s1, false, now).unwrap(),
                Some((r#"{"code":"c"}"#.to_owned(), false, false))
            );
            assert_eq!(claim_binding_tx(c, &d1, &uid, &s1, false, now).unwrap(), None, "replay");
            record_binding_tx(c, &d1, &uid, &s1, "{}", true, now).unwrap();
            assert_eq!(
                claim_binding_tx(c, &d1, &uid, &s1, false, now + TimeDelta::seconds(61)).unwrap(),
                None,
                "expired"
            );
            assert_eq!(sso_keyring_bindings::table.find((&d1, &uid)).count().get_result::<i64>(c).unwrap(), 0);

            // Two accounts sharing the same client device_uuid keep independent bindings, allowances, and step-ups.
            record_binding_tx(c, &d1, &uid, &s1, r#"{"who":"u1"}"#, true, now).unwrap();
            record_binding_tx(c, &d1, &other, &s2, r#"{"who":"u2"}"#, true, now).unwrap();
            assert_eq!(
                claim_binding_tx(c, &d1, &uid, &s1, false, now).unwrap(),
                Some((r#"{"who":"u1"}"#.to_owned(), true, true))
            );
            assert_eq!(
                claim_binding_tx(c, &d1, &other, &s2, false, now).unwrap(),
                Some((r#"{"who":"u2"}"#.to_owned(), true, true))
            );
            verified_step_up(c, &d1, &uid, &s1, now);
            verified_step_up(c, &d1, &other, &s2, now);
            assert!(consume_proof(c, &d1, &uid, &s1, Proof::AllowanceOrStepUp, now).unwrap());
            assert!(consume_proof(c, &d1, &other, &s2, Proof::AllowanceOrStepUp, now).unwrap());
            assert!(consume_proof(c, &d1, &uid, &s1, Proof::StepUp, now).unwrap());
            assert!(consume_proof(c, &d1, &other, &s2, Proof::StepUp, now).unwrap());

            let flow = |delivered| KeyringFlow {
                keyring_pk: "pk".into(),
                nonce: "n".into(),
                code: "c".into(),
                delivered,
            };
            let auth = OIDCAuthenticatedUser {
                org_id: Some(tid.clone()),
                ..serde_json::from_value(
                    json!({"access_token": "", "expires_in": null, "identifier": "i", "email": "e"}),
                )
                .unwrap()
            };
            let pending = |delivered, has_wrap, export_only| {
                binding_with(&flow(delivered), has_wrap, &auth, export_only, "web", "https://v.test/sso-connector.html")
            };
            let expected = |has_wrap, export_only| -> bool {
                let b: Value = serde_json::from_str(&pending(true, has_wrap, export_only).binding).unwrap();
                b["handoff_expected"].as_bool().unwrap()
            };
            assert!(expected(false, false) && expected(true, false));
            assert!(expected(true, true), "export-only with a keyring wrap expects the handoff");
            assert!(!expected(false, true), "export-only without a wrap opens its export with the password");

            // KyIdentity may send either delivered=false or delivered=true on an export-only
            // handoff: either way the binding expects the handoff when a wrap exists, is handed
            // out once, and grants no first-key allowance.
            for delivered in [false, true] {
                let p = pending(delivered, true, true);
                assert_eq!(p.delivered, delivered);
                assert_eq!(serde_json::from_str::<Value>(&p.binding).unwrap()["handoff_expected"], true);
                record_binding_tx(c, &d1, &uid, &s1, &p.binding, p.delivered, now).unwrap();
                assert_eq!(
                    claim_binding_tx(c, &d1, &uid, &s1, true, now).unwrap(),
                    Some((p.binding.clone(), delivered, false))
                );
            }
        }
    }

    /// Spec test 6: the allowance is for a delivered, ordinary first open only, once, for 60 s.
    #[test]
    fn allowance_only_for_a_delivered_ordinary_first_open() {
        for db in TestDb::all() {
            let c = &mut db.open();
            let tid = tenant(c, TENANT_STATUS_ACTIVE);
            let d = get_uuid();
            let (s, s_other) = (get_uuid(), get_uuid());
            let uid = user(c, &tid, &[&d]);
            let now = Utc::now().naive_utc();

            // "Continue without encryption key": not delivered, no allowance, initialize needs a step-up.
            record_binding_tx(c, &d, &uid, &s, "{}", false, now).unwrap();
            assert_eq!(claim_binding_tx(c, &d, &uid, &s, false, now).unwrap().map(|r| r.2), Some(false));
            assert_eq!(answer(initialize_hosted_account(c, &d, &uid, &s, &keys(1), now)), step_up_required());
            // An export-only claim grants no allowance even when delivered=true.
            record_binding_tx(c, &d, &uid, &s, "{}", true, now).unwrap();
            assert_eq!(claim_binding_tx(c, &d, &uid, &s, true, now).unwrap(), Some(("{}".to_owned(), true, false)));
            assert_eq!(answer(initialize_hosted_account(c, &d, &uid, &s, &keys(1), now)), step_up_required());
            // Expired after 60 s.
            grant(c, &d, &uid, &s, now);
            assert_eq!(
                answer(initialize_hosted_account(c, &d, &uid, &s, &keys(1), now + TimeDelta::seconds(61))),
                step_up_required()
            );
            // Another login session on the same device cannot consume the allowance.
            grant(c, &d, &uid, &s, now);
            assert_eq!(answer(initialize_hosted_account(c, &d, &uid, &s_other, &keys(2), now)), step_up_required());
            // Delivered: one write by the initiating session, then none.
            assert_eq!(code(initialize_hosted_account(c, &d, &uid, &s, &keys(1), now)), Ok(()));
            assert_eq!(wrap_of(c, &uid), Some(envelope(1)));
            assert_eq!(answer(initialize_hosted_account(c, &d, &uid, &s, &keys(2), now)), step_up_required());
            // An initialised account gets no allowance, and a step-up cannot overwrite it.
            record_binding_tx(c, &d, &uid, &s, "{}", true, now).unwrap();
            assert_eq!(claim_binding_tx(c, &d, &uid, &s, false, now).unwrap().map(|r| r.2), Some(false));
            verified_step_up(c, &d, &uid, &s, now);
            assert_eq!(code(initialize_hosted_account(c, &d, &uid, &s, &keys(2), now)), Err(409));
            assert_eq!(wrap_of(c, &uid), Some(envelope(1)));

            // A master-password account (stock single-tenant leftovers) gets 409 even with a live proof.
            let (d2, s2) = (get_uuid(), get_uuid());
            let mp = user(c, &tid, &[&d2]);
            diesel::update(users::table.find(&mp))
                .set((users::password_hash.eq(vec![1u8]), users::akey.eq("k")))
                .execute(c)
                .unwrap();
            verified_step_up(c, &d2, &mp, &s2, now);
            assert_eq!(code(initialize_hosted_account(c, &d2, &mp, &s2, &keys(3), now)), Err(409));
        }
    }

    /// Spec tests 8 and 14: stock key writes never initialise a hosted account.
    #[test]
    fn stock_clients_cannot_write_the_first_key() {
        for db in TestDb::all() {
            let c = &mut db.open();
            let tid = tenant(c, TENANT_STATUS_ACTIVE);
            let d = get_uuid();
            let uid = user(c, &tid, &[&d]);
            let fresh = load(c, &uid);
            assert_eq!(
                answer(refuse_stock_first_key(true, &fresh)),
                Err((403, FINISH_SETUP.to_owned())),
                "set-password, keys and user-key-id"
            );
            assert_eq!(code(refuse_stock_first_key(false, &fresh)), Ok(()), "single-tenant unchanged");
            assert!(!fresh.check_valid_password("") && !fresh.check_valid_password("hash"));
            assert!(fresh.is_uninitialised(), "the refusal wrote nothing");

            // The web first open still works afterwards.
            let now = Utc::now().naive_utc();
            let s = get_uuid();
            grant(c, &d, &uid, &s, now);
            initialize_hosted_account(c, &d, &uid, &s, &keys(1), now).unwrap();
            let keyring_only = load(c, &uid);
            assert_eq!(code(refuse_stock_first_key(true, &keyring_only)), Ok(()));
            // `keys` is insert-only: "User has existing keypair".
            assert_eq!(insert_keypair_tx(c, &keyring_only.uuid, "stamp", "evil", "evil", now).unwrap(), 0);
            assert_eq!(load(c, &uid).public_key.as_deref(), Some("pub-1"));
        }
    }

    /// Spec test 9: master password needs a fresh step-up and is insert-only; wraps keep one wrap.
    #[test]
    fn step_up_gates_master_password_and_wraps_never_leave_none() {
        for db in TestDb::all() {
            let c = &mut db.open();
            let tid = tenant(c, TENANT_STATUS_ACTIVE);
            let d = get_uuid();
            let (s, s_other) = (get_uuid(), get_uuid());
            let uid = user(c, &tid, &[&d]);
            let now = Utc::now().naive_utc();
            grant(c, &d, &uid, &s, now);
            initialize_hosted_account(c, &d, &uid, &s, &keys(1), now).unwrap();
            // Keyring-only: no master password to remove the wrap with.
            let keyring_only = load(c, &uid);
            assert_eq!(code(delete_wrap_tx(c, &keyring_only, now)), Err(400));

            let mut with_password = load(c, &uid);
            with_password.password_hash = vec![9u8; 32];
            with_password.akey = "akey".into();
            assert_eq!(
                answer(set_master_password_tx(c, &d, &s, &with_password, now)),
                step_up_required(),
                "no step-up"
            );
            verified_step_up(c, &d, &uid, &s, now - TimeDelta::seconds(STEP_UP_SECS + 1));
            assert_eq!(
                answer(set_master_password_tx(c, &d, &s, &with_password, now)),
                step_up_required(),
                "stale step-up"
            );
            verified_step_up(c, &d, &uid, &s, now);
            assert_eq!(
                answer(set_master_password_tx(c, &d, &s_other, &with_password, now)),
                step_up_required(),
                "another session on same device"
            );
            assert_eq!(code(set_master_password_tx(c, &d, &s, &with_password, now)), Ok(()));
            verified_step_up(c, &d, &uid, &s, now);
            assert_eq!(code(set_master_password_tx(c, &d, &s, &with_password, now)), Err(409), "insert-only");
            assert_eq!(load(c, &uid).akey, "akey");

            // D5 then D3: remove with the password, add back insert-only.
            let mut wrong_password = load(c, &uid);
            wrong_password.password_hash = vec![1u8];
            assert_eq!(code(delete_wrap_tx(c, &wrong_password, now)), Err(400), "wrong password row");
            assert_eq!(code(delete_wrap_tx(c, &with_password, now)), Ok(()));
            assert_eq!(wrap_of(c, &uid), None);
            assert_eq!(code(put_wrap_tx(c, &with_password, &envelope(2), now)), Ok(()));
            assert_eq!(code(put_wrap_tx(c, &with_password, &envelope(3), now)), Err(409));
            assert_eq!(wrap_of(c, &uid), Some(envelope(2)));
        }
    }

    #[test]
    fn wrap_and_rotation_serialize_on_the_account() {
        for db in TestDb::all() {
            let c = &mut db.open();
            let tid = tenant(c, TENANT_STATUS_ACTIVE);
            let uid = user(c, &tid, &[]);
            diesel::update(users::table.find(&uid))
                .set((users::password_hash.eq(vec![1u8]), users::akey.eq("old-key")))
                .execute(c)
                .unwrap();
            let snapshot = load(c, &uid);
            let mut wrap_conn = db.open();
            let mut rotate_conn = db.open();
            let ready = Barrier::new(2);
            let result = std::thread::scope(|scope| {
                let wrap = scope.spawn(|| {
                    ready.wait();
                    code(put_wrap_tx(&mut wrap_conn, &snapshot, &envelope(1), now()))
                });
                let rotation = scope.spawn(|| {
                    ready.wait();
                    code(write_tx(&mut rotate_conn, |conn| {
                        lock_key_rotation(conn, &snapshot)?;
                        diesel::update(users::table.find(&uid))
                            .set((users::akey.eq("new-key"), users::security_stamp.eq("new-stamp")))
                            .execute(conn)?;
                        Ok(())
                    }))
                });
                (wrap.join().unwrap(), rotation.join().unwrap())
            });
            let account = load(c, &uid);
            assert_eq!(account.password_hash, snapshot.password_hash);
            match result {
                (Ok(()), Err(409)) => {
                    assert_eq!(account.akey, "old-key");
                    assert_eq!(wrap_of(c, &uid), Some(envelope(1)));
                }
                (Err(409), Ok(())) => {
                    assert_eq!(account.akey, "new-key");
                    assert_eq!(wrap_of(c, &uid), None);
                }
                _ => panic!("wrap and rotation must serialize: {result:?}"),
            }
        }
    }

    /// Spec test 13 on SQLite, PostgreSQL and MySQL: real threads. Exactly one initializer writes;
    /// the loser gets 409. The stock writers race through the real routes in `routes` below.
    #[test]
    fn racing_initializers_write_once() {
        #[derive(Clone, Copy, PartialEq)]
        enum Racer {
            Allowance,
            StepUp,
        }
        for db in TestDb::all() {
            for (a, b) in [(Racer::Allowance, Racer::Allowance), (Racer::Allowance, Racer::StepUp)] {
                let c = &mut db.open();
                let tid = tenant(c, TENANT_STATUS_ACTIVE);
                let (d1, d2) = (get_uuid(), get_uuid());
                let uid = user(c, &tid, &[&d1, &d2]);
                let now = Utc::now().naive_utc();
                let barrier = Arc::new(Barrier::new(2));
                let mut threads = Vec::new();
                for (tag, device, racer) in [(1u8, d1.clone(), a), (2u8, d2.clone(), b)] {
                    let mut conn = db.open();
                    let sid = get_uuid();
                    match racer {
                        Racer::Allowance => grant(&mut conn, &device, &uid, &sid, now),
                        Racer::StepUp => verified_step_up(&mut conn, &device, &uid, &sid, now),
                    }
                    let (barrier, uid) = (Arc::clone(&barrier), uid.clone());
                    threads.push(std::thread::spawn(move || {
                        barrier.wait();
                        (tag, code(initialize_hosted_account(&mut conn, &device, &uid, &sid, &keys(tag), now)))
                    }));
                }
                let results: Vec<(u8, Result<(), u16>)> = threads.into_iter().map(|t| t.join().unwrap()).collect();
                let winners: Vec<u8> = results.iter().filter(|r| r.1.is_ok()).map(|r| r.0).collect();
                assert_eq!(winners.len(), 1, "{results:?}");
                let winner = winners[0];
                let loser = results.iter().find(|r| r.0 != winner).unwrap().1;
                assert_eq!(loser, Err(409), "{results:?}");
                assert_eq!(load(c, &uid).public_key, Some(format!("pub-{winner}")));
                assert_eq!(wrap_of(c, &uid), Some(envelope(winner)));
            }
        }
    }

    /// Spec test 19: the binding claim's guard admits each kind of session only in its own state.
    #[test]
    fn binding_guard_admits_each_session_in_its_own_scope() {
        for db in TestDb::all() {
            let c = &mut db.open();
            let now = Utc::now();
            let cells = vec![CELL.to_owned()];
            let admit = |c: &mut DbConnInner, want, tid: &str, token_tid: &str, export| -> Result<bool, u16> {
                let (tid, exportable) =
                    session_scope(want, true, Some(tid), Some(token_tid), export).map_err(|e| e.0.code)?;
                let t: Tenant = tenants::table.find(tid).first(c).unwrap();
                check_tenant_for_cells(&t, &cells, now.timestamp(), 900, exportable).map_err(|e| e.error_code())?;
                Ok(export)
            };
            let active = tenant(c, TENANT_STATUS_ACTIVE);
            let closing = tenant(c, TENANT_STATUS_DELETION_SCHEDULED);
            for (case, tid, token_tid, export, admitted) in [
                ("a: ordinary, active", &active, &active, false, true),
                ("b: export-only, deletion_scheduled", &closing, &closing, true, true),
                ("c: export-only, active", &active, &active, true, false),
                ("d: ordinary, deletion_scheduled", &closing, &closing, false, false),
                ("e: tid mismatch", &active, &closing, false, false),
            ] {
                let (d, s) = (get_uuid(), get_uuid());
                let uid = user(c, tid, &[&d]);
                record_binding_tx(c, &d, &uid, &s, "{}", true, now.naive_utc()).unwrap();
                match admit(c, Scope::Either, tid, token_tid, export) {
                    Ok(export_only) => {
                        assert!(admitted, "{case} admitted");
                        let claimed = claim_binding_tx(c, &d, &uid, &s, export_only, now.naive_utc()).unwrap();
                        assert_eq!(
                            claimed.map(|r| r.2),
                            Some(!export_only),
                            "{case}: export-only claims grant no allowance"
                        );
                    }
                    Err(status) => {
                        assert!(!admitted && status == 403, "{case} refused with {status}");
                        let left = sso_keyring_bindings::table.find((&d, &uid)).count().get_result::<i64>(c).unwrap();
                        assert_eq!(left, 1, "{case}: the binding stays unclaimed");
                    }
                }
            }
            // Every other keyring route keeps ordinary `Headers`: export-only sessions are refused.
            assert_eq!(admit(c, Scope::Ordinary, &closing, &closing, true), Err(403));
            assert_eq!(admit(c, Scope::Export, &active, &active, false), Err(403));
        }
    }

    /// Spec tests 8(a), 13 and 14 through the real Rocket routes, in a multi-tenant process on
    /// PostgreSQL (multi-tenant mode refuses SQLite). Each `#[tokio::test]` reruns alone in its own
    /// process, where CONFIG loads from the environment set below.
    #[cfg(all(postgresql, any(feature = "hosted", feature = "kye2e")))]
    mod routes {
        use rocket::{
            http::{ContentType, Header, Status},
            local::asynchronous::{Client, LocalResponse},
        };

        use super::*;
        use crate::{
            api::{WS_ANONYMOUS_SUBSCRIPTIONS, WS_USERS, core_routes, multi_tenant_routes},
            auth::{LoginJwtClaims, encode_jwt, init_test_keys},
            db::{DbPool, models::Device},
        };

        const ROUNDS: u8 = 12;

        /// `None` outside the own process, or locally without PostgreSQL (CI always sets it).
        async fn hosted_client(test: &str) -> Option<(Client, TestDb)> {
            let Ok(dsn) = std::env::var("KY_TEST_POSTGRES_DSN") else {
                let require_external = std::env::var_os("CI").is_some()
                    || std::env::var("KY_TEST_REQUIRE_EXTERNAL_DB").as_deref() == Ok("1");
                assert!(!require_external, "CI must set KY_TEST_POSTGRES_DSN");
                return None;
            };
            let data = std::env::temp_dir().join("kyvault-route-tests");
            let data = data.display().to_string();
            let authority = if cfg!(feature = "hosted") {
                "https://id.krotri.app"
            } else {
                "https://kyidentity.test"
            };
            let env = [
                ("TENANCY_MODE", "multi"),
                ("KY_CELLS", CELL),
                ("KY_STAFF_ORG_ID", "staff"),
                ("SSO_ENABLED", "true"),
                ("SSO_ONLY", "true"),
                ("SSO_CLIENT_ID", "kyvault-client"),
                ("SSO_CLIENT_SECRET", "kyvault-secret"),
                ("SSO_AUTHORITY", authority),
                ("SIGNUPS_ALLOWED", "false"),
                ("DATABASE_URL", dsn.as_str()),
                ("DATA_FOLDER", data.as_str()),
                ("ATTACHMENTS_FOLDER", "s3://kyvault-attachments"),
                ("TENANCY_INTERNAL_API_SECRET", "3f9c2a7e5b1d4086c8e2f0a9b7d3c5e1a4f6b8d0c2e9f7a5b3d1c8e6f4a2b0d9"),
                ("TENANCY_INTERNAL_LISTEN", "10.0.0.5:8081"),
                ("EMAIL_CHANGE_ALLOWED", "false"),
                ("DOMAIN", "https://vault.example.com"),
                ("ICON_SERVICE", "duckduckgo"),
                ("ALLOWED_CONNECT_SRC", "https://kyvault-attachments.s3.eu-central-1.amazonaws.com"),
            ];
            // Migrate here, under TestDb's lock: two processes migrating at once collide.
            let db = TestDb::Postgresql(dsn.clone());
            drop(db.open());
            if !crate::util::in_own_process_env(&format!("api::core::keyring::db_tests::routes::{test}"), &env) {
                return None;
            }
            std::fs::create_dir_all(&data).unwrap();
            assert!(CONFIG.is_multi_tenant());
            init_test_keys();
            let rocket = rocket::build()
                .mount("/api", multi_tenant_routes("/api", core_routes()))
                .manage(DbPool::from_config().expect("pool"))
                .manage(Arc::clone(&WS_USERS))
                .manage(Arc::clone(&WS_ANONYMOUS_SUBSCRIPTIONS));
            Some((Client::untracked(rocket).await.expect("rocket"), db))
        }

        fn bearer_with_sid(c: &mut DbConnInner, device: &str, uid: &str, sid: Option<&str>) -> Header<'static> {
            let user = load(c, uid);
            let device: Device = devices::table.find((device, uid)).first(c).unwrap();
            let mut claims = LoginJwtClaims::default(&device, &user, &crate::auth::AuthMethod::Sso, Some("web".into()));
            claims.sid = sid.map(str::to_owned);
            Header::new("Authorization", format!("Bearer {}", encode_jwt(&claims)))
        }

        fn bearer(c: &mut DbConnInner, device: &str, uid: &str) -> Header<'static> {
            bearer_with_sid(c, device, uid, Some(&format!("sid-{device}")))
        }

        /// Every column a first-key write could touch.
        type KeyRow = (Vec<u8>, String, Option<String>, Option<String>, Option<String>, String, Option<String>);

        fn key_row(c: &mut DbConnInner, uid: &str) -> KeyRow {
            let u = load(c, uid);
            (
                u.password_hash,
                u.akey,
                u.public_key,
                u.private_key,
                u.key_id.map(|k| k.to_string()),
                u.security_stamp,
                wrap_of(c, uid),
            )
        }

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Call {
            Initialize(u8),
            SetPassword,
            Keys,
            UserKeyId,
        }

        async fn call(client: &Client, auth: Header<'static>, what: Call) -> (Status, String) {
            let (uri, body) = match what {
                Call::Initialize(tag) => (
                    "/api/tenancy/keyring/initialize",
                    json!({
                        "keyringUserKey": envelope(tag),
                        "keyVersion": 1,
                        "publicKey": data_encoding::BASE64.encode(&[tag; 32]),
                        "encryptedPrivateKey": format!("priv-{tag}"),
                    }),
                ),
                Call::SetPassword => (
                    "/api/accounts/set-password",
                    json!({
                        "kdf": 0, "kdfIterations": 600_000,
                        "key": "2.attacker|akey", "masterPasswordHash": "attacker-hash",
                        "keys": { "encryptedPrivateKey": "evil-priv", "publicKey": "ZXZpbA==" },
                    }),
                ),
                Call::Keys => {
                    ("/api/accounts/keys", json!({ "encryptedPrivateKey": "evil-priv", "publicKey": "ZXZpbA==" }))
                }
                Call::UserKeyId => ("/api/accounts/key-management/user-key-id", json!({ "userKeyId": "evil-key-id" })),
            };
            let res: LocalResponse<'_> =
                client.post(uri).header(ContentType::JSON).header(auth).body(body.to_string()).dispatch().await;
            let status = res.status();
            (status, res.into_string().await.unwrap_or_default())
        }

        /// Spec test 8(a) and 14: on an uninitialised hosted account each stock first-key route
        /// answers `403` with the §2.3 message and changes nothing; the web first open then works.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn stock_first_key_routes_answer_403_and_write_nothing() {
            let Some((client, db)) = hosted_client("stock_first_key_routes_answer_403_and_write_nothing").await else {
                return;
            };
            let c = &mut db.open();
            let tid = tenant(c, TENANT_STATUS_ACTIVE);
            let (web, stock) = (get_uuid(), get_uuid());
            let uid = user(c, &tid, &[&web, &stock]);
            let before = key_row(c, &uid);
            for what in [Call::SetPassword, Call::Keys, Call::UserKeyId] {
                let (status, body) = call(&client, bearer(c, &stock, &uid), what).await;
                assert_eq!(status, Status::Forbidden, "{what:?}: {body}");
                assert!(body.contains(FINISH_SETUP), "{what:?}: {body}");
                assert_eq!(key_row(c, &uid), before, "{what:?} wrote to the row");
            }

            grant(c, &web, &uid, &format!("sid-{web}"), Utc::now().naive_utc());
            let (status, body) = call(&client, bearer(c, &web, &uid), Call::Initialize(1)).await;
            assert_eq!(status, Status::Ok, "{body}");
            // Keyring-only: set-password and keys are still refused, and write nothing.
            let after = key_row(c, &uid);
            for what in [Call::SetPassword, Call::Keys] {
                let (status, body) = call(&client, bearer(c, &stock, &uid), what).await;
                assert_eq!(status, Status::BadRequest, "{what:?}: {body}");
                assert_eq!(key_row(c, &uid), after, "{what:?} wrote to the row");
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn hosted_rotation_commits_all_changes_or_none() {
            use crate::db::{models::Folder, schema::folders};

            let Some((client, db)) = hosted_client("hosted_rotation_commits_all_changes_or_none").await else {
                return;
            };
            let c = &mut db.open();
            let tid = tenant(c, TENANT_STATUS_ACTIVE);
            let device = get_uuid();
            let uid = user(c, &tid, &[&device]);
            let account = load(c, &uid);
            let hash = crypto::hash_password(b"test-password", &account.salt, 1);
            diesel::update(users::table.find(&uid))
                .set((
                    users::password_iterations.eq(1),
                    users::password_hash.eq(hash),
                    users::akey.eq("old-key"),
                    users::public_key.eq("pub"),
                    users::private_key.eq("old-private-key"),
                ))
                .execute(c)
                .unwrap();
            let folder = Folder::new(account.uuid, "old-name".into());
            diesel::insert_into(folders::table).values(&folder).execute(c).unwrap();
            let auth = bearer(c, &device, &uid);
            let before = key_row(c, &uid);
            let mut payload = json!({
                "oldMasterKeyAuthenticationHash": "test-password",
                "accountUnlockData": {
                    "emergencyAccessUnlockData": [], "organizationAccountRecoveryUnlockData": [],
                    "masterPasswordUnlockData": {
                        "kdfType": account.client_kdf_type, "kdfIterations": account.client_kdf_iter, "email": account.email,
                        "masterKeyAuthenticationHash": "test-password", "masterKeyEncryptedUserKey": "new-key",
                    },
                },
                "accountKeys": {"userKeyEncryptedAccountPrivateKey": "new-private-key", "accountPublicKey": "pub"},
                "accountData": {"ciphers": [], "sends": [], "folders": [
                    {"id": folder.uuid, "name": "new-name"}, {"id": get_uuid(), "name": "missing"},
                ]},
            });
            let post = async |body: &Value| {
                client
                    .post("/api/accounts/key-management/rotate-user-account-keys")
                    .header(ContentType::JSON)
                    .header(auth.clone())
                    .body(body.to_string())
                    .dispatch()
                    .await
            };
            let folder_name = |c: &mut DbConnInner| {
                folders::table.find(&folder.uuid).select(folders::name).first::<String>(c).unwrap()
            };
            let rejected = post(&payload).await;
            assert_eq!(rejected.status(), Status::BadRequest);
            assert!(rejected.into_string().await.unwrap().contains("Folder doesn't exist"));
            assert_eq!(folder_name(c), "old-name");
            assert_eq!(key_row(c, &uid), before);

            payload["accountData"]["folders"].as_array_mut().unwrap().pop();
            assert_eq!(post(&payload).await.status(), Status::Ok);
            assert_eq!(folder_name(c), "new-name");
            assert_eq!(load(c, &uid).akey, "new-key");
            assert_ne!(load(c, &uid).security_stamp, before.5);
        }

        /// Spec test 13 through the routes: `initialize` races a second `initialize`, `set-password`
        /// and `keys` from another device. Only one `initialize` ever writes.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn racing_routes_write_once() {
            let Some((client, db)) = hosted_client("racing_routes_write_once").await else {
                return;
            };
            let c = &mut db.open();
            for rival in [Call::Initialize(2), Call::SetPassword, Call::Keys] {
                for round in 0..ROUNDS {
                    let tid = tenant(c, TENANT_STATUS_ACTIVE);
                    let (d1, d2) = (get_uuid(), get_uuid());
                    let uid = user(c, &tid, &[&d1, &d2]);
                    let now = Utc::now().naive_utc();
                    grant(c, &d1, &uid, &format!("sid-{d1}"), now);
                    if let Call::Initialize(_) = rival {
                        grant(c, &d2, &uid, &format!("sid-{d2}"), now);
                    }
                    let (a1, a2) = (bearer(c, &d1, &uid), bearer(c, &d2, &uid));
                    // Alternate which request is polled, and so reaches the database, first.
                    let (r1, r2) = if round % 2 == 0 {
                        tokio::join!(call(&client, a1, Call::Initialize(1)), call(&client, a2, rival))
                    } else {
                        let (r2, r1) = tokio::join!(call(&client, a2, rival), call(&client, a1, Call::Initialize(1)));
                        (r1, r2)
                    };
                    let row = key_row(c, &uid);
                    let winner = match (r1.0, r2.0) {
                        (Status::Ok, Status::Conflict) => 1,
                        (Status::Conflict, Status::Ok) if rival == Call::Initialize(2) => 2,
                        (Status::Ok, Status::Forbidden | Status::BadRequest) if rival != Call::Initialize(2) => 1,
                        _ => panic!("{rival:?}: initialize {r1:?}, rival {r2:?}, row {row:?}"),
                    };
                    let (hash, akey, public_key, private_key, key_id, stamp, wrap) = row;
                    assert_eq!(public_key, Some(data_encoding::BASE64.encode(&[winner; 32])), "{rival:?}");
                    assert_eq!(private_key, Some(format!("priv-{winner}")), "{rival:?}");
                    assert_eq!(wrap, Some(envelope(winner)), "{rival:?}");
                    assert!(hash.is_empty() && akey.is_empty() && key_id.is_none() && stamp == "stamp", "{rival:?}");
                }
            }
        }

        /// Two sessions on the same user and device: an older login session (or a token without
        /// `sid`) cannot claim or consume the newer login session's binding, first-key allowance,
        /// or verified step-up, and leaves those proofs intact for the initiating session.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn stale_session_cannot_consume_keyring_proof() {
            let Some((client, db)) = hosted_client("stale_session_cannot_consume_keyring_proof").await else {
                return;
            };
            let c = &mut db.open();
            let tid = tenant(c, TENANT_STATUS_ACTIVE);
            let device = get_uuid();
            let uid = user(c, &tid, &[&device]);
            let (sid_old, sid_new) = (get_uuid(), get_uuid());
            let old_auth = bearer_with_sid(c, &device, &uid, Some(&sid_old));
            let new_auth = bearer_with_sid(c, &device, &uid, Some(&sid_new));
            let no_sid_auth = bearer_with_sid(c, &device, &uid, None);
            let now = Utc::now().naive_utc();

            // 1. Binding claim: only the initiating login session can claim it.
            record_binding_tx(c, &device, &uid, &sid_new, r#"{"handoff_expected":true}"#, true, now).unwrap();
            let old_claim = client.post("/api/tenancy/keyring/binding").header(old_auth.clone()).dispatch().await;
            assert_eq!(old_claim.status(), Status::NotFound);
            let missing_claim =
                client.post("/api/tenancy/keyring/binding").header(no_sid_auth.clone()).dispatch().await;
            assert_eq!(missing_claim.status(), Status::Forbidden);
            let new_claim = client.post("/api/tenancy/keyring/binding").header(new_auth.clone()).dispatch().await;
            assert_eq!(new_claim.status(), Status::Ok);
            let claim_body: Value = serde_json::from_str(&new_claim.into_string().await.unwrap()).unwrap();
            assert_eq!(claim_body["allowance"], true);

            // 2. First-key allowance: older session cannot consume the newer session's allowance.
            let before = key_row(c, &uid);
            let (status, body) = call(&client, old_auth.clone(), Call::Initialize(1)).await;
            assert_eq!(status, Status::BadRequest, "{body}");
            assert!(body.contains(STEP_UP_REQUIRED), "{body}");
            assert_eq!(key_row(c, &uid), before);

            let (status, body) = call(&client, no_sid_auth.clone(), Call::Initialize(1)).await;
            assert_eq!(status, Status::Unauthorized, "{body}");
            assert_eq!(key_row(c, &uid), before);

            // Initiating session still owns its unspent allowance and succeeds.
            let (status, body) = call(&client, new_auth.clone(), Call::Initialize(2)).await;
            assert_eq!(status, Status::Ok, "{body}");
            assert_eq!(wrap_of(c, &uid), Some(envelope(2)));

            // 3. Verified step-up for master-password setup: older session cannot consume it.
            verified_step_up(c, &device, &uid, &sid_new, now);
            let mp_body = json!({
                "kdf": 0, "kdfIterations": 600_000,
                "key": "2.session|akey", "masterPasswordHash": "session-hash",
            });
            let post_mp = async |auth: Header<'static>| {
                let res = client
                    .post("/api/tenancy/keyring/master-password")
                    .header(ContentType::JSON)
                    .header(auth)
                    .body(mp_body.to_string())
                    .dispatch()
                    .await;
                let st = res.status();
                (st, res.into_string().await.unwrap_or_default())
            };
            let (status, body) = post_mp(old_auth).await;
            assert_eq!(status, Status::BadRequest, "{body}");
            assert!(body.contains(STEP_UP_REQUIRED), "{body}");
            assert!(load(c, &uid).password_hash.is_empty());

            let (status, body) = post_mp(no_sid_auth.clone()).await;
            assert_eq!(status, Status::Unauthorized, "{body}");
            assert!(load(c, &uid).password_hash.is_empty());

            let no_sid_step_up = client.post("/api/tenancy/keyring/step-up/start").header(no_sid_auth).dispatch().await;
            assert_eq!(no_sid_step_up.status(), Status::Unauthorized);

            let (status, body) = post_mp(new_auth).await;
            assert_eq!(status, Status::Ok, "{body}");
            assert!(!load(c, &uid).password_hash.is_empty());
            assert_eq!(load(c, &uid).akey, "2.session|akey");

            // 4. Verified step-up for initialize (no allowance): older session cannot consume it.
            let uid2 = user(c, &tid, &[&device]);
            verified_step_up(c, &device, &uid2, &sid_new, now);
            let before2 = key_row(c, &uid2);
            let (status, body) =
                call(&client, bearer_with_sid(c, &device, &uid2, Some(&sid_old)), Call::Initialize(3)).await;
            assert_eq!(status, Status::BadRequest, "{body}");
            assert!(body.contains(STEP_UP_REQUIRED), "{body}");
            assert_eq!(key_row(c, &uid2), before2);

            let (status, body) =
                call(&client, bearer_with_sid(c, &device, &uid2, Some(&sid_new)), Call::Initialize(4)).await;
            assert_eq!(status, Status::Ok, "{body}");
            assert_eq!(wrap_of(c, &uid2), Some(envelope(4)));
        }
    }
}
