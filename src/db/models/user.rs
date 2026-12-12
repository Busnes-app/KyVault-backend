use chrono::{NaiveDateTime, TimeDelta, Utc};
use derive_more::{AsRef, Deref, Display, From};
use diesel::prelude::*;
use serde_json::Value;

use crate::{
    CONFIG,
    api::EmptyResult,
    crypto,
    db::{
        DbConn, DbConnInner,
        models::DeviceId,
        schema::{invitations, sso_users, twofactor_incomplete, user_keyrings, users},
    },
    error::MapResult,
    sso::OIDCIdentifier,
    util::{format_date, get_uuid, retry},
};
use macros::UuidFromParam;

use super::{
    AuthRequest, Cipher, Device, EmergencyAccess, Favorite, Folder, Membership, MembershipType, TwoFactor,
    TwoFactorIncomplete,
};

#[derive(Identifiable, Queryable, Insertable, AsChangeset, Selectable)]
#[diesel(table_name = users)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(uuid))]
pub struct User {
    pub uuid: UserId,
    pub enabled: bool,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
    pub verified_at: Option<NaiveDateTime>,
    pub last_verifying_at: Option<NaiveDateTime>,
    pub login_verify_count: i32,

    pub email: String,
    pub email_new: Option<String>,
    pub email_new_token: Option<String>,
    pub name: String,

    pub password_hash: Vec<u8>,
    pub salt: Vec<u8>,
    pub password_iterations: i32,
    pub password_hint: Option<String>,

    pub akey: String,
    pub private_key: Option<String>,
    pub public_key: Option<String>,

    #[diesel(column_name = "totp_secret")] // Note, this is only added to the UserDb structs, not to User
    _totp_secret: Option<String>,
    pub totp_recover: Option<String>,

    pub security_stamp: String,
    pub stamp_exception: Option<String>,

    pub equivalent_domains: String,
    pub excluded_globals: String,

    pub client_kdf_type: i32,
    pub client_kdf_iter: i32,
    pub client_kdf_memory: Option<i32>,
    pub client_kdf_parallelism: Option<i32>,

    pub api_key: Option<String>,

    pub avatar_color: Option<String>,

    pub key_id: Option<KeyId>,
    pub tenant_id: Option<String>,
}

/// Targeted column-level patch for updating an existing `users` row.
///
/// Intentionally omits `uuid`, `enabled`, `tenant_id`, and `created_at` so account/settings
/// handlers can never re-enable a deactivated user, alter tenant binding, or clobber unrelated
/// columns updated concurrently (e.g. `name` from `sync_user`).
#[derive(Default, AsChangeset)]
#[allow(clippy::option_option, reason = "diesel: None skips the column, Some(None) writes NULL")]
#[diesel(table_name = users)]
pub struct UserPatch {
    pub updated_at: Option<NaiveDateTime>,
    pub verified_at: Option<Option<NaiveDateTime>>,
    pub last_verifying_at: Option<Option<NaiveDateTime>>,
    pub login_verify_count: Option<i32>,
    pub email: Option<String>,
    pub email_new: Option<Option<String>>,
    pub email_new_token: Option<Option<String>>,
    pub name: Option<String>,
    pub password_hash: Option<Vec<u8>>,
    pub salt: Option<Vec<u8>>,
    pub password_iterations: Option<i32>,
    pub password_hint: Option<Option<String>>,
    pub akey: Option<String>,
    pub private_key: Option<Option<String>>,
    pub public_key: Option<Option<String>>,
    pub totp_recover: Option<Option<String>>,
    pub security_stamp: Option<String>,
    pub stamp_exception: Option<Option<String>>,
    pub equivalent_domains: Option<String>,
    pub excluded_globals: Option<String>,
    pub client_kdf_type: Option<i32>,
    pub client_kdf_iter: Option<i32>,
    pub client_kdf_memory: Option<Option<i32>>,
    pub client_kdf_parallelism: Option<Option<i32>>,
    pub api_key: Option<Option<String>>,
    pub avatar_color: Option<Option<String>>,
    pub key_id: Option<Option<KeyId>>,
}

/// The insert-only keypair write: changes no row once the account has a key.
pub fn insert_keypair_tx(
    conn: &mut DbConnInner,
    uuid: &UserId,
    stamp: &str,
    private_key: &str,
    public_key: &str,
    now: NaiveDateTime,
) -> QueryResult<usize> {
    diesel::update(
        users::table
            .filter(users::uuid.eq(uuid))
            .filter(users::enabled.eq(true))
            .filter(users::security_stamp.eq(stamp))
            .filter(users::private_key.is_null())
            .filter(users::public_key.is_null()),
    )
    .set((users::private_key.eq(private_key), users::public_key.eq(public_key), users::updated_at.eq(now)))
    .execute(conn)
}

/// Applies `patch` via an `UPDATE`-only statement gated on `(uuid, security_stamp)` and
/// optionally `enabled`. Returns 401 if 0 rows matched (meaning the user was concurrently
/// logged out, disabled, or erased). Never inserts.
pub fn update_existing_user_tx(
    conn: &mut DbConnInner,
    user_uuid: &UserId,
    expected_stamp: &str,
    expected_enabled: Option<bool>,
    patch: &UserPatch,
) -> EmptyResult {
    if let Some(ref email) = patch.email
        && !crate::util::is_valid_email(email)
    {
        err!(format!("User email {} is not a valid email address", email.escape_debug()))
    }
    let updated: usize = match expected_enabled {
        Some(enabled) => diesel::update(
            users::table
                .filter(users::uuid.eq(user_uuid))
                .filter(users::enabled.eq(enabled))
                .filter(users::security_stamp.eq(expected_stamp)),
        )
        .set(patch)
        .execute(conn)
        .map_res("Error updating user")?,
        None => diesel::update(
            users::table.filter(users::uuid.eq(user_uuid)).filter(users::security_stamp.eq(expected_stamp)),
        )
        .set(patch)
        .execute(conn)
        .map_res("Error updating user")?,
    };
    if updated == 0 {
        err_code!("Account session is no longer valid", 401);
    }
    Ok(())
}

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = invitations)]
#[diesel(primary_key(email))]
pub struct Invitation {
    pub email: String,
}

#[derive(Identifiable, Queryable, Insertable, Selectable)]
#[diesel(table_name = sso_users)]
#[diesel(primary_key(user_uuid))]
pub struct SsoUser {
    pub user_uuid: UserId,
    pub identifier: OIDCIdentifier,
    pub tenant_id: Option<String>,
}

pub enum UserKdfType {
    Pbkdf2 = 0,
    Argon2id = 1,
}

enum UserStatus {
    Enabled = 0,
    Invited = 1,
    _Disabled = 2,
}

#[derive(Serialize, Deserialize)]
pub struct UserStampException {
    pub routes: Vec<String>,
    pub security_stamp: String,
    pub expire: i64,
}

/// Local methods
impl User {
    pub const CLIENT_KDF_TYPE_DEFAULT: i32 = UserKdfType::Pbkdf2 as i32;
    pub const CLIENT_KDF_ITER_DEFAULT: i32 = 600_000;

    pub fn new(email: &str, name: Option<String>) -> Self {
        let now = Utc::now().naive_utc();
        let email = email.to_lowercase();

        Self {
            uuid: UserId(get_uuid()),
            enabled: true,
            created_at: now,
            updated_at: now,
            verified_at: None,
            last_verifying_at: None,
            login_verify_count: 0,
            name: name.unwrap_or(email.clone()),
            email,
            akey: String::new(),
            email_new: None,
            email_new_token: None,

            password_hash: Vec::new(),
            salt: crypto::get_random_bytes::<64>().to_vec(),
            password_iterations: CONFIG.password_iterations(),

            security_stamp: get_uuid(),
            stamp_exception: None,

            password_hint: None,
            private_key: None,
            public_key: None,

            _totp_secret: None,
            totp_recover: None,

            equivalent_domains: "[]".to_owned(),
            excluded_globals: "[]".to_owned(),

            client_kdf_type: Self::CLIENT_KDF_TYPE_DEFAULT,
            client_kdf_iter: Self::CLIENT_KDF_ITER_DEFAULT,
            client_kdf_memory: None,
            client_kdf_parallelism: None,

            api_key: None,

            avatar_color: None,

            key_id: None,
            tenant_id: None,
        }
    }

    /// Hosted: the account holds no key of any kind yet. Only the keyring initializer may write one.
    /// A keyring wrap never exists without the keypair (`user_keyrings` is written with or after it).
    pub fn is_uninitialised(&self) -> bool {
        self.private_key.is_none() && self.public_key.is_none() && self.password_hash.is_empty() && self.akey.is_empty()
    }

    /// The hosted keyring wrap: `(keyring/1 envelope, key_version)`.
    pub async fn keyring_wrap(&self, conn: &DbConn) -> Option<(String, i32)> {
        let uuid = self.uuid.to_string();
        conn.run(move |conn| {
            user_keyrings::table
                .find(uuid)
                .select((user_keyrings::keyring_user_key, user_keyrings::key_version))
                .first(conn)
                .ok()
        })
        .await
    }

    pub fn check_valid_password(&self, password: &str) -> bool {
        crypto::verify_password_hash(
            password.as_bytes(),
            &self.salt,
            &self.password_hash,
            self.password_iterations.cast_unsigned(),
        )
    }

    pub fn master_password_salt(&self) -> String {
        self.email.trim().to_lowercase()
    }

    /// `totp_recover` and `api_key` hold sealed values (bound to this user), or plaintext on a row not yet upgraded.
    pub fn recovery_code(&self) -> Option<String> {
        self.totp_recover.as_deref().and_then(|v| crypto::open("users", "totp_recover", &self.uuid, v))
    }

    pub fn set_recovery_code(&mut self, code: &str) {
        self.totp_recover = Some(crypto::seal("users", "totp_recover", &self.uuid, code));
    }

    pub fn api_key(&self) -> Option<String> {
        self.api_key.as_deref().and_then(|v| crypto::open("users", "api_key", &self.uuid, v))
    }

    pub fn set_api_key(&mut self, key: &str) {
        self.api_key = Some(crypto::seal("users", "api_key", &self.uuid, key));
    }

    pub fn check_valid_recovery_code(&self, recovery_code: &str) -> bool {
        self.recovery_code().is_some_and(|code| crypto::ct_eq(recovery_code, code.to_lowercase()))
    }

    pub fn check_valid_api_key(&self, key: &str) -> bool {
        self.api_key().is_some_and(|api_key| crypto::ct_eq(api_key, key))
    }

    /// Set the password hash generated
    /// And resets the security_stamp. Based upon the allow_next_route the security_stamp will be different.
    ///
    /// # Arguments
    ///
    /// * `password` - A str which contains a hashed version of the users master password.
    /// * `new_key` - A String  which contains the new aKey value of the users master password.
    /// * `allow_next_route` - A Option<Vec<String>> with the function names of the next allowed (rocket) routes.
    ///   These routes are able to use the previous stamp id for the next 2 minutes.
    ///   After these 2 minutes this stamp will expire.
    ///
    pub async fn set_password(
        &mut self,
        password: &str,
        new_key: Option<String>,
        reset_security_stamp: bool,
        allow_next_route: Option<Vec<String>>,
        conn: &DbConn,
    ) -> EmptyResult {
        self.password_hash =
            crypto::hash_password(password.as_bytes(), &self.salt, self.password_iterations.cast_unsigned());

        if let Some(route) = allow_next_route {
            self.set_stamp_exception(route);
        }

        if let Some(new_key) = new_key {
            self.akey = new_key;
        }

        if reset_security_stamp {
            self.reset_security_stamp(conn).await?;
        }
        Ok(())
    }

    pub async fn reset_security_stamp(&mut self, conn: &DbConn) -> EmptyResult {
        self.security_stamp = get_uuid();
        Device::rotate_refresh_tokens_by_user(&self.uuid, conn).await?;
        Ok(())
    }

    /// Set the stamp_exception to only allow a subsequent request matching a specific route using the current security-stamp.
    ///
    /// # Arguments
    /// * `route_exception` - A Vec<String> with the function names of the next allowed (rocket) routes.
    ///   These routes are able to use the previous stamp id for the next 2 minutes.
    ///   After these 2 minutes this stamp will expire.
    ///
    pub fn set_stamp_exception(&mut self, route_exception: Vec<String>) {
        let stamp_exception = UserStampException {
            routes: route_exception,
            security_stamp: self.security_stamp.clone(),
            expire: (Utc::now() + TimeDelta::try_minutes(2).unwrap()).timestamp(),
        };
        self.stamp_exception = Some(serde_json::to_string(&stamp_exception).unwrap_or_default());
    }

    /// Resets the stamp_exception to prevent re-use of the previous security-stamp
    pub fn reset_stamp_exception(&mut self) {
        self.stamp_exception = None;
    }

    pub fn display_name(&self) -> &str {
        // default to email if name is empty
        if self.name.is_empty() {
            &self.email
        } else {
            &self.name
        }
    }
}

/// Database methods
impl User {
    pub fn verified(&self) -> bool {
        !CONFIG.mail_enabled() || self.verified_at.is_some()
    }

    /// The `accountKeys` object (upstream's `PrivateKeysResponseModel`), null without a key pair
    pub fn account_keys_json(&self) -> Value {
        if self.private_key.is_some() {
            json!({
                "publicKeyEncryptionKeyPair": {
                    "wrappedPrivateKey": self.private_key,
                    "publicKey": self.public_key,
                    "signedPublicKey": null,
                    "object": "publicKeyEncryptionKeyPair",
                },
                "securityState": null,
                "signatureKeyPair": null,
                "object": "privateKeys"
            })
        } else {
            Value::Null
        }
    }

    pub async fn to_json(&self, conn: &DbConn) -> Value {
        let mut orgs_json = Vec::new();
        for c in Membership::find_confirmed_by_user(&self.uuid, conn).await {
            orgs_json.push(c.to_json(conn).await);
        }

        let mut orgs_new_json = Vec::new();
        for c in Membership::find_accepted_and_confirmed_by_user(&self.uuid, conn).await {
            orgs_new_json.push(c.to_json(conn).await);
        }

        let twofactor_enabled = !TwoFactor::find_by_user(&self.uuid, conn).await.is_empty();

        // TODO: Might want to save the status field in the DB
        // Hosted accounts get keys only through the keyring, so one with keys and no master password is set up.
        let status = if self.password_hash.is_empty() && !(CONFIG.is_multi_tenant() && self.private_key.is_some()) {
            UserStatus::Invited
        } else {
            UserStatus::Enabled
        };

        let account_keys = self.account_keys_json();

        json!({
            "_status": status as i32,
            "accountKeys": account_keys,
            "id": self.uuid,
            "name": self.name,
            "email": self.email,
            "emailVerified": self.verified(),
            "premium": true,
            "premiumFromOrganization": false,
            "culture": "en-US",
            "twoFactorEnabled": twofactor_enabled,
            "key": self.akey,
            "privateKey": self.private_key,
            "securityStamp": self.security_stamp,
            "organizations": orgs_json,
            "organizationsNew": orgs_new_json,
            "providers": [],
            "providerOrganizations": [],
            "forcePasswordReset": false,
            "avatarColor": self.avatar_color,
            "usesKeyConnector": false,
            "creationDate": format_date(&self.created_at),
            "object": "profile",
        })
    }

    /// Clears the used 2FA recovery code; refused if the account changed since it was loaded.
    pub async fn clear_recovery_code(&mut self, conn: &DbConn) -> EmptyResult {
        self.totp_recover = None;
        self.updated_at = Utc::now().naive_utc();
        let user = &*self;
        conn.run(move |conn| super::update_signed_in_user_tx(conn, user, &super::SignInUpdate::RecoveryCodeUsed)).await
    }

    /// Applies `patch` to an existing, currently-enabled user row only if `security_stamp`
    /// still equals `expected_stamp`. Never inserts a deleted row and never writes `enabled`
    /// or `tenant_id`.
    pub async fn update_active(&mut self, expected_stamp: &str, patch: UserPatch, conn: &DbConn) -> EmptyResult {
        self.update_if_unchanged(expected_stamp, Some(true), patch, conn).await
    }

    /// Hosted `POST /accounts/keys`: writes the keypair only while the row still has none.
    pub async fn insert_keypair(&mut self, private_key: String, public_key: String, conn: &DbConn) -> EmptyResult {
        let now = Utc::now().naive_utc();
        let (uuid, stamp) = (self.uuid.clone(), self.security_stamp.clone());
        let (private, public) = (private_key.clone(), public_key.clone());
        let n: usize = conn
            .run(move |conn| insert_keypair_tx(conn, &uuid, &stamp, &private, &public, now))
            .await
            .map_res("Error updating user")?;
        if n != 1 {
            err!("User has existing keypair")
        }
        self.private_key = Some(private_key);
        self.public_key = Some(public_key);
        self.updated_at = now;
        Ok(())
    }

    /// Applies `patch` to an existing user row only if `security_stamp` (and optionally
    /// `enabled`) still match what the handler observed. Never inserts a deleted row and never
    /// writes `enabled` or `tenant_id`.
    pub async fn update_if_unchanged(
        &mut self,
        expected_stamp: &str,
        expected_enabled: Option<bool>,
        mut patch: UserPatch,
        conn: &DbConn,
    ) -> EmptyResult {
        let now = Utc::now().naive_utc();
        self.updated_at = now;
        patch.updated_at = Some(now);
        let uuid = self.uuid.clone();
        let expected_stamp = expected_stamp.to_owned();
        conn.run(move |conn| update_existing_user_tx(conn, &uuid, &expected_stamp, expected_enabled, &patch)).await
    }

    /// Clears an expired `stamp_exception` without touching `enabled`, `security_stamp`, or
    /// resurrecting a deleted user.
    pub async fn clear_stamp_exception(&mut self, conn: &DbConn) -> EmptyResult {
        self.reset_stamp_exception();
        let expected_stamp = self.security_stamp.clone();
        self.update_if_unchanged(
            &expected_stamp,
            None,
            UserPatch {
                stamp_exception: Some(None),
                ..Default::default()
            },
            conn,
        )
        .await
    }

    pub async fn save(&mut self, conn: &DbConn) -> EmptyResult {
        if CONFIG.is_multi_tenant() {
            err_code!("Direct user upsert is disabled in multi-tenant mode", 500);
        }
        if !crate::util::is_valid_email(&self.email) {
            err!(format!("User email {} is not a valid email address", self.email.escape_debug()))
        }

        self.updated_at = Utc::now().naive_utc();

        db_run! { conn:
            mysql {
                diesel::insert_into(users::table)
                    .values(&*self)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set(&*self)
                    .execute(conn)
                    .map_res("Error saving user")
            }
            postgresql, sqlite {
                diesel::insert_into(users::table) // Insert or update
                    .values(&*self)
                    .on_conflict(users::uuid)
                    .do_update()
                    .set(&*self)
                    .execute(conn)
                    .map_res("Error saving user")
            }
        }
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        for member in Membership::find_confirmed_by_user(&self.uuid, conn).await {
            if member.atype == MembershipType::Owner
                && Membership::count_confirmed_by_org_and_type(&member.org_uuid, MembershipType::Owner, conn).await <= 1
            {
                err!("Can't delete last owner")
            }
        }

        super::Send::delete_all_by_user(&self.uuid, conn).await?;
        EmergencyAccess::delete_all_by_user(&self.uuid, conn).await?;
        EmergencyAccess::delete_all_by_grantee_email(&self.email, conn).await?;
        Membership::delete_all_by_user(&self.uuid, conn).await?;
        Cipher::delete_all_by_user(&self.uuid, conn).await?;
        Favorite::delete_all_by_user(&self.uuid, conn).await?;
        Folder::delete_all_by_user(&self.uuid, conn).await?;
        AuthRequest::delete_all_by_user(&self.uuid, conn).await?;
        Device::delete_all_by_user(&self.uuid, conn).await?;
        TwoFactor::delete_all_by_user(&self.uuid, conn).await?;
        TwoFactorIncomplete::delete_all_by_user(&self.uuid, conn).await?;
        Invitation::take(&self.email, conn).await; // Delete invitation if any

        conn.run(move |conn| {
            diesel::delete(user_keyrings::table.find(&self.uuid))
                .execute(conn)
                .map_res("Error deleting keyring wrap")
                .and_then(|()| {
                    diesel::delete(users::table.filter(users::uuid.eq(&self.uuid)))
                        .execute(conn)
                        .map_res("Error deleting user")
                })
        })
        .await
    }

    pub async fn update_uuid_revision(uuid: &UserId, conn: &DbConn) {
        if let Err(e) = Self::update_revision_impl(uuid, &Utc::now().naive_utc(), conn).await {
            warn!("Failed to update revision for {uuid}: {e:#?}");
        }
    }

    pub async fn update_all_revisions(conn: &DbConn) -> EmptyResult {
        let updated_at = Utc::now().naive_utc();

        conn.run(move |conn| {
            retry(|| diesel::update(users::table).set(users::updated_at.eq(updated_at)).execute(conn), 10)
                .map_res("Error updating revision date for all users")
        })
        .await
    }

    pub async fn update_revision(&mut self, conn: &DbConn) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();

        Self::update_revision_impl(&self.uuid, &self.updated_at, conn).await
    }

    async fn update_revision_impl(uuid: &UserId, date: &NaiveDateTime, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            retry(
                || {
                    diesel::update(users::table.filter(users::uuid.eq(uuid)))
                        .set(users::updated_at.eq(date))
                        .execute(conn)
                },
                10,
            )
            .map_res("Error updating user revision")
        })
        .await
    }

    pub async fn find_by_mail(mail: &str, conn: &DbConn) -> Option<Self> {
        let lower_mail = mail.to_lowercase();
        conn.run(move |conn| users::table.filter(users::email.eq(lower_mail)).first::<Self>(conn).ok()).await
    }

    pub async fn find_by_uuid(uuid: &UserId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| users::table.filter(users::uuid.eq(uuid)).first::<Self>(conn).ok()).await
    }

    pub async fn find_by_device_for_email2fa(device_uuid: &DeviceId, conn: &DbConn) -> Option<Self> {
        if let Some(user_uuid) = conn
            .run(move |conn| {
                twofactor_incomplete::table
                    .filter(twofactor_incomplete::device_uuid.eq(device_uuid))
                    .order_by(twofactor_incomplete::login_time.desc())
                    .select(twofactor_incomplete::user_uuid)
                    .first::<UserId>(conn)
                    .ok()
            })
            .await
        {
            return Self::find_by_uuid(&user_uuid, conn).await;
        }
        None
    }

    pub async fn get_all(conn: &DbConn) -> Vec<(Self, Option<SsoUser>)> {
        conn.run(move |conn| {
            users::table
                .left_join(sso_users::table)
                .select(<(Self, Option<SsoUser>)>::as_select())
                .load(conn)
                .expect("Error loading groups for user")
                .into_iter()
                .collect()
        })
        .await
    }

    pub async fn last_active(&self, conn: &DbConn) -> Option<NaiveDateTime> {
        match Device::find_latest_active_by_user(&self.uuid, conn).await {
            Some(device) => Some(device.updated_at),
            None => None,
        }
    }
}

impl Invitation {
    pub fn new(email: &str) -> Self {
        let email = email.to_lowercase();
        Self {
            email,
        }
    }

    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        if !crate::util::is_valid_email(&self.email) {
            err!(format!("Invitation email {} is not a valid email address", self.email.escape_debug()))
        }

        db_run! { conn:
            // Not checking for ForeignKey Constraints here
            // Table invitations does not have any ForeignKey Constraints.
            mysql {
                diesel::insert_into(invitations::table)
                    .values(self)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_nothing()
                    .execute(conn)
                    .map_res("Error saving invitation")
            }
            postgresql, sqlite {
                diesel::insert_into(invitations::table)
                    .values(self)
                    .on_conflict(invitations::email)
                    .do_nothing()
                    .execute(conn)
                    .map_res("Error saving invitation")
            }
        }
    }

    pub async fn delete(self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(invitations::table.filter(invitations::email.eq(self.email)))
                .execute(conn)
                .map_res("Error deleting invitation")
        })
        .await
    }

    pub async fn find_by_mail(mail: &str, conn: &DbConn) -> Option<Self> {
        let lower_mail = mail.to_lowercase();
        conn.run(move |conn| invitations::table.filter(invitations::email.eq(lower_mail)).first::<Self>(conn).ok())
            .await
    }

    pub async fn take(mail: &str, conn: &DbConn) -> bool {
        match Self::find_by_mail(mail, conn).await {
            Some(invitation) => invitation.delete(conn).await.is_ok(),
            None => false,
        }
    }
}

#[derive(
    Clone,
    Debug,
    DieselNewType,
    FromForm,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    AsRef,
    Deref,
    Display,
    From,
    UuidFromParam,
)]
#[deref(forward)]
#[from(forward)]
pub struct UserId(String);

#[derive(
    Clone,
    Debug,
    DieselNewType,
    FromForm,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    AsRef,
    Deref,
    Display,
    From,
    UuidFromParam,
)]
#[deref(forward)]
#[from(forward)]
pub struct KeyId(String);

impl SsoUser {
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        db_run! { conn:
            mysql {
                diesel::insert_into(sso_users::table)
                    .values(self)
                    .execute(conn)
                    .map_res("Error saving SSO user")
            }
            postgresql, sqlite {
                diesel::insert_into(sso_users::table)
                    .values(self)
                    .execute(conn)
                    .map_res("Error saving SSO user")
            }
        }
    }

    pub async fn find_by_identifier(identifier: &str, conn: &DbConn) -> Option<(User, Self)> {
        conn.run(move |conn| {
            users::table
                .inner_join(sso_users::table)
                .select(<(User, Self)>::as_select())
                .filter(sso_users::identifier.eq(identifier))
                .first::<(User, Self)>(conn)
                .ok()
        })
        .await
    }

    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| sso_users::table.filter(sso_users::user_uuid.eq(user_uuid)).first::<Self>(conn).ok()).await
    }

    pub async fn find_by_mail(mail: &str, conn: &DbConn) -> Option<(User, Option<Self>)> {
        let lower_mail = mail.to_lowercase();

        conn.run(move |conn| {
            users::table
                .left_join(sso_users::table)
                .select(<(User, Option<Self>)>::as_select())
                .filter(users::email.eq(lower_mail))
                .first::<(User, Option<Self>)>(conn)
                .ok()
        })
        .await
    }

    pub async fn delete(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(sso_users::table.filter(sso_users::user_uuid.eq(user_uuid)))
                .execute(conn)
                .map_res("Error deleting sso user")
        })
        .await
    }
}
