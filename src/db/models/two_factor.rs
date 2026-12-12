use diesel::prelude::*;
use serde_json::Value;
use webauthn_rs::prelude::{Credential, ParsedAttestation};
use webauthn_rs_core::proto::CredentialV3;
use webauthn_rs_proto::{AttestationFormat, RegisteredExtensions};

use crate::{
    api::{ApiResult, EmptyResult, core::two_factor::webauthn::WebauthnRegistration},
    crypto,
    db::{DbConn, schema::twofactor},
    error::MapResult,
};

use super::UserId;

#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = twofactor)]
#[diesel(primary_key(uuid))]
pub struct TwoFactor {
    pub uuid: TwoFactorId,
    pub user_uuid: UserId,
    pub atype: i32,
    pub enabled: bool,
    pub data: String,
    pub last_used: i64,
}

#[derive(num_derive::FromPrimitive)]
pub enum TwoFactorType {
    Authenticator = 0,
    Email = 1,
    Duo = 2,
    YubiKey = 3,
    U2f = 4,
    Remember = 5,
    OrganizationDuo = 6,
    Webauthn = 7,
    RecoveryCode = 8,

    // These are implementation details
    U2fRegisterChallenge = 1000,
    U2fLoginChallenge = 1001,
    EmailVerificationChallenge = 1002,
    WebauthnRegisterChallenge = 1003,
    WebauthnLoginChallenge = 1004,

    // Special type for Protected Actions verification via email
    ProtectedActions = 2000,
    // Hosted KyIdentity step-up challenge (api::core::step_up)
    StepUp = 2001,
}

/// Local methods
impl TwoFactor {
    pub fn new(user_uuid: UserId, atype: TwoFactorType, data: String) -> Self {
        Self {
            uuid: TwoFactorId(crate::util::get_uuid()),
            user_uuid,
            atype: atype as i32,
            enabled: true,
            data,
            last_used: 0,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "key": "", // This key and value vary
            "Oobject": "twoFactorAuthenticator" // This value varies
        })
    }

    pub fn to_json_provider(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "type": self.atype,
            "object": "twoFactorProvider"
        })
    }
}

/// Database methods
impl TwoFactor {
    /// `data` is sealed at rest, bound to this row; the loaders below open it.
    pub(crate) fn sealed(&self) -> Self {
        Self {
            uuid: self.uuid.clone(),
            user_uuid: self.user_uuid.clone(),
            atype: self.atype,
            enabled: self.enabled,
            data: crypto::seal("twofactor", "data", &self.uuid.0, &self.data),
            last_used: self.last_used,
        }
    }

    /// A row that cannot be opened (wrong key, tampered, moved) comes back disabled and empty, so it
    /// is never a usable provider and never an empty secret that a login could satisfy.
    pub(crate) fn opened(mut self) -> Self {
        if let Some(data) = crypto::open("twofactor", "data", &self.uuid.0, &self.data) {
            self.data = data;
        } else {
            error!("Two-factor row {} for user {} could not be opened; it is disabled", self.uuid.0, self.user_uuid);
            self.data = String::new();
            self.enabled = false;
        }
        self
    }

    async fn disable_unusable_row(uuid: &TwoFactorId, user_uuid: &UserId, conn: &DbConn) {
        let uuid_db = uuid.clone();
        if conn
            .run(move |conn| {
                diesel::update(twofactor::table.filter(twofactor::uuid.eq(&uuid_db)))
                    .set(twofactor::enabled.eq(false))
                    .execute(conn)
            })
            .await
            .is_err()
        {
            error!("Could not disable unusable two-factor row {} for user {}", uuid.0, user_uuid);
        }
    }

    pub(crate) fn is_unopenable(&self) -> bool {
        self.data.is_empty() && !self.enabled
    }

    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        let sealed = self.sealed();
        let this = &sealed;
        db_run! { conn:
            sqlite, mysql {
                match diesel::replace_into(twofactor::table)
                    .values(this)
                    .execute(conn)
                {
                    Ok(_) => Ok(()),
                    // Record already exists and causes a Foreign Key Violation because replace_into() wants to delete the record first.
                    Err(diesel::result::Error::DatabaseError(diesel::result::DatabaseErrorKind::ForeignKeyViolation, _)) => {
                        diesel::update(twofactor::table)
                            .filter(twofactor::uuid.eq(&this.uuid))
                            .set(this)
                            .execute(conn)
                            .map_res("Error saving twofactor")
                    }
                    Err(e) => Err(e.into()),
                }.map_res("Error saving twofactor")
            }
            postgresql {
                // We need to make sure we're not going to violate the unique constraint on user_uuid and atype.
                // This happens automatically on other DBMS backends due to replace_into(). PostgreSQL does
                // not support multiple constraints on ON CONFLICT clauses.
                let _: () = diesel::delete(twofactor::table.filter(twofactor::user_uuid.eq(&this.user_uuid)).filter(twofactor::atype.eq(&this.atype)))
                    .execute(conn)
                    .map_res("Error deleting twofactor for insert")?;

                diesel::insert_into(twofactor::table)
                    .values(this)
                    .on_conflict(twofactor::uuid)
                    .do_update()
                    .set(this)
                    .execute(conn)
                    .map_res("Error saving twofactor")
            }
        }
    }

    pub async fn delete(self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(twofactor::table.filter(twofactor::uuid.eq(self.uuid)))
                .execute(conn)
                .map_res("Error deleting twofactor")
        })
        .await
    }

    /// Replaces this row's data with `new`, or deletes the row when `new` is `None`, only while its
    /// opened data is still `self.data`. False when another request changed or removed it first.
    pub async fn swap_data(&self, new: Option<String>, conn: &DbConn) -> ApiResult<bool> {
        let (uuid, old) = (self.uuid.clone(), self.data.clone());
        conn.run(move |conn| {
            let Some(raw) = twofactor::table
                .filter(twofactor::uuid.eq(&uuid))
                .select(twofactor::data)
                .first::<String>(conn)
                .optional()
                .map_res("Error loading twofactor")?
            else {
                return Ok(false);
            };
            if crypto::open("twofactor", "data", &uuid.0, &raw).as_deref() != Some(old.as_str()) {
                return Ok(false);
            }
            let row = twofactor::table.filter(twofactor::uuid.eq(&uuid)).filter(twofactor::data.eq(raw));
            match new {
                Some(data) => {
                    let sealed = crypto::seal("twofactor", "data", &uuid.0, &data);
                    diesel::update(row).set(twofactor::data.eq(sealed)).execute(conn)
                }
                None => diesel::delete(row).execute(conn),
            }
            .map(|n| n == 1)
            .map_res("Error updating twofactor")
        })
        .await
    }

    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            twofactor::table
                .filter(twofactor::user_uuid.eq(user_uuid))
                .filter(twofactor::atype.lt(1000)) // Filter implementation types
                .load::<Self>(conn)
                .expect("Error loading twofactor")
        })
        .await
        .into_iter()
        .map(Self::opened)
        .collect()
    }

    pub async fn find_by_user_and_type(user_uuid: &UserId, atype: TwoFactorType, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            twofactor::table
                .filter(twofactor::user_uuid.eq(user_uuid))
                .filter(twofactor::atype.eq(atype as i32))
                .first::<Self>(conn)
                .ok()
        })
        .await
        .map(Self::opened)
        .filter(|tf| !tf.is_unopenable())
    }

    pub async fn delete_all_by_user(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(twofactor::table.filter(twofactor::user_uuid.eq(user_uuid)))
                .execute(conn)
                .map_res("Error deleting twofactors")
        })
        .await
    }

    pub async fn migrate_u2f_to_webauthn(conn: &DbConn) -> EmptyResult {
        use crate::api::core::two_factor::webauthn::U2FRegistration;
        use webauthn_rs::prelude::{COSEEC2Key, COSEKey, COSEKeyType, ECDSACurve};
        use webauthn_rs_proto::{COSEAlgorithm, UserVerificationPolicy};

        let u2f_factors = conn
            .run(move |conn| {
                twofactor::table
                    .filter(twofactor::atype.eq(TwoFactorType::U2f as i32))
                    .load::<Self>(conn)
                    .map_res("Error loading U2F twofactor")
            })
            .await?;

        for mut u2f in u2f_factors {
            let Some(data) = crypto::open("twofactor", "data", &u2f.uuid.0, &u2f.data) else {
                error!(
                    "Skipping U2F migration for two-factor row {} (user {}): sealed data could not be opened; disabling provider",
                    u2f.uuid.0, u2f.user_uuid
                );
                if u2f.enabled {
                    Self::disable_unusable_row(&u2f.uuid, &u2f.user_uuid, conn).await;
                }
                continue;
            };

            let Ok(mut regs) = serde_json::from_str::<Vec<U2FRegistration>>(&data) else {
                error!(
                    "Skipping U2F migration for two-factor row {} (user {}): U2F data could not be parsed; disabling provider",
                    u2f.uuid.0, u2f.user_uuid
                );
                if u2f.enabled {
                    Self::disable_unusable_row(&u2f.uuid, &u2f.user_uuid, conn).await;
                }
                continue;
            };
            // If there are no registrations or they are migrated (we do the migration in batch so we can consider them all migrated when the first one is)
            if regs.is_empty() || regs[0].migrated == Some(true) {
                continue;
            }

            let user_uuid = u2f.user_uuid.clone();
            let Ok(existing_webauthn) = conn
                .run(move |conn| {
                    twofactor::table
                        .filter(twofactor::user_uuid.eq(&user_uuid))
                        .filter(twofactor::atype.eq(TwoFactorType::Webauthn as i32))
                        .first::<Self>(conn)
                        .optional()
                        .map_res("Error loading WebAuthn twofactor")
                })
                .await
            else {
                error!(
                    "Skipping U2F migration for two-factor row {} (user {}): could not inspect existing WebAuthn row",
                    u2f.uuid.0, u2f.user_uuid
                );
                continue;
            };

            if let Some(wa) = existing_webauthn {
                let Some(wa_data) = crypto::open("twofactor", "data", &wa.uuid.0, &wa.data) else {
                    error!(
                        "Skipping U2F migration for two-factor row {} (user {}): existing WebAuthn row {} could not be opened",
                        u2f.uuid.0, u2f.user_uuid, wa.uuid.0
                    );
                    continue;
                };
                let Ok(existing_regs) = serde_json::from_str::<Vec<WebauthnRegistration>>(&wa_data) else {
                    error!(
                        "Skipping U2F migration for two-factor row {} (user {}): existing WebAuthn row {} could not be parsed",
                        u2f.uuid.0, u2f.user_uuid, wa.uuid.0
                    );
                    continue;
                };
                // If the user already has webauthn registrations saved, don't overwrite them
                if !existing_regs.is_empty() {
                    continue;
                }
            }

            let mut webauthn_regs = Vec::with_capacity(regs.len());
            let mut bad_pub_key = false;
            for reg in &mut regs {
                let (Some(x), Some(y)) = (
                    reg.reg.pub_key.get(1..33).and_then(|s| <[u8; 32]>::try_from(s).ok()),
                    reg.reg.pub_key.get(33..65).and_then(|s| <[u8; 32]>::try_from(s).ok()),
                ) else {
                    bad_pub_key = true;
                    break;
                };

                let key = COSEKey {
                    type_: COSEAlgorithm::ES256,
                    key: COSEKeyType::EC_EC2(COSEEC2Key {
                        curve: ECDSACurve::SECP256R1,
                        x: x.into(),
                        y: y.into(),
                    }),
                };

                let new_reg = WebauthnRegistration {
                    id: reg.id,
                    migrated: true,
                    name: reg.name.clone(),
                    credential: Credential {
                        counter: reg.counter,
                        user_verified: false,
                        cred: key,
                        cred_id: reg.reg.key_handle.clone().into(),
                        registration_policy: UserVerificationPolicy::Discouraged_DO_NOT_USE,

                        transports: None,
                        backup_eligible: false,
                        backup_state: false,
                        extensions: RegisteredExtensions::none(),
                        attestation: ParsedAttestation::default(),
                        attestation_format: AttestationFormat::None,
                    }
                    .into(),
                };

                webauthn_regs.push(new_reg);

                reg.migrated = Some(true);
            }
            if bad_pub_key {
                error!(
                    "Skipping U2F migration for two-factor row {} (user {}): invalid U2F public key; disabling provider",
                    u2f.uuid.0, u2f.user_uuid
                );
                if u2f.enabled {
                    Self::disable_unusable_row(&u2f.uuid, &u2f.user_uuid, conn).await;
                }
                continue;
            }

            let (Ok(u2f_json), Ok(webauthn_json)) =
                (serde_json::to_string(&regs), serde_json::to_string(&webauthn_regs))
            else {
                error!(
                    "Skipping U2F migration for two-factor row {} (user {}): serialization failed",
                    u2f.uuid.0, u2f.user_uuid
                );
                continue;
            };

            u2f.data = u2f_json;
            if u2f.save(conn).await.is_err() {
                error!(
                    "Skipping U2F migration for two-factor row {} (user {}): failed to save updated U2F row",
                    u2f.uuid.0, u2f.user_uuid
                );
                continue;
            }

            if TwoFactor::new(u2f.user_uuid.clone(), TwoFactorType::Webauthn, webauthn_json).save(conn).await.is_err() {
                error!(
                    "U2F migration for two-factor row {} (user {}): failed to save migrated WebAuthn row",
                    u2f.uuid.0, u2f.user_uuid
                );
            }
        }

        Ok(())
    }

    pub async fn migrate_credential_to_passkey(conn: &DbConn) -> EmptyResult {
        let webauthn_factors = conn
            .run(move |conn| {
                twofactor::table
                    .filter(twofactor::atype.eq(TwoFactorType::Webauthn as i32))
                    .load::<Self>(conn)
                    .map_res("Error loading WebAuthn twofactor")
            })
            .await?;

        for webauthn_factor in webauthn_factors {
            let Some(data) = crypto::open("twofactor", "data", &webauthn_factor.uuid.0, &webauthn_factor.data) else {
                error!(
                    "Skipping WebAuthn passkey migration for two-factor row {} (user {}): sealed data could not be opened; provider remains disabled",
                    webauthn_factor.uuid.0, webauthn_factor.user_uuid
                );
                continue;
            };

            // assume that a failure to parse into the old struct, means that it was already converted
            // alternatively this could also be checked via an extra field in the db
            let Ok(regs) = serde_json::from_str::<Vec<WebauthnRegistrationV3>>(&data) else {
                continue;
            };

            let regs = regs.into_iter().map(Into::into).collect::<Vec<WebauthnRegistration>>();

            let Ok(serialized) = serde_json::to_string(&regs) else {
                error!(
                    "Skipping WebAuthn passkey migration for two-factor row {} (user {}): serialization failed",
                    webauthn_factor.uuid.0, webauthn_factor.user_uuid
                );
                continue;
            };

            if TwoFactor::new(webauthn_factor.user_uuid.clone(), TwoFactorType::Webauthn, serialized)
                .save(conn)
                .await
                .is_err()
            {
                error!(
                    "Skipping WebAuthn passkey migration for two-factor row {} (user {}): failed to save migrated row",
                    webauthn_factor.uuid.0, webauthn_factor.user_uuid
                );
            }
        }

        Ok(())
    }
}

#[derive(Clone, Debug, DieselNewType, FromForm, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TwoFactorId(String);

#[derive(Deserialize)]
pub struct WebauthnRegistrationV3 {
    pub id: i32,
    pub name: String,
    pub migrated: bool,
    pub credential: CredentialV3,
}

impl From<WebauthnRegistrationV3> for WebauthnRegistration {
    fn from(value: WebauthnRegistrationV3) -> Self {
        Self {
            id: value.id,
            name: value.name,
            migrated: value.migrated,
            credential: Credential::from(value.credential).into(),
        }
    }
}
