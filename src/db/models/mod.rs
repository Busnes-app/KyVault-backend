/// Multi mode (Daybreak DB-M1): `$user`'s tenant as a scalar subquery. Reads scope every
/// organisation edge by it, so a cross-tenant membership or cipher row is never trusted.
macro_rules! user_tenant {
    ($user:expr) => {
        crate::db::schema::users::table
            .filter(crate::db::schema::users::uuid.eq($user))
            .select(crate::db::schema::users::tenant_id)
            .single_value()
    };
}

/// Multi mode: the organisations in `$user`'s tenant. The caller adds the `select`.
macro_rules! tenant_orgs {
    ($user:expr) => {
        crate::db::schema::organizations::table
            .filter(crate::db::schema::organizations::tenant_id.eq(user_tenant!($user)))
    };
}

/// Multi mode: keeps only rows whose organisation column `$org` is in `$user`'s tenant.
/// Single mode runs the query unchanged.
macro_rules! in_user_tenant {
    ($query:expr, $org:expr, $user:expr) => {{
        let query = $query.into_boxed();
        if crate::CONFIG.is_multi_tenant() {
            query.filter($org.eq_any(tenant_orgs!($user).select(crate::db::schema::organizations::uuid)))
        } else {
            query
        }
    }};
}

mod archive;
mod attachment;
mod auth_request;
mod cipher;
mod cipher_revision;
mod collection;
mod device;
mod emergency_access;
mod event;
mod favorite;
mod folder;
mod group;
mod legacy_secrets;
mod org_policy;
mod organization;
mod send;
mod sso_auth;
mod tenant;
mod two_factor;
mod two_factor_duo_context;
mod two_factor_incomplete;
mod user;

pub use self::archive::Archive;
#[cfg(all(test, sqlite))]
pub use self::attachment::MAX_METADATA_LEN;
pub use self::attachment::{Attachment, AttachmentId};
pub use self::auth_request::{AuthRequest, AuthRequestId};
pub use self::cipher::{Cipher, CipherId, RepromptType};
pub use self::cipher_revision::{CipherRevision, RevisionMode};
#[cfg(all(test, sqlite))]
pub use self::cipher_revision::{REVISION_MAX_AGE_SECS, REVISION_MIN_GAP_SECS, REVISIONS_KEPT};
pub use self::collection::{Collection, CollectionCipher, CollectionId, CollectionUser};
pub use self::device::{
    Device, DeviceId, DeviceType, DeviceWithAuthRequest, PushId, Tombstones, delete_devices_with_tombstones,
};
pub use self::emergency_access::{
    EMERGENCY_ACCESS_TIMEOUT_RANGE, EmergencyAccess, EmergencyAccessId, EmergencyAccessStatus, EmergencyAccessType,
};
pub use self::event::{Event, EventType};
pub use self::favorite::Favorite;
pub use self::folder::{Folder, FolderCipher, FolderId};
pub use self::group::{CollectionGroup, Group, GroupId, GroupUser};
pub use self::legacy_secrets::upgrade as upgrade_legacy_secrets;
#[cfg(test)]
pub use self::legacy_secrets::upgrade_tx as upgrade_legacy_secrets_tx;
pub use self::org_policy::{FillAssistPolicyData, OrgPolicy, OrgPolicyId, OrgPolicyType};
pub use self::organization::{
    Membership, MembershipId, MembershipStatus, MembershipType, OrgApiKeyId, Organization, OrganizationApiKey,
    OrganizationId,
};
pub use self::send::{Send, SendFileId, SendId, SendType};
pub use self::sso_auth::{OIDCAuthenticatedUser, OIDCCodeResponseError, SsoAuth};
#[cfg(all(test, sqlite))]
pub use self::tenant::{Abandoned, USAGE_SCANS};
pub use self::tenant::{
    HostedBatchExtras, SignInUpdate, TENANT_STATUS_ACTIVE, Tenant, TenantErasedSubject, TenantPendingDeletion,
    TenantRecoveryBundle, UnuploadedDelete, V2UploadLease, committed_bytes, link_collections_tx, lock_subject,
    lock_tenant, mark_storage_dirty, release_pending_reservations, update_signed_in_user_tx, upsert_cipher_tx,
};
pub use self::two_factor::{TwoFactor, TwoFactorType};
pub use self::two_factor_duo_context::TwoFactorDuoContext;
pub use self::two_factor_incomplete::TwoFactorIncomplete;
#[cfg(all(test, any(sqlite, postgresql, mysql)))]
pub use self::user::insert_keypair_tx;
pub use self::user::{Invitation, KeyId, SsoUser, User, UserId, UserKdfType, UserPatch, UserStampException};
