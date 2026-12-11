use std::collections::{HashMap, HashSet};

use chrono::{NaiveDateTime, Utc};
use num_traits::ToPrimitive;
use rocket::{
    Route,
    form::{Form, FromForm},
    fs::TempFile,
    http::Status,
    serde::json::Json,
};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{
        self, ApiResult, EmptyResult, JsonResult, Notify, PasswordOrOtpData, UpdateType,
        core::{
            log_event,
            step_up::{self, StepUpGrant},
        },
    },
    auth::ClientVersion,
    auth::{Headers, OrgIdGuard, OwnerHeaders},
    config::PathType,
    crypto,
    db::{
        DbConn, DbPool,
        models::{
            Archive, Attachment, AttachmentId, Cipher, CipherId, CipherRevision, Collection, CollectionCipher,
            CollectionGroup, CollectionId, CollectionUser, EventType, Favorite, Folder, FolderCipher, FolderId, Group,
            KeyId, Membership, MembershipType, OrgPolicy, OrgPolicyType, OrganizationId, RepromptType, Send,
            UnuploadedDelete, User, UserId,
        },
    },
    util::{NumberOrString, deser_opt_nonempty_str, format_date, save_temp_file},
};

use super::{folders::FolderData, sends::SIZE_525_MB};

pub fn routes() -> Vec<Route> {
    // Note that many routes have an `admin` variant; this seems to be
    // because the stored procedure that upstream Bitwarden uses to determine
    // whether the user can edit a cipher doesn't take into account whether
    // the user is an org owner/admin. The `admin` variant first checks
    // whether the user is an owner/admin of the relevant org, and if so,
    // allows the operation unconditionally.
    //
    // vaultwarden factors in the org owner/admin status as part of
    // determining the write accessibility of a cipher, so most
    // admin/non-admin implementations can be shared.
    routes![
        sync,
        get_ciphers,
        get_cipher,
        get_cipher_admin,
        get_cipher_details,
        post_ciphers,
        put_cipher_admin,
        post_ciphers_admin,
        post_ciphers_create,
        post_ciphers_import,
        get_attachment,
        post_attachment_v2,
        post_attachment_v2_data,
        post_attachment,       // legacy
        post_attachment_admin, // legacy
        post_attachment_share,
        delete_attachment_post,
        delete_attachment_post_admin,
        delete_attachment,
        delete_attachment_admin,
        post_cipher_admin,
        post_cipher_share,
        put_cipher_share,
        put_cipher_share_selected,
        post_cipher,
        post_cipher_partial,
        put_cipher,
        put_cipher_partial,
        get_cipher_revisions,
        restore_cipher_revision,
        delete_cipher_post,
        delete_cipher_post_admin,
        delete_cipher_put,
        delete_cipher_put_admin,
        delete_cipher,
        delete_cipher_admin,
        delete_cipher_selected,
        delete_cipher_selected_post,
        delete_cipher_selected_put,
        delete_cipher_selected_admin,
        delete_cipher_selected_post_admin,
        delete_cipher_selected_put_admin,
        restore_cipher_put,
        restore_cipher_put_admin,
        restore_cipher_selected,
        restore_cipher_selected_admin,
        purge_org_vault,
        purge_personal_vault,
        move_cipher_selected,
        move_cipher_selected_put,
        put_collections2_update,
        post_collections2_update,
        put_collections_update,
        post_collections_update,
        post_collections_admin,
        put_collections_admin,
        archive_cipher_put,
        archive_cipher_selected,
        unarchive_cipher_put,
        unarchive_cipher_selected,
    ]
}

pub async fn purge_trashed_ciphers(pool: DbPool) {
    debug!("Purging trashed ciphers");
    if let Ok(conn) = pool.get().await {
        Cipher::purge_trash(&conn).await;
    } else {
        error!("Failed to get DB connection while purging trashed ciphers");
    }
}

#[derive(FromForm, Default)]
struct SyncData {
    #[field(name = "excludeDomains")]
    exclude_domains: bool, // Default: 'false'
}

#[get("/sync?<data..>")]
async fn sync(data: SyncData, headers: Headers, client_version: Option<ClientVersion>, conn: DbConn) -> JsonResult {
    let user_json = headers.user.to_json(&conn).await;

    // Get all ciphers which are visible by the user
    let mut ciphers = Cipher::find_by_user_visible(&headers.user.uuid, &conn).await;

    // Filter out SSH keys if the client version is less than 2024.12.0
    let show_ssh_keys = if let Some(client_version) = client_version {
        let ver_match = semver::VersionReq::parse(">=2024.12.0").unwrap();
        ver_match.matches(&client_version.0)
    } else {
        false
    };
    if !show_ssh_keys {
        ciphers.retain(|c| c.atype != 5);
    }

    let cipher_sync_data = CipherSyncData::new(&headers.user.uuid, CipherSyncType::User, &conn).await;

    // Lets generate the ciphers_json using all the gathered info
    let mut ciphers_json = Vec::with_capacity(ciphers.len());
    for c in ciphers {
        ciphers_json.push(
            c.to_json(&headers.host, &headers.user.uuid, Some(&cipher_sync_data), CipherSyncType::User, &conn).await?,
        );
    }

    let collections = Collection::find_by_user_uuid(headers.user.uuid.clone(), &conn).await;
    let mut collections_json = Vec::with_capacity(collections.len());
    for c in collections {
        collections_json.push(c.to_json_details(&headers.user.uuid, Some(&cipher_sync_data), &conn).await);
    }

    let folders_json: Vec<Value> =
        Folder::find_by_user(&headers.user.uuid, &conn).await.iter().map(Folder::to_json).collect();

    let sends_json: Vec<Value> =
        Send::find_by_user(&headers.user.uuid, &conn).await.iter().map(Send::to_json).collect();

    let policies_json: Vec<Value> =
        OrgPolicy::find_confirmed_by_user(&headers.user.uuid, &conn).await.iter().map(OrgPolicy::to_json).collect();

    let policies_new_json: Vec<Value> = OrgPolicy::find_accepted_and_confirmed_by_user(&headers.user.uuid, &conn)
        .await
        .iter()
        .map(OrgPolicy::to_json)
        .collect();

    let domains_json = if data.exclude_domains {
        Value::Null
    } else {
        api::core::get_eq_domains(&headers, true).into_inner()
    };

    // This is very similar to the userDecryptionOptions sent in connect/token,
    // but as of 2025-12-19 they're both using different casing conventions.
    let has_master_password = !headers.user.password_hash.is_empty();
    let master_password_unlock = if has_master_password {
        json!({
            "kdf": {
                "kdfType": headers.user.client_kdf_type,
                "iterations": headers.user.client_kdf_iter,
                "memory": headers.user.client_kdf_memory,
                "parallelism": headers.user.client_kdf_parallelism
            },
            // This field is named inconsistently and will be removed and replaced by the "wrapped" variant in the apps.
            // https://github.com/bitwarden/android/blob/release/2025.12-rc41/network/src/main/kotlin/com/bitwarden/network/model/MasterPasswordUnlockDataJson.kt#L22-L26
            "masterKeyEncryptedUserKey": headers.user.akey,
            "masterKeyWrappedUserKey": headers.user.akey,
            "salt": headers.user.email
        })
    } else {
        Value::Null
    };

    Ok(Json(json!({
        "profile": user_json,
        "folders": folders_json,
        "collections": collections_json,
        "policies": policies_json,
        "policiesNew": policies_new_json,
        "ciphers": ciphers_json,
        "domains": domains_json,
        "sends": sends_json,
        "userDecryption": {
            "masterPasswordUnlock": master_password_unlock,
            "userKeyId": headers.user.key_id,
        },
        "object": "sync"
    })))
}

#[get("/ciphers")]
async fn get_ciphers(headers: Headers, conn: DbConn) -> JsonResult {
    let ciphers = Cipher::find_by_user_visible(&headers.user.uuid, &conn).await;
    let cipher_sync_data = CipherSyncData::new(&headers.user.uuid, CipherSyncType::User, &conn).await;

    let mut ciphers_json = Vec::with_capacity(ciphers.len());
    for c in ciphers {
        ciphers_json.push(
            c.to_json(&headers.host, &headers.user.uuid, Some(&cipher_sync_data), CipherSyncType::User, &conn).await?,
        );
    }

    Ok(Json(json!({
      "data": ciphers_json,
      "object": "list",
      "continuationToken": null
    })))
}

#[get("/ciphers/<cipher_id>")]
async fn get_cipher(cipher_id: CipherId, headers: Headers, conn: DbConn) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, &conn).await {
        err!("Cipher is not owned by user")
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

#[get("/ciphers/<cipher_id>/admin")]
async fn get_cipher_admin(cipher_id: CipherId, headers: Headers, conn: DbConn) -> JsonResult {
    // TODO: Implement this correctly
    get_cipher(cipher_id, headers, conn).await
}

#[get("/ciphers/<cipher_id>/details")]
async fn get_cipher_details(cipher_id: CipherId, headers: Headers, conn: DbConn) -> JsonResult {
    get_cipher(cipher_id, headers, conn).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherData {
    // Id is optional as it is included only in bulk share
    pub id: Option<CipherId>,
    // Folder id is not included in import
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    pub folder_id: Option<FolderId>,
    // TODO: Some of these might appear all the time, no need for Option
    #[serde(alias = "organizationID")]
    pub organization_id: Option<OrganizationId>,

    key: Option<String>,

    pub encrypted_for: UserId, // Added in web-v2025.6.0
    // Added in web-v2025.8.1, Optional for compat
    pub encrypted_by_key_id: Option<KeyId>,

    /*
    Login = 1,
    SecureNote = 2,
    Card = 3,
    Identity = 4,
    SshKey = 5
    BankAccount = 6
    DriversLicense = 7
    Passport = 8
    */
    pub r#type: i32,
    pub name: String,
    pub notes: Option<String>,
    fields: Option<Value>,

    // Only one of these should exist, depending on type
    login: Option<Value>,
    secure_note: Option<Value>,
    card: Option<Value>,
    identity: Option<Value>,
    ssh_key: Option<Value>,
    bank_account: Option<Value>,
    drivers_license: Option<Value>,
    passport: Option<Value>,

    favorite: Option<bool>,
    reprompt: Option<i32>,

    pub password_history: Option<Value>,

    // These are used during key rotation
    // 'Attachments' is unused, contains map of {id: filename}
    #[allow(dead_code)]
    attachments: Option<Value>,
    attachments2: Option<HashMap<AttachmentId, Attachments2Data>>,

    // The revision datetime (in ISO 8601 format) of the client's local copy
    // of the cipher. This is used to prevent a client from updating a cipher
    // when it doesn't have the latest version, as that can result in data
    // loss. It's not an error when no value is provided; this can happen
    // when using older client versions, or if the operation doesn't involve
    // updating an existing cipher.
    last_known_revision_date: Option<String>,
    archived_date: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartialCipherData {
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    folder_id: Option<FolderId>,
    favorite: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachments2Data {
    file_name: String,
    key: String,
}

/// Called when an org admin clones an org cipher.
#[post("/ciphers/admin", data = "<data>")]
async fn post_ciphers_admin(data: Json<ShareCipherData>, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    post_ciphers_create(data, headers, conn, nt).await
}

/// Called when creating a new org-owned cipher, or cloning a cipher (whether
/// user- or org-owned). When cloning a cipher to a user-owned cipher,
/// `organizationId` is null.
#[post("/ciphers/create", data = "<data>")]
async fn post_ciphers_create(
    data: Json<ShareCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let mut data: ShareCipherData = data.into_inner();

    if data.cipher.encrypted_for != headers.user.uuid {
        err_code!("Invalid user cipher", Status::UnprocessableEntity.code);
    }

    crate::tenancy::check_cipher_quota(&headers.user, 1, &conn).await?;

    // Nothing is written until the request validates, so a refused create leaves no row behind.
    let mut cipher = Cipher::new(data.cipher.r#type, data.cipher.name.clone());
    cipher.user_uuid = Some(headers.user.uuid.clone());
    cipher.tenant_id.clone_from(&headers.user.tenant_id);

    // When cloning a cipher, the Bitwarden clients seem to set this field
    // based on the cipher being cloned (when creating a new cipher, it's set
    // to null as expected). However, `cipher.created_at` is initialized to
    // the current time, so the stale data check will end up failing down the
    // line. Since this function only creates new ciphers (whether by cloning
    // or otherwise), we can just ignore this field entirely.
    data.cipher.last_known_revision_date = None;

    let cipher_id = cipher.uuid.clone();
    let res = share_cipher(cipher, data, &headers, &conn, &nt, None).await;
    // Personal metadata is saved after the cipher transaction and can still fail.
    if res.is_err()
        && let Some(saved) = Cipher::find_by_uuid(&cipher_id, &conn).await
        && let Err(e) = saved.delete(&conn).await
    {
        error!("Failed to remove cipher {cipher_id} after a failed create: {e:?}");
    }
    res
}

/// Called when creating a new user-owned cipher.
#[post("/ciphers", data = "<data>")]
async fn post_ciphers(data: Json<CipherData>, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    let mut data: CipherData = data.into_inner();

    if data.encrypted_for != headers.user.uuid {
        err_code!("Invalid user cipher", Status::UnprocessableEntity.code);
    }

    if let Some(cipher_key_id) = &data.encrypted_by_key_id
        && let Some(user_key_id) = &headers.user.key_id
        && cipher_key_id != user_key_id
    {
        err_code!("Invalid key cipher", Status::UnprocessableEntity.code);
    }

    // The web/browser clients set this field to null as expected, but the
    // mobile clients seem to set the invalid value `0001-01-01T00:00:00`,
    // which results in a warning message being logged. This field isn't
    // needed when creating a new cipher, so just ignore it unconditionally.
    data.last_known_revision_date = None;

    crate::tenancy::check_cipher_quota(&headers.user, 1, &conn).await?;

    let mut cipher = Cipher::new(data.r#type, data.name.clone());
    cipher.tenant_id = headers.user.tenant_id.clone();
    update_cipher_from_data(&mut cipher, data, &headers, None, &conn, &nt, UpdateType::SyncCipherCreate).await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

/// Enforces the personal ownership policy on user-owned ciphers, if applicable.
/// A non-owner/admin user belonging to an org with the personal ownership policy
/// enabled isn't allowed to create new user-owned ciphers or modify existing ones
/// (that were created before the policy was applicable to the user). The user is
/// allowed to delete or share such ciphers to an org, however.
///
/// Ref: https://bitwarden.com/help/article/policies/#personal-ownership
async fn enforce_personal_ownership_policy(data: Option<&CipherData>, headers: &Headers, conn: &DbConn) -> EmptyResult {
    if data.is_none() || data.unwrap().organization_id.is_none() {
        let user_id = &headers.user.uuid;
        let policy_type = OrgPolicyType::PersonalOwnership;
        if OrgPolicy::is_applicable_to_user(user_id, policy_type, None, conn).await {
            err!("Due to an Enterprise Policy, you are restricted from saving items to your personal vault.")
        }
    }
    Ok(())
}

pub async fn update_cipher_from_data(
    cipher: &mut Cipher,
    data: CipherData,
    headers: &Headers,
    shared_to_collections: Option<Vec<CollectionId>>,
    conn: &DbConn,
    nt: &Notify<'_>,
    ut: UpdateType,
) -> EmptyResult {
    let follow_up = apply_cipher_data(
        cipher,
        data,
        headers,
        shared_to_collections.as_ref(),
        &[],
        AttachmentUpdates::RejectChanges,
        conn,
        ut,
    )
    .await?;
    cipher.save_with_attachments(&follow_up.rotated, conn).await?;
    finish_cipher_save(cipher, follow_up, headers, shared_to_collections, false, conn, nt, ut).await
}

/// `update_cipher_from_data` for a key rotation: see `Cipher::save_rotated`.
pub async fn update_cipher_rotated(
    cipher: &mut Cipher,
    data: CipherData,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> EmptyResult {
    let ut = UpdateType::None;
    let follow_up =
        apply_cipher_data(cipher, data, headers, None, &[], AttachmentUpdates::AllowRotation, conn, ut).await?;
    cipher.save_rotated(&follow_up.rotated, conn).await?;
    finish_cipher_save(cipher, follow_up, headers, None, false, conn, nt, ut).await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttachmentUpdates {
    /// Normal cipher updates on hosted refuse item-key changes while the cipher has attachments,
    /// and refuse changes to existing attachment keys or file names.
    RejectChanges,
    /// Personal-to-organization transfer rewraps the item key under the organization key.
    AllowOwnershipRewrap,
    /// Authenticated key rotation may update the item key and attachment keys or file names.
    AllowRotation,
}

/// Hosted (`TENANCY_MODE=multi`) forbids normal cipher updates from changing or removing a
/// cipher's item key while it has attachments, whether or not `attachments2` is submitted:
/// existing attachment keys stay wrapped by the old item key and would become unreadable.
/// Only explicit key rotation or personal-to-organization ownership rewrap may change it.
fn check_hosted_item_key_update(
    current_key: Option<&str>,
    incoming_key: Option<&str>,
    has_attachments: bool,
    mode: AttachmentUpdates,
) -> EmptyResult {
    if matches!(mode, AttachmentUpdates::AllowRotation | AttachmentUpdates::AllowOwnershipRewrap) {
        return Ok(());
    }
    if has_attachments && current_key != incoming_key {
        err!("Item key cannot be changed while the item has attachments outside key rotation")
    }
    Ok(())
}

/// Hosted (`TENANCY_MODE=multi`) forbids normal cipher updates from changing an existing
/// attachment's key or file name: revisions keep no attachment metadata, so changing the key
/// would leave stored attachment bytes unreadable. Identical values are accepted as no-ops;
/// authenticated key rotation passes `AllowRotation`.
fn check_hosted_attachment_update(
    saved: &Attachment,
    incoming: &Attachments2Data,
    mode: AttachmentUpdates,
) -> ApiResult<bool> {
    if mode == AttachmentUpdates::AllowRotation {
        return Ok(true);
    }
    if saved.akey.as_deref() == Some(incoming.key.as_str()) && saved.file_name == incoming.file_name {
        return Ok(false);
    }
    err!("Attachment keys and names can only be changed during key rotation")
}

/// What is left to do for a cipher once `apply_cipher_data` has filled it and its row is saved.
struct CipherFollowUp {
    rotated: Vec<Attachment>,
    folder_id: Option<FolderId>,
    favorite: Option<bool>,
    archived_date: Option<String>,
    transfer_cipher: bool,
}

/// Validates `data` and applies it to `cipher` without writing the cipher row.
#[allow(clippy::too_many_arguments)]
async fn apply_cipher_data(
    cipher: &mut Cipher,
    data: CipherData,
    headers: &Headers,
    shared_to_collections: Option<&Vec<CollectionId>>,
    pending_folders: &[Folder],
    attachment_updates: AttachmentUpdates,
    conn: &DbConn,
    ut: UpdateType,
) -> ApiResult<CipherFollowUp> {
    // Cleanup cipher data, like removing the 'Response' key.
    // This key is somewhere generated during Javascript so no way for us this fix this.
    // Also, upstream only retrieves keys they actually want to store, and thus skip the 'Response' key.
    // We do not mind which data is in it, the keep our model more flexible when there are upstream changes.
    // But, we at least know we do not need to store and return this specific key.
    fn clean_cipher_data(mut json_data: Value) -> Value {
        if let Some(items) = json_data.as_array_mut() {
            for item in items.iter_mut().filter_map(Value::as_object_mut) {
                item.remove("response");
            }
        }
        json_data
    }

    enforce_personal_ownership_policy(Some(&data), headers, conn).await?;

    // Only when not importing ciphers, else the date/time check will fail.
    if ut != UpdateType::None {
        check_not_stale(cipher, &data)?;
    }

    if cipher.organization_uuid.is_some() && cipher.organization_uuid != data.organization_id {
        err!("Organization mismatch. Please resync the client before updating the cipher")
    }

    if let Some(note) = &data.notes {
        let max_note_size = CONFIG._max_note_size();
        if note.len() > max_note_size {
            err!(format!("The field Notes exceeds the maximum encrypted value length of {max_note_size} characters."))
        }
    }

    // Check if this cipher is being transferred from a personal to an organization vault
    let transfer_cipher = cipher.organization_uuid.is_none() && data.organization_id.is_some();

    if let Some(org_id) = data.organization_id {
        match Membership::find_confirmed_by_user_and_org(&headers.user.uuid, &org_id, conn).await {
            None => err!("You don't have permission to add item to organization"),
            Some(member) => {
                // A non-empty list of collections implies the caller already validated the user's write
                // access to them, so we can move the cipher into the organization on that basis.
                // Write access to the cipher itself only counts when it already belongs to this organization.
                if shared_to_collections.is_some_and(|cols| !cols.is_empty())
                    || member.has_full_access()
                    || (!transfer_cipher && cipher.is_write_accessible_to_user(&headers.user.uuid, conn).await)
                {
                    cipher.organization_uuid = Some(org_id);
                    // After some discussion in PR #1329 re-added the user_uuid = None again.
                    // TODO: Audit/Check the whole save/update cipher chain.
                    // Upstream uses the user_uuid to allow a cipher added by a user to an org to still allow the user to view/edit the cipher
                    // even when the user has hide-passwords configured as there policy.
                    // Removing the line below would fix that, but we have to check which effect this would have on the rest of the code.
                    cipher.user_uuid = None;
                } else {
                    err!("You don't have permission to add cipher directly to organization")
                }
            }
        }
    } else {
        cipher.user_uuid = Some(headers.user.uuid.clone());
    }

    if let Some(ref folder_id) = data.folder_id
        && !pending_folders.iter().any(|f| &f.uuid == folder_id && f.user_uuid == headers.user.uuid)
        && Folder::find_by_uuid_and_user(folder_id, &headers.user.uuid, conn).await.is_none()
    {
        err!("Invalid folder", "Folder does not exist or belongs to another user");
    }

    let type_data_opt = match data.r#type {
        1 => data.login,
        2 => data.secure_note,
        3 => data.card,
        4 => data.identity,
        5 => data.ssh_key,
        6 => data.bank_account,
        7 => data.drivers_license,
        8 => data.passport,
        _ => err!("Invalid type"),
    };

    let type_data = if let Some(mut data) = type_data_opt {
        // Remove the 'Response' key from the base object.
        if let Some(data_obj) = data.as_object_mut() {
            data_obj.remove("response");
        }
        // Remove the 'Response' key from every Uri.
        if data["uris"].is_array() {
            data["uris"] = clean_cipher_data(data["uris"].clone());
        }
        data
    } else {
        err!("Data missing")
    };

    if CONFIG.is_multi_tenant() && cipher.key != data.key {
        let key_mode = match attachment_updates {
            AttachmentUpdates::AllowOwnershipRewrap if !transfer_cipher => AttachmentUpdates::RejectChanges,
            other => other,
        };
        let has_attachments = !Attachment::find_by_cipher(&cipher.uuid, conn).await.is_empty();
        check_hosted_item_key_update(cipher.key.as_deref(), data.key.as_deref(), has_attachments, key_mode)?;
    }

    cipher.key = data.key;
    cipher.name = data.name;
    cipher.notes = data.notes;
    cipher.fields = data.fields.map(|f| clean_cipher_data(f).to_string());
    cipher.data = type_data.to_string();
    cipher.password_history = data.password_history.map(|f| f.to_string());
    cipher.reprompt = data.reprompt.filter(|r| *r == RepromptType::None as i32 || *r == RepromptType::Password as i32);

    // Attachment names and keys change with the cipher key when rotating, so they are saved with it.
    let mut rotated = Vec::new();
    if let Some(attachments) = data.attachments2 {
        for (id, attachment) in attachments {
            let Some(mut saved_att) = Attachment::find_by_id(&id, conn).await else {
                // Warn and continue here.
                // A missing attachment means it was removed via an other client.
                // Also the Desktop Client supports removing attachments and save an update afterwards.
                // Bitwarden it self ignores these mismatches server side.
                warn!("Attachment {} doesn't exist", id.escape_debug());
                continue;
            };

            if saved_att.cipher_uuid != cipher.uuid {
                // Warn and skip here since cloning ciphers provides attachment data that will not be cloned.
                // In multi-tenant mode, continue so every attachment owned by this cipher is still checked.
                warn!("Attachment is not owned by the cipher");
                if CONFIG.is_multi_tenant() {
                    continue;
                }
                break;
            }

            if CONFIG.is_multi_tenant() {
                crate::tenancy::ensure_same_tenant(
                    headers.user.tenant_id.as_deref(),
                    saved_att.tenant_id.as_deref(),
                    "cipher_attachments",
                )?;
                if !check_hosted_attachment_update(&saved_att, &attachment, attachment_updates)? {
                    continue;
                }
            }

            saved_att.akey = Some(attachment.key);
            saved_att.file_name = attachment.file_name;
            rotated.push(saved_att);
        }
    }
    Ok(CipherFollowUp {
        rotated,
        folder_id: data.folder_id,
        favorite: data.favorite,
        archived_date: data.archived_date,
        transfer_cipher,
    })
}

#[allow(clippy::too_many_arguments)]
async fn finish_cipher_save(
    cipher: &Cipher,
    follow_up: CipherFollowUp,
    headers: &Headers,
    shared_to_collections: Option<Vec<CollectionId>>,
    folder_already_linked: bool,
    conn: &DbConn,
    nt: &Notify<'_>,
    ut: UpdateType,
) -> EmptyResult {
    if !folder_already_linked {
        cipher.move_to_folder(follow_up.folder_id, &headers.user.uuid, conn).await?;
    }
    cipher.set_favorite(follow_up.favorite, &headers.user.uuid, conn).await?;

    match follow_up.archived_date {
        Some(dt_str) => match NaiveDateTime::parse_from_str(&dt_str, "%+") {
            Ok(dt) => cipher.set_archived_at(dt, &headers.user.uuid, conn).await?,
            Err(err) => warn!("Error parsing ArchivedDate '{}': {err}", dt_str.escape_debug()),
        },
        None => cipher.unarchive(&headers.user.uuid, conn).await?,
    }

    notify_cipher_saved(cipher, ut, follow_up.transfer_cipher, shared_to_collections, headers, conn, nt).await;
    Ok(())
}

/// Hosted imports: applies every item first, then saves newly staged folders/collections,
/// ciphers, folder links, and collection links (`links` pairs an item index with a collection)
/// under one tenant lock and one usage scan, so folders/collections and ciphers land together
/// or roll back together. Personal metadata is set afterwards.
#[allow(clippy::too_many_arguments)]
pub async fn import_ciphers_hosted(
    items: Vec<CipherData>,
    mut pending_folders: Vec<Folder>,
    pending_collections: Vec<Collection>,
    links: &[(usize, CollectionId)],
    headers: &Headers,
    shared_to_collections: Option<Vec<CollectionId>>,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> ApiResult<Vec<CipherId>> {
    let tenant_id = crate::tenancy::require_user_tenant(&headers.user)?;
    let mut ciphers = Vec::with_capacity(items.len());
    let mut follow_ups = Vec::with_capacity(items.len());
    let mut folder_links = Vec::new();
    for data in items {
        let mut cipher = Cipher::new(data.r#type, data.name.clone());
        cipher.tenant_id.clone_from(&headers.user.tenant_id);
        let follow_up = apply_cipher_data(
            &mut cipher,
            data,
            headers,
            shared_to_collections.as_ref(),
            &pending_folders,
            AttachmentUpdates::RejectChanges,
            conn,
            UpdateType::None,
        )
        .await?;
        if let Some(ref folder_id) = follow_up.folder_id {
            folder_links.push((cipher.uuid.clone(), folder_id.clone()));
        }
        // A new cipher owns no attachments, so `follow_up.rotated` is empty.
        ciphers.push(cipher);
        follow_ups.push(follow_up);
    }
    let mut cipher_links = Vec::with_capacity(links.len());
    for (index, col_id) in links {
        let Some(cipher) = ciphers.get(*index) else {
            err!("Invalid collection relationship")
        };
        cipher_links.push((cipher.uuid.clone(), col_id.clone()));
    }
    Cipher::save_hosted_batch(
        tenant_id,
        &mut ciphers,
        &mut pending_folders,
        &pending_collections,
        &folder_links,
        &cipher_links,
        conn,
    )
    .await?;
    let linked_collections: HashSet<_> = cipher_links.iter().map(|(_, collection)| collection).collect();
    for collection in linked_collections {
        CollectionCipher::update_users_revision(collection, conn).await;
    }
    for (cipher, follow_up) in ciphers.iter().zip(follow_ups) {
        finish_cipher_save(cipher, follow_up, headers, shared_to_collections.clone(), true, conn, nt, UpdateType::None)
            .await?;
    }
    Ok(ciphers.into_iter().map(|c| c.uuid).collect())
}

/// Rejects an update made from a client copy older than the stored cipher.
fn check_not_stale(cipher: &Cipher, data: &CipherData) -> EmptyResult {
    let Some(dt) = &data.last_known_revision_date else {
        return Ok(());
    };
    match NaiveDateTime::parse_from_str(dt, "%+") {
        // ISO 8601 format
        Err(err) => warn!("Error parsing LastKnownRevisionDate '{}': {err}", dt.escape_debug()),
        Ok(dt) if cipher.updated_at.signed_duration_since(dt).num_seconds() > 1 => {
            err!("The client copy of this cipher is out of date. Resync the client and try again.")
        }
        Ok(_) => (),
    }
    Ok(())
}

async fn notify_cipher_saved(
    cipher: &Cipher,
    ut: UpdateType,
    transfer_cipher: bool,
    shared_to_collections: Option<Vec<CollectionId>>,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) {
    if ut == UpdateType::None {
        return;
    }
    // Only log events for organizational ciphers
    if let Some(org_id) = &cipher.organization_uuid {
        let event_type = match (&ut, transfer_cipher) {
            (UpdateType::SyncCipherCreate, true) => EventType::CipherCreated,
            (UpdateType::SyncCipherUpdate, true) => EventType::CipherShared,
            (_, _) => EventType::CipherUpdated,
        };

        log_event(event_type, &cipher.uuid, org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, conn)
            .await;
    }
    nt.send_cipher_update(
        ut,
        cipher,
        &cipher.update_users_revision(conn).await,
        &headers.device,
        shared_to_collections,
        conn,
    )
    .await;
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportData {
    ciphers: Vec<CipherData>,
    folders: Vec<FolderData>,
    folder_relationships: Vec<RelationsData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelationsData {
    // Cipher id
    key: usize,
    // Folder id
    value: usize,
}

#[post("/ciphers/import", data = "<data>")]
async fn post_ciphers_import(data: Json<ImportData>, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    enforce_personal_ownership_policy(None, &headers, &conn).await?;

    let data: ImportData = data.into_inner();

    // Validate the import before continuing
    // Bitwarden does not process the import if there is one item invalid.
    // Since we check for the size of the encrypted note length, we need to do that here to pre-validate it.
    // TODO: See if we can optimize the whole cipher adding/importing and prevent duplicate code and checks.
    crate::tenancy::check_import_limits(data.ciphers.len(), data.folders.len())?;
    crate::tenancy::check_cipher_quota(&headers.user, i64::try_from(data.ciphers.len()).unwrap_or(i64::MAX), &conn)
        .await?;
    Cipher::validate_cipher_data(&data.ciphers)?;

    // Read and create the folders
    let existing_folders: HashSet<Option<FolderId>> =
        Folder::find_by_user(&headers.user.uuid, &conn).await.into_iter().map(|f| Some(f.uuid)).collect();
    let adding = data.folders.iter().filter(|f| !existing_folders.contains(&f.id)).count();
    crate::tenancy::check_folder_write(data.folders.iter().map(|f| f.name.as_str()), existing_folders.len(), adding)?;
    let mut folders: Vec<FolderId> = Vec::with_capacity(data.folders.len());
    let mut pending_folders: Vec<Folder> = Vec::new();
    for folder in data.folders {
        let folder_id = if existing_folders.contains(&folder.id) {
            folder.id.unwrap()
        } else {
            let mut new_folder = Folder::new(headers.user.uuid.clone(), folder.name);
            let uuid = new_folder.uuid.clone();
            if CONFIG.is_multi_tenant() {
                // Stage new folders for the atomic tenant-locked import transaction so a failed
                // quota/grant/batch check leaves no orphaned folders behind.
                pending_folders.push(new_folder);
            } else {
                new_folder.save(&conn).await?;
            }
            uuid
        };

        folders.push(folder_id);
    }

    // Read the relations between folders and ciphers
    // Ciphers can only be in one folder at the same time
    let mut relations_map = HashMap::with_capacity(data.folder_relationships.len());
    for relation in data.folder_relationships {
        relations_map.insert(relation.key, relation.value);
    }

    // Read and create the ciphers
    let mut items = Vec::with_capacity(data.ciphers.len());
    for (index, mut cipher_data) in data.ciphers.into_iter().enumerate() {
        let folder_id = relations_map.get(&index).and_then(|i| folders.get(*i).cloned());
        cipher_data.folder_id = folder_id;
        // A personal import always creates personal ciphers, the organization ID is ignored instead of rejected
        // Upstream: https://github.com/bitwarden/server/blob/b06b81c1fb33ce9c9872b96397ba2b4d879b66af/src/Api/Tools/Controllers/ImportCiphersController.cs#L58
        cipher_data.organization_id = None;
        items.push(cipher_data);
    }
    if CONFIG.is_multi_tenant() {
        import_ciphers_hosted(items, pending_folders, Vec::new(), &[], &headers, None, &conn, &nt).await?;
    } else {
        for cipher_data in items {
            let mut cipher = Cipher::new(cipher_data.r#type, cipher_data.name.clone());
            update_cipher_from_data(&mut cipher, cipher_data, &headers, None, &conn, &nt, UpdateType::None).await?;
        }
    }

    let mut user = headers.user;
    user.update_revision(&conn).await?;
    nt.send_user_update(UpdateType::SyncVault, &user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(())
}

/// Called when an org admin modifies an existing org cipher.
#[put("/ciphers/<cipher_id>/admin", data = "<data>")]
async fn put_cipher_admin(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    // Only organization ciphers can be edited here, put_cipher() rejects an organization ID that isn't the cipher's
    if data.organization_id.is_none() {
        err_code!("Resource not found.", "Cipher is not an organization cipher", Status::NotFound.code);
    }

    put_cipher(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/admin", data = "<data>")]
async fn post_cipher_admin(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    put_cipher_admin(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>", data = "<data>")]
async fn post_cipher(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    put_cipher(cipher_id, data, headers, conn, nt).await
}

#[put("/ciphers/<cipher_id>", data = "<data>")]
async fn put_cipher(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: CipherData = data.into_inner();

    let Some(mut cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    // TODO: Check if only the folder ID or favorite status is being changed.
    // These are per-user properties that technically aren't part of the
    // cipher itself, so the user shouldn't need write access to change these.
    // Interestingly, upstream Bitwarden doesn't properly handle this either.

    if !cipher.is_write_accessible_to_user(&headers.user.uuid, &conn).await {
        err!("Cipher is not write accessible")
    }

    // Moving a cipher into an organization is only possible through the share endpoints
    if cipher.organization_uuid != data.organization_id {
        err!("Organization mismatch. Please resync the client before updating the cipher")
    }

    update_cipher_from_data(&mut cipher, data, &headers, None, &conn, &nt, UpdateType::SyncCipherUpdate).await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

/// Hosted only: the ciphertext an item had before its last overwrites, newest first. The server
/// keeps these opaque, so the client decrypts them with the same keys as the item.
#[get("/ciphers/<cipher_id>/revisions")]
async fn get_cipher_revisions(cipher_id: CipherId, headers: Headers, conn: DbConn) -> JsonResult {
    let cipher = revisable_cipher(&cipher_id, &headers, &conn).await?;
    let revisions: Vec<Value> = CipherRevision::find_by_cipher(&cipher.uuid, &conn)
        .await
        .into_iter()
        .map(|r| {
            let json = |s: &Option<String>| s.as_deref().and_then(|s| serde_json::from_str::<Value>(s).ok());
            json!({
                "id": r.id,
                "revisionDate": format_date(&r.created_at),
                "type": r.atype,
                "name": r.name,
                "notes": r.notes,
                "key": r.key,
                "fields": json(&r.fields),
                "passwordHistory": json(&r.password_history),
                "data": serde_json::from_str::<Value>(&r.data).ok(),
                "object": "cipherRevision",
            })
        })
        .collect();
    Ok(Json(json!({ "data": revisions, "object": "list", "continuationToken": null })))
}

/// Hosted only: puts a kept revision back as the item, after a KyIdentity factor step-up. What it
/// replaces becomes a revision itself (even inside the spacing window), so a restore can be undone.
/// The step-up is what stops a stolen session using restores to push the good copies out.
#[post("/ciphers/<cipher_id>/revisions/<revision_id>/restore")]
async fn restore_cipher_revision(
    cipher_id: CipherId,
    revision_id: String,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let mut cipher = revisable_cipher(&cipher_id, &headers, &conn).await?;
    let Some(revision) = CipherRevision::find(&revision_id, &cipher.uuid, &conn).await else {
        err_code!("Revision doesn't exist", Status::NotFound.code)
    };
    step_up::require(
        format!("cipher.restore-revision:{cipher_id}:{revision_id}"),
        &grant,
        &headers.user.uuid,
        &headers.device.uuid,
        &conn,
    )
    .await?;
    // Attachment keys are wrapped with the item key in use when they were saved.
    if revision.key != cipher.key && !Attachment::find_by_cipher(&cipher.uuid, &conn).await.is_empty() {
        err_code!("This revision used another item key and the item has attachments", Status::Conflict.code);
    }
    cipher.atype = revision.atype;
    cipher.name = revision.name;
    cipher.notes = revision.notes;
    cipher.fields = revision.fields;
    cipher.data = revision.data;
    cipher.password_history = revision.password_history;
    cipher.key = revision.key;
    cipher.save_forcing_revision(&revision_id, &conn).await?;
    notify_cipher_saved(&cipher, UpdateType::SyncCipherUpdate, false, None, &headers, &conn, &nt).await;
    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

async fn revisable_cipher(cipher_id: &CipherId, headers: &Headers, conn: &DbConn) -> ApiResult<Cipher> {
    if !CONFIG.is_multi_tenant() {
        err_code!("Item history is only kept on the hosted service", Status::NotFound.code)
    }
    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };
    crate::tenancy::ensure_same_tenant(
        headers.user.tenant_id.as_deref(),
        cipher.tenant_id.as_deref(),
        "cipher_revisions",
    )?;
    if !cipher.is_write_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Cipher is not write accessible")
    }
    Ok(cipher)
}

#[post("/ciphers/<cipher_id>/partial", data = "<data>")]
async fn post_cipher_partial(
    cipher_id: CipherId,
    data: Json<PartialCipherData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    put_cipher_partial(cipher_id, data, headers, conn).await
}

// Only update the folder and favorite for the user, since this cipher is read-only
#[put("/ciphers/<cipher_id>/partial", data = "<data>")]
async fn put_cipher_partial(
    cipher_id: CipherId,
    data: Json<PartialCipherData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let data: PartialCipherData = data.into_inner();

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher does not exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, &conn).await {
        err!("Cipher does not exist", "Cipher is not accessible for the current user")
    }

    if let Some(ref folder_id) = data.folder_id
        && Folder::find_by_uuid_and_user(folder_id, &headers.user.uuid, &conn).await.is_none()
    {
        err!("Invalid folder", "Folder does not exist or belongs to another user");
    }

    // Move cipher
    cipher.move_to_folder(data.folder_id.clone(), &headers.user.uuid, &conn).await?;
    // Update favorite
    cipher.set_favorite(Some(data.favorite), &headers.user.uuid, &conn).await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CollectionsAdminData {
    #[serde(alias = "CollectionIds")]
    collection_ids: Vec<CollectionId>,
}

#[put("/ciphers/<cipher_id>/collections_v2", data = "<data>")]
async fn put_collections2_update(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_collections2_update(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/collections_v2", data = "<data>")]
async fn post_collections2_update(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let cipher_details = post_collections_update(cipher_id, data, headers, conn, nt).await?;
    Ok(Json(json!({ // AttachmentUploadDataResponseModel
        "object": "optionalCipherDetails",
        "unavailable": false,
        "cipher": *cipher_details
    })))
}

#[put("/ciphers/<cipher_id>/collections", data = "<data>")]
async fn put_collections_update(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_collections_update(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/collections", data = "<data>")]
async fn post_collections_update(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: CollectionsAdminData = data.into_inner();

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_in_editable_collection_by_user(&headers.user.uuid, &conn).await {
        err!("Collection cannot be changed")
    }

    let Some(ref org_uuid) = cipher.organization_uuid else {
        err!("Cipher is not owned by an organization")
    };

    let posted_collections = HashSet::<CollectionId>::from_iter(data.collection_ids);
    let current_collections =
        HashSet::<CollectionId>::from_iter(cipher.get_collections(headers.user.uuid.clone(), &conn).await);

    for collection in posted_collections.symmetric_difference(&current_collections) {
        match Collection::find_by_uuid_and_org(collection, org_uuid, &conn).await {
            None => err!("Invalid collection ID provided"),
            Some(collection) => {
                if collection.is_writable_by_user(&headers.user.uuid, &conn).await {
                    if posted_collections.contains(&collection.uuid) {
                        // Add to collection
                        CollectionCipher::save(&cipher.uuid, &collection.uuid, &conn).await?;
                    } else {
                        // Remove from collection
                        CollectionCipher::delete(&cipher.uuid, &collection.uuid, &conn).await?;
                    }
                } else {
                    err!("No rights to modify the collection")
                }
            }
        }
    }

    nt.send_cipher_update(
        UpdateType::SyncCipherUpdate,
        &cipher,
        &cipher.update_users_revision(&conn).await,
        &headers.device,
        Some(Vec::from_iter(posted_collections)),
        &conn,
    )
    .await;

    log_event(
        EventType::CipherUpdatedCollections,
        &cipher.uuid,
        org_uuid,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

#[put("/ciphers/<cipher_id>/collections-admin", data = "<data>")]
async fn put_collections_admin(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_collections_admin(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/collections-admin", data = "<data>")]
async fn post_collections_admin(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: CollectionsAdminData = data.into_inner();

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_in_editable_collection_by_user(&headers.user.uuid, &conn).await {
        err!("Collection cannot be changed")
    }

    let Some(ref org_uuid) = cipher.organization_uuid else {
        err!("Cipher is not owned by an organization")
    };

    let posted_collections = HashSet::<CollectionId>::from_iter(data.collection_ids);
    let current_collections =
        HashSet::<CollectionId>::from_iter(cipher.get_admin_collections(headers.user.uuid.clone(), &conn).await);

    for collection in posted_collections.symmetric_difference(&current_collections) {
        match Collection::find_by_uuid_and_org(collection, org_uuid, &conn).await {
            None => err!("Invalid collection ID provided"),
            Some(collection) => {
                if collection.is_writable_by_user(&headers.user.uuid, &conn).await {
                    if posted_collections.contains(&collection.uuid) {
                        // Add to collection
                        CollectionCipher::save(&cipher.uuid, &collection.uuid, &conn).await?;
                    } else {
                        // Remove from collection
                        CollectionCipher::delete(&cipher.uuid, &collection.uuid, &conn).await?;
                    }
                } else {
                    err!("No rights to modify the collection")
                }
            }
        }
    }

    nt.send_cipher_update(
        UpdateType::SyncCipherUpdate,
        &cipher,
        &cipher.update_users_revision(&conn).await,
        &headers.device,
        Some(Vec::from_iter(posted_collections)),
        &conn,
    )
    .await;

    log_event(
        EventType::CipherUpdatedCollections,
        &cipher.uuid,
        org_uuid,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::Organization, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShareCipherData {
    #[serde(alias = "Cipher")]
    cipher: CipherData,
    #[serde(alias = "CollectionIds")]
    collection_ids: Vec<CollectionId>,
}

#[post("/ciphers/<cipher_id>/share", data = "<data>")]
async fn post_cipher_share(
    cipher_id: CipherId,
    data: Json<ShareCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    put_cipher_share(cipher_id, data, headers, conn, nt).await
}

#[put("/ciphers/<cipher_id>/share", data = "<data>")]
async fn put_cipher_share(
    cipher_id: CipherId,
    data: Json<ShareCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: ShareCipherData = data.into_inner();

    if data.cipher.organization_id.is_none() {
        err!("Cipher OrganizationId is required.")
    }

    if data.collection_ids.is_empty() {
        err!("You must select at least one collection.")
    }

    share_cipher_by_uuid(&cipher_id, data, &headers, &conn, &nt, None).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShareSelectedCipherData {
    ciphers: Vec<CipherData>,
    collection_ids: Vec<CollectionId>,
}

// A bulk share returns cipherMini models, not the cipherDetails models used by
// the single-share route. Keep the encrypted legacy fields and a future v2
// `data` blob, but do not expose details-only fields in this response.
fn cipher_mini_from_json(mut cipher: Value) -> Value {
    const FIELDS: &[&str] = &[
        "id",
        "organizationId",
        "type",
        "data",
        "partialData",
        "name",
        "notes",
        "login",
        "card",
        "identity",
        "secureNote",
        "sshKey",
        "bankAccount",
        "driversLicense",
        "passport",
        "fields",
        "passwordHistory",
        "attachments",
        "organizationUseTotp",
        "revisionDate",
        "creationDate",
        "deletedDate",
        "reprompt",
        "key",
    ];

    let Some(object) = cipher.as_object_mut() else {
        return json!({ "object": "cipherMini" });
    };
    object.retain(|field, _| FIELDS.contains(&field.as_str()));
    object.insert("object".into(), "cipherMini".into());
    cipher
}

#[put("/ciphers/share", data = "<data>")]
async fn put_cipher_share_selected(
    data: Json<ShareSelectedCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: ShareSelectedCipherData = data.into_inner();

    if data.ciphers.is_empty() {
        err!("You must select at least one cipher.")
    }

    if data.collection_ids.is_empty() {
        err!("You must select at least one collection.")
    }

    for cipher in &data.ciphers {
        if cipher.id.is_none() {
            err!("Request missing ids field")
        }
        if cipher.organization_id.is_none() {
            err!("Cipher OrganizationId is required.")
        }
    }

    let mut responses = Vec::with_capacity(data.ciphers.len());
    for cipher in data.ciphers {
        let mut shared_cipher_data = ShareCipherData {
            cipher,
            collection_ids: data.collection_ids.clone(),
        };

        if let Some(id) = shared_cipher_data.cipher.id.take() {
            let response =
                share_cipher_by_uuid(&id, shared_cipher_data, &headers, &conn, &nt, Some(UpdateType::None)).await?;

            // Like upstream's VisibleToClient, withhold a cipher if sharing it
            // removed the user's access to it. Only then include its encrypted
            // mini response; the full single-share response stays internal.
            if let Some(shared_cipher) = Cipher::find_by_uuid(&id, &conn).await
                && shared_cipher.is_accessible_to_user(&headers.user.uuid, &conn).await
            {
                responses.push(cipher_mini_from_json(response.into_inner()));
            }
        } else {
            err!("Request missing ids field")
        }
    }

    // Multi share actions do not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(Json(json!({
        "data": responses,
        "object": "list",
        "continuationToken": null,
    })))
}

async fn share_cipher_by_uuid(
    cipher_id: &CipherId,
    data: ShareCipherData,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
    override_ut: Option<UpdateType>,
) -> JsonResult {
    let cipher = if let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await {
        if cipher.is_write_accessible_to_user(&headers.user.uuid, conn).await {
            cipher
        } else {
            err!("Cipher is not write accessible")
        }
    } else {
        err!("Cipher doesn't exist")
    };

    if CONFIG.is_multi_tenant() {
        crate::tenancy::ensure_same_tenant(
            headers.user.tenant_id.as_deref(),
            cipher.tenant_id.as_deref(),
            "share_cipher_by_uuid",
        )?;
    }
    share_cipher(cipher, data, headers, conn, nt, override_ut).await
}

/// Validates the target collections, then saves the cipher and its collection links in one
/// transaction, so a failed share leaves the cipher's ownership and access as they were.
async fn share_cipher(
    mut cipher: Cipher,
    data: ShareCipherData,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
    override_ut: Option<UpdateType>,
) -> JsonResult {
    let mut shared_to_collections = vec![];

    if let Some(organization_id) = &data.cipher.organization_id {
        if CONFIG.is_multi_tenant() {
            let Some(org) = crate::db::models::Organization::find_by_uuid(organization_id, conn).await else {
                err!("Organization doesn't exist");
            };
            crate::tenancy::ensure_same_tenant(
                headers.user.tenant_id.as_deref(),
                org.tenant_id.as_deref(),
                "share_cipher_by_uuid_org",
            )?;
        }
        for col_id in &data.collection_ids {
            match Collection::find_by_uuid_and_org(col_id, organization_id, conn).await {
                None => err!("Invalid collection ID provided"),
                Some(collection) if collection.is_writable_by_user(&headers.user.uuid, conn).await => {
                    shared_to_collections.push(collection.uuid);
                }
                Some(_) => err!("No rights to modify the collection"),
            }
        }
    }

    // When LastKnownRevisionDate is None, it is a new cipher, so send CipherCreate.
    // If there is an override, like when handling multiple items, we want to prevent a push notification for every single item
    let ut = if let Some(ut) = override_ut {
        ut
    } else if data.cipher.last_known_revision_date.is_some() {
        UpdateType::SyncCipherUpdate
    } else {
        UpdateType::SyncCipherCreate
    };

    if ut != UpdateType::None {
        check_not_stale(&cipher, &data.cipher)?;
    }
    let mode = if cipher.organization_uuid.is_none() && data.cipher.organization_id.is_some() {
        AttachmentUpdates::AllowOwnershipRewrap
    } else {
        AttachmentUpdates::RejectChanges
    };
    let follow_up = apply_cipher_data(
        &mut cipher,
        data.cipher,
        headers,
        Some(&shared_to_collections),
        &[],
        mode,
        conn,
        UpdateType::None,
    )
    .await?;
    let transfer_cipher = follow_up.transfer_cipher;
    if transfer_cipher {
        cipher.save_shared(&follow_up.rotated, &shared_to_collections, conn).await?;
    } else {
        cipher.save_linked(&follow_up.rotated, &shared_to_collections, conn).await?;
    }
    // UpdateType::None: the notification below goes out once, with the collections linked.
    finish_cipher_save(&cipher, follow_up, headers, None, false, conn, nt, UpdateType::None).await?;
    notify_cipher_saved(&cipher, ut, transfer_cipher, Some(shared_to_collections), headers, conn, nt).await;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

/// v2 API for downloading an attachment. This just redirects the client to
/// the actual location of an attachment.
///
/// Upstream added this v2 API to support direct download of attachments from
/// their object storage service. For self-hosted instances, it basically just
/// redirects to the same location as before the v2 API.
#[get("/ciphers/<cipher_id>/attachment/<attachment_id>")]
async fn get_attachment(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, &conn).await {
        err!("Cipher is not accessible")
    }

    match Attachment::find_by_id(&attachment_id, &conn).await {
        Some(attachment) if cipher_id == attachment.cipher_uuid => {
            Ok(Json(attachment.to_json(&headers.host, &conn).await?))
        }
        Some(_) => err!("Attachment doesn't belong to cipher"),
        None => err!("Attachment doesn't exist"),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AttachmentRequestData {
    key: String,
    file_name: String,
    file_size: NumberOrString,
    admin_request: Option<bool>, // true when attaching from an org vault view
}

enum FileUploadType {
    Direct = 0,
    // Azure = 1, // only used upstream
}

/// Remaining attachment storage in bytes for the cipher's owner, `None` when unlimited.
/// `size_adjust` credits a v2 attachment whose record already counts as used.
async fn attachment_size_limit(cipher: &Cipher, size_adjust: i64, conn: &DbConn) -> ApiResult<Option<i64>> {
    let (limit_kb, already_used) = if let Some(ref user_id) = cipher.user_uuid {
        let Some(limit_kb) = CONFIG.user_attachment_limit() else {
            return Ok(None);
        };
        (limit_kb, Attachment::size_by_user(user_id, conn).await)
    } else if let Some(ref org_id) = cipher.organization_uuid {
        let Some(limit_kb) = CONFIG.org_attachment_limit() else {
            return Ok(None);
        };
        (limit_kb, Attachment::size_by_org(org_id, conn).await)
    } else {
        err!("Cipher is neither owned by a user nor an organization");
    };

    if limit_kb == 0 {
        err!("Attachments are disabled")
    }

    let Some(left) =
        limit_kb.checked_mul(1024).and_then(|l| l.checked_sub(already_used)).and_then(|l| l.checked_add(size_adjust))
    else {
        err!("Attachment size overflow");
    };

    if left <= 0 {
        err!("Attachment storage limit reached! Delete some attachments to free up space")
    }

    Ok(Some(left))
}

/// v2 API for creating an attachment associated with a cipher.
/// This redirects the client to the API it should use to upload the attachment.
/// For upstream's cloud-hosted service, it's an Azure object storage API.
/// For self-hosted instances, it's another API on the local instance.
#[post("/ciphers/<cipher_id>/attachment/v2", data = "<data>")]
async fn post_attachment_v2(
    cipher_id: CipherId,
    data: Json<AttachmentRequestData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if CONFIG.is_multi_tenant() {
        crate::tenancy::ensure_same_tenant(
            headers.user.tenant_id.as_deref(),
            cipher.tenant_id.as_deref(),
            "post_attachment_v2",
        )?;
    }

    if !cipher.is_write_accessible_to_user(&headers.user.uuid, &conn).await {
        err!("Cipher is not write accessible")
    }

    let data: AttachmentRequestData = data.into_inner();
    let file_size = data.file_size.into_i64()?;

    if file_size < 0 {
        err!("Attachment size can't be negative")
    }
    // Matches the "file" upload limit in main.rs, nothing larger can be uploaded
    if file_size > SIZE_525_MB {
        err!("Max file size is 525 MB.")
    }

    if let Some(size_limit) = attachment_size_limit(&cipher, 0, &conn).await?
        && file_size > size_limit
    {
        err!("Attachment storage limit exceeded with this file");
    }

    let attachment_id = crypto::generate_attachment_id();
    let attachment =
        Attachment::new(attachment_id.clone(), cipher.uuid.clone(), data.file_name, file_size, Some(data.key))
            .with_tenant_id(headers.user.tenant_id.clone());
    crate::tenancy::put_attachment(&headers.user, &attachment, &conn).await?;
    notify_attachment_created(&cipher, &headers, &conn, &nt).await;

    let url = format!("/ciphers/{}/attachment/{attachment_id}", cipher.uuid);
    let response_key = match data.admin_request {
        Some(b) if b => "cipherMiniResponse",
        _ => "cipherResponse",
    };

    Ok(Json(json!({ // AttachmentUploadDataResponseModel
        "object": "attachment-fileUpload",
        "attachmentId": attachment_id,
        "url": url,
        "fileUploadType": FileUploadType::Direct as i32,
        response_key: cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?,
    })))
}

#[derive(FromForm)]
struct UploadData<'f> {
    key: Option<String>,
    data: TempFile<'f>,
}

/// Saves the data content of an attachment to a file. This is common code
/// shared between the v2 and legacy attachment APIs.
///
/// When used with the v2 API, post_attachment_v2() has already created the
/// database record, which is passed in as `attachment`.
///
/// When used with the legacy API, this function is responsible for creating
/// the attachment database record, so `attachment` is None.
async fn save_attachment(
    attachment: Option<Attachment>,
    cipher_id: CipherId,
    data: Form<UploadData<'_>>,
    headers: &Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> Result<(Cipher, DbConn), crate::error::Error> {
    let data = data.into_inner();

    let Some(size) = data.data.len().to_i64() else {
        err!("Attachment data size overflow");
    };
    if size < 0 {
        err!("Attachment size can't be negative")
    }

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if CONFIG.is_multi_tenant() {
        crate::tenancy::ensure_same_tenant(
            headers.user.tenant_id.as_deref(),
            cipher.tenant_id.as_deref(),
            "save_attachment_cipher",
        )?;
        if let Some(ref att) = attachment {
            crate::tenancy::ensure_same_tenant(
                headers.user.tenant_id.as_deref(),
                att.tenant_id.as_deref(),
                "save_attachment_att",
            )?;
        }
    }

    if !cipher.is_write_accessible_to_user(&headers.user.uuid, &conn).await {
        err!("Cipher is not write accessible")
    }

    // In the v2 API, the attachment record has already been created,
    // so the size limit needs to be adjusted to account for that.
    let size_adjust = match &attachment {
        None => 0,              // Legacy API
        Some(a) => a.file_size, // v2 API
    };

    if let Some(size_limit) = attachment_size_limit(&cipher, size_adjust, &conn).await?
        && size > size_limit
    {
        err!("Attachment storage limit exceeded with this file");
    }

    // An upload ticket is single-use: a populated attachment is never overwritten. Replacing one
    // takes a new attachment and a step-up-gated delete of the old one.
    if let Some(ref attachment) = attachment
        && attachment_has_content(attachment, &conn).await
    {
        err_code!("Attachment was already uploaded", Status::Conflict.code)
    }

    let (storage_path, created_attachment) = if let Some(ref attachment) = attachment {
        // v2 API: in single-tenant mode validate leeway before writing object storage.
        // In multi-tenant mode `begin_v2_attachment_upload` validates leeway and computes storage
        // admission atomically from the locked current attachment row AFTER acquiring the
        // per-attachment in-flight upload lock (so a concurrent bad-size request cannot delete an
        // in-flight attachment).
        if !CONFIG.is_multi_tenant() {
            const LEEWAY: i64 = 1024 * 1024; // 1 MiB
            let Some(max_size) = attachment.file_size.checked_add(LEEWAY) else {
                err!("Invalid attachment size max")
            };
            let Some(min_size) = attachment.file_size.checked_sub(LEEWAY) else {
                err!("Invalid attachment size min")
            };

            if !(min_size <= size && size <= max_size) {
                attachment.delete(&conn).await.ok();
                err!(format!("Attachment size mismatch (expected within [{min_size}, {max_size}], got {size})"));
            }
        }
        let path = attachment.resolve_file_path(&conn).await?;
        (path, None)
    } else {
        // Legacy API

        // SAFETY: This value is only stored in the database and is not used to access the file system.
        // As a result, the conditions specified by Rocket [0] are met and this is safe to use.
        // [0]: https://docs.rs/rocket/latest/rocket/fs/struct.FileName.html#-danger-
        let encrypted_filename = data.data.raw_name().map(|s| s.dangerous_unsafe_unsanitized_raw().to_string());

        if encrypted_filename.is_none() {
            err!("No filename provided")
        }
        if data.key.is_none() {
            err!("No attachment key provided")
        }
        let file_id = crypto::generate_attachment_id();
        let att = Attachment::new(file_id, cipher_id.clone(), encrypted_filename.unwrap(), size, data.key)
            .with_tenant_id(headers.user.tenant_id.clone());
        let path = att.resolve_file_path(&conn).await?;
        (path, Some(att))
    };

    // Acquire upload lease (fencing epoch, reserved bytes, durable upload_in_flight cleanup row).
    // For hosted v2 uploads this runs in a single transaction under the tenant lock so concurrent
    // uploads for the same attachment are serialized across replicas and storage admission is
    // computed from the locked current attachment row.
    let lease = match (&created_attachment, &attachment) {
        (Some(att), _) => crate::tenancy::begin_legacy_attachment_upload(&headers.user, att, &conn).await?,
        (None, Some(att)) => crate::tenancy::begin_v2_attachment_upload(&headers.user, att, size, &conn).await?,
        (None, None) => unreachable!("either created_attachment or attachment is always Some"),
    };
    let (upload_epoch, held, pending_cleanup_id) =
        lease.map_or((None, 0, None), |l| (Some(l.access_epoch), l.reserved_bytes, Some(l.pending_cleanup_id)));

    let Some(uploaded) = created_attachment.as_ref().or(attachment.as_ref()) else {
        unreachable!("either created_attachment or attachment is always Some")
    };
    let is_v2 = attachment.is_some();
    // Hosted uploads of one attachment are serialized by the lease, so a request that raced a
    // finished upload past the check above sees its object here.
    if let (Some(pid), Some(att)) = (pending_cleanup_id.as_deref(), &attachment)
        && attachment_has_content(att, &conn).await
    {
        // Not `abandon_upload`: that hands the finished upload's object to the cleanup worker.
        crate::tenancy::cancel_upload(&headers.user, pid, &conn).await;
        err_code!("Attachment was already uploaded", Status::Conflict.code)
    }
    if let Err(e) = save_temp_file(&PathType::Attachments, &storage_path, data.data, true).await {
        abandon_upload(&storage_path, pending_cleanup_id.as_deref(), uploaded, is_v2, &headers.user, &conn).await;
        return Err(e);
    }

    let finalize_res = match (&created_attachment, &attachment) {
        (Some(att), _) => {
            crate::tenancy::save_attachment_releasing(
                &headers.user,
                att,
                held,
                upload_epoch,
                pending_cleanup_id.as_deref(),
                &conn,
            )
            .await
        }
        (None, Some(att)) => {
            crate::tenancy::finalize_v2_attachment_upload(
                &headers.user,
                att,
                size,
                held,
                upload_epoch,
                pending_cleanup_id.as_deref(),
                &conn,
            )
            .await
        }
        (None, None) => unreachable!("either created_attachment or attachment is always Some"),
    };

    if let Err(e) = finalize_res {
        abandon_upload(&storage_path, pending_cleanup_id.as_deref(), uploaded, is_v2, &headers.user, &conn).await;
        return Err(e);
    }

    // With the v2 API, post_attachment_v2() already did this when it created the attachment record
    if attachment.is_none() {
        notify_attachment_created(&cipher, headers, &conn, &nt).await;
    }

    Ok((cipher, conn))
}

/// Whether the attachment's object exists; an unreadable store counts as content (fail closed).
async fn attachment_has_content(attachment: &Attachment, conn: &DbConn) -> bool {
    let Ok(path) = attachment.resolve_file_path(conn).await else {
        return true;
    };
    match CONFIG.opendal_operator_for_path_type(&PathType::Attachments) {
        Ok(operator) => operator.exists(&path).await.unwrap_or(true),
        Err(_) => true,
    }
}

/// Undoes a failed upload. Hosted uploads hand the object to the cleanup worker.
async fn abandon_upload(
    storage_path: &str,
    pending_cleanup_id: Option<&str>,
    att: &Attachment,
    is_v2: bool,
    user: &User,
    conn: &DbConn,
) {
    if let Some(pid) = pending_cleanup_id {
        crate::tenancy::abandon_upload(user, pid, att, is_v2, conn).await;
        return;
    }
    if let Ok(operator) = CONFIG.opendal_operator_for_path_type(&PathType::Attachments) {
        operator.delete(storage_path).await.ok();
    }
    if is_v2 {
        att.delete(conn).await.ok();
    }
}

/// Sends the cipher update to the clients and logs the attachment event
async fn notify_attachment_created(cipher: &Cipher, headers: &Headers, conn: &DbConn, nt: &Notify<'_>) {
    nt.send_cipher_update(
        UpdateType::SyncCipherUpdate,
        cipher,
        &cipher.update_users_revision(conn).await,
        &headers.device,
        None,
        conn,
    )
    .await;

    if let Some(org_id) = &cipher.organization_uuid {
        log_event(
            EventType::CipherAttachmentCreated,
            &cipher.uuid,
            org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }
}

/// v2 API for uploading the actual data content of an attachment.
/// This route needs a rank specified so that Rocket prioritizes the
/// /ciphers/<cipher_id>/attachment/v2 route, which would otherwise conflict
/// with this one.
#[post("/ciphers/<cipher_id>/attachment/<attachment_id>", format = "multipart/form-data", data = "<data>", rank = 1)]
async fn post_attachment_v2_data(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    data: Form<UploadData<'_>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let attachment = match Attachment::find_by_id(&attachment_id, &conn).await {
        Some(attachment) if cipher_id == attachment.cipher_uuid => Some(attachment),
        Some(_) => err!("Attachment doesn't belong to cipher"),
        None => err!("Attachment doesn't exist"),
    };

    save_attachment(attachment, cipher_id, data, &headers, conn, nt).await?;

    Ok(())
}

/// Legacy API for creating an attachment associated with a cipher.
#[post("/ciphers/<cipher_id>/attachment", format = "multipart/form-data", data = "<data>")]
async fn post_attachment(
    cipher_id: CipherId,
    data: Form<UploadData<'_>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    // Setting this as None signifies to save_attachment() that it should create
    // the attachment database record as well as saving the data to disk.
    let attachment = None;

    let (cipher, conn) = save_attachment(attachment, cipher_id, data, &headers, conn, nt).await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

#[post("/ciphers/<cipher_id>/attachment-admin", format = "multipart/form-data", data = "<data>")]
async fn post_attachment_admin(
    cipher_id: CipherId,
    data: Form<UploadData<'_>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_attachment(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/attachment/<attachment_id>/share", format = "multipart/form-data", data = "<data>")]
async fn post_attachment_share(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    data: Form<UploadData<'_>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    // Moving an item into an organisation replaces its attachments; not mounted in multi-tenant mode.
    delete_cipher_attachment_by_id(&cipher_id, &attachment_id, None, &headers, &conn, &nt).await?;
    post_attachment(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/attachment/<attachment_id>/delete-admin")]
async fn delete_attachment_post_admin(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    delete_attachment(cipher_id, attachment_id, grant, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/attachment/<attachment_id>/delete")]
async fn delete_attachment_post(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    delete_attachment(cipher_id, attachment_id, grant, headers, conn, nt).await
}

#[delete("/ciphers/<cipher_id>/attachment/<attachment_id>")]
async fn delete_attachment(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    delete_cipher_attachment_by_id(&cipher_id, &attachment_id, Some(&grant), &headers, &conn, &nt).await
}

#[delete("/ciphers/<cipher_id>/attachment/<attachment_id>/admin")]
async fn delete_attachment_admin(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    delete_cipher_attachment_by_id(&cipher_id, &attachment_id, Some(&grant), &headers, &conn, &nt).await
}

#[post("/ciphers/<cipher_id>/delete")]
async fn delete_cipher_post(
    cipher_id: CipherId,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    step_up::require(format!("cipher.delete:{cipher_id}"), &grant, &headers.user.uuid, &headers.device.uuid, &conn)
        .await?;
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::HardSingle, &nt).await
    // permanent delete
}

#[post("/ciphers/<cipher_id>/delete-admin")]
async fn delete_cipher_post_admin(
    cipher_id: CipherId,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    step_up::require(format!("cipher.delete:{cipher_id}"), &grant, &headers.user.uuid, &headers.device.uuid, &conn)
        .await?;
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::HardSingle, &nt).await
    // permanent delete
}

#[put("/ciphers/<cipher_id>/delete")]
async fn delete_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::SoftSingle, &nt).await
    // soft delete
}

#[put("/ciphers/<cipher_id>/delete-admin")]
async fn delete_cipher_put_admin(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::SoftSingle, &nt).await
    // soft delete
}

#[delete("/ciphers/<cipher_id>")]
async fn delete_cipher(
    cipher_id: CipherId,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    step_up::require(format!("cipher.delete:{cipher_id}"), &grant, &headers.user.uuid, &headers.device.uuid, &conn)
        .await?;
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::HardSingle, &nt).await
    // permanent delete
}

#[delete("/ciphers/<cipher_id>/admin")]
async fn delete_cipher_admin(
    cipher_id: CipherId,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    step_up::require(format!("cipher.delete:{cipher_id}"), &grant, &headers.user.uuid, &headers.device.uuid, &conn)
        .await?;
    delete_cipher_by_uuid(&cipher_id, &headers, &conn, &CipherDeleteOptions::HardSingle, &nt).await
    // permanent delete
}

#[delete("/ciphers", data = "<data>")]
async fn delete_cipher_selected(
    data: Json<CipherIdsData>,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, grant, headers, conn, CipherDeleteOptions::HardMulti, nt).await
    // permanent delete
}

#[post("/ciphers/delete", data = "<data>")]
async fn delete_cipher_selected_post(
    data: Json<CipherIdsData>,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, grant, headers, conn, CipherDeleteOptions::HardMulti, nt).await
    // permanent delete
}

#[put("/ciphers/delete", data = "<data>")]
async fn delete_cipher_selected_put(
    data: Json<CipherIdsData>,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, grant, headers, conn, CipherDeleteOptions::SoftMulti, nt).await
    // soft delete
}

#[delete("/ciphers/admin", data = "<data>")]
async fn delete_cipher_selected_admin(
    data: Json<CipherIdsData>,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, grant, headers, conn, CipherDeleteOptions::HardMulti, nt).await
    // permanent delete
}

#[post("/ciphers/delete-admin", data = "<data>")]
async fn delete_cipher_selected_post_admin(
    data: Json<CipherIdsData>,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, grant, headers, conn, CipherDeleteOptions::HardMulti, nt).await
    // permanent delete
}

#[put("/ciphers/delete-admin", data = "<data>")]
async fn delete_cipher_selected_put_admin(
    data: Json<CipherIdsData>,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, grant, headers, conn, CipherDeleteOptions::SoftMulti, nt).await
    // soft delete
}

#[put("/ciphers/<cipher_id>/restore")]
async fn restore_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    restore_cipher_by_uuid(&cipher_id, &headers, false, &conn, &nt).await
}

#[put("/ciphers/<cipher_id>/restore-admin")]
async fn restore_cipher_put_admin(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    restore_cipher_by_uuid(&cipher_id, &headers, false, &conn, &nt).await
}

#[put("/ciphers/restore-admin", data = "<data>")]
async fn restore_cipher_selected_admin(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    restore_multiple_ciphers(data, &headers, &conn, &nt).await
}

#[put("/ciphers/restore", data = "<data>")]
async fn restore_cipher_selected(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    restore_multiple_ciphers(data, &headers, &conn, &nt).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoveCipherData {
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    folder_id: Option<FolderId>,
    ids: Vec<CipherId>,
}

#[post("/ciphers/move", data = "<data>")]
async fn move_cipher_selected(
    data: Json<MoveCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let data = data.into_inner();
    let user_id = &headers.user.uuid;

    if let Some(ref folder_id) = data.folder_id
        && Folder::find_by_uuid_and_user(folder_id, user_id, &conn).await.is_none()
    {
        err!("Invalid folder", "Folder does not exist or belongs to another user");
    }

    let cipher_count = data.ids.len();
    let mut single_cipher: Option<Cipher> = None;

    // TODO: Convert this to use a single query (or at least less) to update all items
    // Find all ciphers a user has access to, all others will be ignored
    let accessible_ciphers = Cipher::find_by_user_and_ciphers(user_id, &data.ids, &conn).await;
    let accessible_ciphers_count = accessible_ciphers.len();
    let mut move_result = Ok(());
    for cipher in accessible_ciphers {
        move_result = cipher.move_to_folder_without_revision_update(data.folder_id.clone(), user_id, &conn).await;
        if move_result.is_err() {
            break;
        }
        if cipher_count == 1 {
            single_cipher = Some(cipher);
        }
    }
    // Update the revision once for the whole batch. Also when a move failed halfway,
    // since the ciphers moved before it are already changed.
    if accessible_ciphers_count > 0 {
        User::update_uuid_revision(user_id, &conn).await;
    }
    move_result?;

    if let Some(cipher) = single_cipher {
        nt.send_cipher_update(
            UpdateType::SyncCipherUpdate,
            &cipher,
            std::slice::from_ref(user_id),
            &headers.device,
            None,
            &conn,
        )
        .await;
    } else {
        // Multi move actions do not send out a push for each cipher, we need to send a general sync here
        nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;
    }

    if cipher_count != accessible_ciphers_count {
        err!(format!(
            "Not all ciphers are moved! {accessible_ciphers_count} of the selected {cipher_count} were moved."
        ))
    }

    Ok(())
}

#[put("/ciphers/move", data = "<data>")]
async fn move_cipher_selected_put(
    data: Json<MoveCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    move_cipher_selected(data, headers, conn, nt).await
}

#[derive(FromForm)]
struct OrganizationIdData {
    #[field(name = "organizationId")]
    org_id: OrganizationId,
}

// Use the OrgIdGuard here, to ensure there an organization id present.
// If there is no organization id present, it should be forwarded to purge_personal_vault.
// This guard needs to be the first argument, else OwnerHeaders will be triggered which will logout the user.
#[post("/ciphers/purge?<organization..>", data = "<data>")]
async fn purge_org_vault(
    _org_id_guard: OrgIdGuard,
    organization: OrganizationIdData,
    data: Json<PasswordOrOtpData>,
    grant: StepUpGrant,
    headers: OwnerHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    if organization.org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }

    let data: PasswordOrOtpData = data.into_inner();
    let user = headers.user;

    // Hosted takes a KyIdentity factor step-up for this organization instead of the master
    // password or emailed code.
    if CONFIG.is_multi_tenant() {
        step_up::require(
            format!("vault.purge-org:{}", organization.org_id),
            &grant,
            &user.uuid,
            &headers.device.uuid,
            &conn,
        )
        .await?;
    } else {
        data.validate(&user, true, &conn).await?;
    }

    match Membership::find_confirmed_by_user_and_org(&user.uuid, &organization.org_id, &conn).await {
        Some(member) if member.atype == MembershipType::Owner => {
            Cipher::delete_all_by_organization(&organization.org_id, &conn).await?;
            nt.send_user_update(UpdateType::SyncVault, &user, headers.device.push_uuid.as_ref(), &conn).await;

            log_event(
                EventType::OrganizationPurgedVault,
                &organization.org_id,
                &organization.org_id,
                &user.uuid,
                headers.device.atype,
                &headers.ip.ip,
                &conn,
            )
            .await;

            Ok(())
        }
        _ => err!("You don't have permission to purge the organization vault"),
    }
}

#[post("/ciphers/purge", data = "<data>")]
async fn purge_personal_vault(
    data: Json<PasswordOrOtpData>,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let data: PasswordOrOtpData = data.into_inner();
    // Hosted takes a KyIdentity factor step-up instead of the master password or emailed code.
    if CONFIG.is_multi_tenant() {
        step_up::require("vault.purge".to_owned(), &grant, &headers.user.uuid, &headers.device.uuid, &conn).await?;
    } else {
        data.validate(&headers.user, true, &conn).await?;
    }
    let mut user = headers.user;

    for cipher in Cipher::find_owned_by_user(&user.uuid, &conn).await {
        cipher.delete(&conn).await?;
    }

    for f in Folder::find_by_user(&user.uuid, &conn).await {
        f.delete(&conn).await?;
    }

    user.update_revision(&conn).await?;
    nt.send_user_update(UpdateType::SyncVault, &user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(())
}

#[put("/ciphers/<cipher_id>/archive")]
async fn archive_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    archive_cipher(&cipher_id, &headers, false, &conn, &nt).await
}

#[put("/ciphers/archive", data = "<data>")]
async fn archive_cipher_selected(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    archive_multiple_ciphers(data, &headers, &conn, &nt).await
}

#[put("/ciphers/<cipher_id>/unarchive")]
async fn unarchive_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    unarchive_cipher(&cipher_id, &headers, false, &conn, &nt).await
}

#[put("/ciphers/unarchive", data = "<data>")]
async fn unarchive_cipher_selected(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    unarchive_multiple_ciphers(data, &headers, &conn, &nt).await
}

#[derive(PartialEq)]
pub enum CipherDeleteOptions {
    SoftSingle,
    SoftMulti,
    HardSingle,
    HardMulti,
}

async fn delete_cipher_by_uuid(
    cipher_id: &CipherId,
    headers: &Headers,
    conn: &DbConn,
    delete_options: &CipherDeleteOptions,
    nt: &Notify<'_>,
) -> EmptyResult {
    let Some(mut cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_write_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Cipher can't be deleted by user")
    }

    if *delete_options == CipherDeleteOptions::SoftSingle || *delete_options == CipherDeleteOptions::SoftMulti {
        cipher.deleted_at = Some(Utc::now().naive_utc());
        cipher.save(conn).await?;
        if *delete_options == CipherDeleteOptions::SoftSingle {
            nt.send_cipher_update(
                UpdateType::SyncCipherUpdate,
                &cipher,
                &cipher.update_users_revision(conn).await,
                &headers.device,
                None,
                conn,
            )
            .await;
        }
    } else {
        cipher.delete(conn).await?;
        if *delete_options == CipherDeleteOptions::HardSingle {
            nt.send_cipher_update(
                UpdateType::SyncLoginDelete,
                &cipher,
                &cipher.update_users_revision(conn).await,
                &headers.device,
                None,
                conn,
            )
            .await;
        }
    }

    if let Some(org_id) = cipher.organization_uuid {
        let event_type = if *delete_options == CipherDeleteOptions::SoftSingle
            || *delete_options == CipherDeleteOptions::SoftMulti
        {
            EventType::CipherSoftDeleted
        } else {
            EventType::CipherDeleted
        };

        log_event(event_type, &cipher.uuid, &org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, conn)
            .await;
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CipherIdsData {
    ids: HashSet<CipherId>,
}

async fn delete_multiple_ciphers(
    data: Json<CipherIdsData>,
    grant: StepUpGrant,
    headers: Headers,
    conn: DbConn,
    delete_options: CipherDeleteOptions,
    nt: Notify<'_>,
) -> EmptyResult {
    let data = data.into_inner();
    if matches!(delete_options, CipherDeleteOptions::HardMulti) {
        let action = step_up::bulk_delete_action(data.ids.iter().map(|id| id.as_str()));
        step_up::require(action, &grant, &headers.user.uuid, &headers.device.uuid, &conn).await?;
    }

    for cipher_id in data.ids {
        if let error @ Err(_) = delete_cipher_by_uuid(&cipher_id, &headers, &conn, &delete_options, &nt).await {
            return error;
        }
    }

    // Multi delete actions do not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(())
}

async fn restore_cipher_by_uuid(
    cipher_id: &CipherId,
    headers: &Headers,
    multi_restore: bool,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let Some(mut cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_write_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Cipher can't be restored by user")
    }

    cipher.deleted_at = None;
    cipher.save(conn).await?;

    if !multi_restore {
        nt.send_cipher_update(
            UpdateType::SyncCipherUpdate,
            &cipher,
            &cipher.update_users_revision(conn).await,
            &headers.device,
            None,
            conn,
        )
        .await;
    }

    if let Some(org_id) = &cipher.organization_uuid {
        log_event(
            EventType::CipherRestored,
            &cipher.uuid.clone(),
            org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

async fn restore_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let data = data.into_inner();

    let mut ciphers: Vec<Value> = Vec::new();
    for cipher_id in data.ids {
        match restore_cipher_by_uuid(&cipher_id, headers, true, conn, nt).await {
            Ok(json) => ciphers.push(json.into_inner()),
            err => return err,
        }
    }

    // Multi move actions do not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), conn).await;

    Ok(Json(json!({
      "data": ciphers,
      "object": "list",
      "continuationToken": null
    })))
}

async fn delete_cipher_attachment_by_id(
    cipher_id: &CipherId,
    attachment_id: &AttachmentId,
    grant: Option<&StepUpGrant>,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let Some(attachment) = Attachment::find_by_id(attachment_id, conn).await else {
        err!("Attachment doesn't exist")
    };

    if &attachment.cipher_uuid != cipher_id {
        err!("Attachment from other cipher")
    }

    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if CONFIG.is_multi_tenant() {
        crate::tenancy::ensure_same_tenant(
            headers.user.tenant_id.as_deref(),
            cipher.tenant_id.as_deref(),
            "delete_attachment_cipher",
        )?;
        crate::tenancy::ensure_same_tenant(
            headers.user.tenant_id.as_deref(),
            attachment.tenant_id.as_deref(),
            "delete_attachment_att",
        )?;
    }

    if !cipher.is_write_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Cipher cannot be deleted by user")
    }

    let mut deleted = false;
    if let Some(grant) = grant
        && CONFIG.is_multi_tenant()
    {
        // An attachment whose upload never started holds nothing, so clients may roll it back
        // without a grant. Probe storage first to avoid locking the tenant on normal deletes, then
        // decide and delete atomically under the upload lock so an in-flight upload cannot be raced.
        if !grant.is_present() && !attachment_has_content(&attachment, conn).await {
            match crate::tenancy::delete_unuploaded_attachment(&headers.user, &attachment, conn).await? {
                UnuploadedDelete::Deleted => deleted = true,
                UnuploadedDelete::NotFound => err!("Attachment doesn't exist"),
                UnuploadedDelete::RequiresStepUp => {}
            }
        }
        if !deleted {
            step_up::require(
                format!("attachment.delete:{cipher_id}:{attachment_id}"),
                grant,
                &headers.user.uuid,
                &headers.device.uuid,
                conn,
            )
            .await?;
        }
    }

    if !deleted {
        // Delete attachment
        attachment.delete(conn).await?;
    }
    nt.send_cipher_update(
        UpdateType::SyncCipherUpdate,
        &cipher,
        &cipher.update_users_revision(conn).await,
        &headers.device,
        None,
        conn,
    )
    .await;

    if let Some(ref org_id) = cipher.organization_uuid {
        log_event(
            EventType::CipherAttachmentDeleted,
            &cipher.uuid,
            org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }
    let cipher_json = cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?;
    Ok(Json(json!({"cipher":cipher_json})))
}

async fn archive_cipher(
    cipher_id: &CipherId,
    headers: &Headers,
    multi_archive: bool,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Cipher is not accessible for the current user")
    }

    cipher.set_archived_at(Utc::now().naive_utc(), &headers.user.uuid, conn).await?;

    if !multi_archive {
        nt.send_cipher_update(
            UpdateType::SyncCipherUpdate,
            &cipher,
            &cipher.update_users_revision(conn).await,
            &headers.device,
            None,
            conn,
        )
        .await;
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

async fn unarchive_cipher(
    cipher_id: &CipherId,
    headers: &Headers,
    multi_unarchive: bool,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, conn).await {
        err!("Cipher is not accessible for the current user")
    }

    cipher.unarchive(&headers.user.uuid, conn).await?;

    if !multi_unarchive {
        nt.send_cipher_update(
            UpdateType::SyncCipherUpdate,
            &cipher,
            &cipher.update_users_revision(conn).await,
            &headers.device,
            None,
            conn,
        )
        .await;
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

async fn archive_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let data = data.into_inner();

    let mut ciphers: Vec<Value> = Vec::new();
    for cipher_id in data.ids {
        match archive_cipher(&cipher_id, headers, true, conn, nt).await {
            Ok(json) => ciphers.push(json.into_inner()),
            err => return err,
        }
    }

    // Multi archive does not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), conn).await;

    Ok(Json(json!({
      "data": ciphers,
      "object": "list",
      "continuationToken": null
    })))
}

async fn unarchive_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let data = data.into_inner();

    let mut ciphers: Vec<Value> = Vec::new();
    for cipher_id in data.ids {
        match unarchive_cipher(&cipher_id, headers, true, conn, nt).await {
            Ok(json) => ciphers.push(json.into_inner()),
            err => return err,
        }
    }

    // Multi unarchive does not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), conn).await;

    Ok(Json(json!({
      "data": ciphers,
      "object": "list",
      "continuationToken": null
    })))
}

/// This will hold all the necessary data to improve a full sync of all the ciphers
/// It can be used during the `Cipher::to_json()` call.
/// It will prevent the so called N+1 SQL issue by running just a few queries which will hold all the data needed.
/// This will not improve the speed of a single cipher.to_json() call that much, so better not to use it for those calls.
pub struct CipherSyncData {
    pub cipher_attachments: HashMap<CipherId, Vec<Attachment>>,
    pub cipher_folders: HashMap<CipherId, FolderId>,
    pub cipher_favorites: HashSet<CipherId>,
    pub cipher_collections: HashMap<CipherId, Vec<CollectionId>>,
    pub cipher_archives: HashMap<CipherId, NaiveDateTime>,
    pub members: HashMap<OrganizationId, Membership>,
    pub user_collections: HashMap<CollectionId, CollectionUser>,
    pub user_collections_groups: HashMap<CollectionId, CollectionGroup>,
    pub user_group_full_access_for_organizations: HashSet<OrganizationId>,
}

#[derive(Eq, PartialEq)]
pub enum CipherSyncType {
    User,
    Organization,
}

impl CipherSyncData {
    pub async fn new(user_id: &UserId, sync_type: CipherSyncType, conn: &DbConn) -> Self {
        let cipher_folders: HashMap<CipherId, FolderId>;
        let cipher_favorites: HashSet<CipherId>;
        let cipher_archives: HashMap<CipherId, NaiveDateTime>;
        match sync_type {
            // User Sync supports Folders, Favorites, and Archives
            CipherSyncType::User => {
                // Generate a HashMap with the Cipher UUID as key and the Folder UUID as value
                cipher_folders = FolderCipher::find_by_user(user_id, conn).await.into_iter().collect();

                // Generate a HashSet of all the Cipher UUID's which are marked as favorite
                cipher_favorites = Favorite::get_all_cipher_uuid_by_user(user_id, conn).await.into_iter().collect();

                // Generate a HashMap with the Cipher UUID as key and the archived date time as value
                cipher_archives = Archive::find_by_user(user_id, conn).await.into_iter().collect();
            }
            // Organization Sync does not support Folders, Favorites, or Archives.
            // If these are set, it will cause issues in the web-vault.
            CipherSyncType::Organization => {
                cipher_folders = HashMap::new();
                cipher_favorites = HashSet::new();
                cipher_archives = HashMap::new();
            }
        }

        // Generate a HashMap with the Organization UUID as key and the Membership record
        let members: HashMap<OrganizationId, Membership> = Membership::find_confirmed_by_user(user_id, conn)
            .await
            .into_iter()
            .map(|m| (m.org_uuid.clone(), m))
            .collect();

        // Generate a list of Cipher UUID's containing a Vec with one or more Attachment records
        let orgs: Vec<OrganizationId> = members.keys().cloned().collect();
        let attachments = Attachment::find_all_by_user_and_orgs(user_id, &orgs, conn).await;
        let mut cipher_attachments: HashMap<CipherId, Vec<Attachment>> = HashMap::with_capacity(attachments.len());
        for attachment in attachments {
            cipher_attachments.entry(attachment.cipher_uuid.clone()).or_default().push(attachment);
        }

        // Generate a HashMap with the Cipher UUID as key and one or more Collection UUID's
        let user_cipher_collections = Cipher::get_collections_with_cipher_by_user(user_id.clone(), conn).await;
        let mut cipher_collections: HashMap<CipherId, Vec<CollectionId>> =
            HashMap::with_capacity(user_cipher_collections.len());
        for (cipher, collection) in user_cipher_collections {
            cipher_collections.entry(cipher).or_default().push(collection);
        }

        // Generate a HashMap with the User_Collections UUID as key and the CollectionUser record
        let user_collections: HashMap<CollectionId, CollectionUser> = CollectionUser::find_by_user(user_id, conn)
            .await
            .into_iter()
            .map(|uc| (uc.collection_uuid.clone(), uc))
            .collect();

        // Generate a HashMap with the collections_uuid as key and the CollectionGroup record
        let user_collections_groups: HashMap<CollectionId, CollectionGroup> = if CONFIG.org_groups_enabled() {
            CollectionGroup::find_by_user(user_id, conn).await.into_iter().fold(
                HashMap::new(),
                |mut combined_permissions, cg| {
                    combined_permissions
                        .entry(cg.collections_uuid.clone())
                        .and_modify(|existing| {
                            // Combine permissions: take the most permissive settings.
                            existing.read_only &= cg.read_only; // false if ANY group allows write
                            existing.hide_passwords &= cg.hide_passwords; // false if ANY group allows password view
                            existing.manage |= cg.manage; // true if ANY group allows manage
                        })
                        .or_insert(cg);
                    combined_permissions
                },
            )
        } else {
            HashMap::new()
        };

        // Get all organizations that the given user has full access to via group assignment
        let user_group_full_access_for_organizations: HashSet<OrganizationId> = if CONFIG.org_groups_enabled() {
            Group::get_orgs_by_user_with_full_access(user_id, conn).await.into_iter().collect()
        } else {
            HashSet::new()
        };

        Self {
            cipher_attachments,
            cipher_folders,
            cipher_favorites,
            cipher_collections,
            cipher_archives,
            members,
            user_collections,
            user_collections_groups,
            user_group_full_access_for_organizations,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_attachment(key: Option<&str>) -> Attachment {
        Attachment::new(
            AttachmentId("att-1".to_owned()),
            CipherId::from("cipher-1".to_owned()),
            "2.enc-name".to_owned(),
            64,
            key.map(str::to_owned),
        )
    }

    #[test]
    fn hosted_attachment_update_refuses_changes_outside_rotation() {
        let saved = sample_attachment(Some("2.enc-key"));
        let identical = Attachments2Data {
            file_name: "2.enc-name".to_owned(),
            key: "2.enc-key".to_owned(),
        };
        assert!(
            !check_hosted_attachment_update(&saved, &identical, AttachmentUpdates::RejectChanges).unwrap(),
            "unchanged attachment metadata must be accepted as a no-op",
        );

        let new_key = Attachments2Data {
            file_name: "2.enc-name".to_owned(),
            key: "2.other-key".to_owned(),
        };
        assert!(
            check_hosted_attachment_update(&saved, &new_key, AttachmentUpdates::RejectChanges).is_err(),
            "normal cipher update must refuse changing an attachment key",
        );

        let new_name = Attachments2Data {
            file_name: "2.other-name".to_owned(),
            key: "2.enc-key".to_owned(),
        };
        assert!(
            check_hosted_attachment_update(&saved, &new_name, AttachmentUpdates::RejectChanges).is_err(),
            "normal cipher update must refuse changing an attachment file name",
        );

        let legacy = sample_attachment(None);
        assert!(
            check_hosted_attachment_update(&legacy, &identical, AttachmentUpdates::RejectChanges).is_err(),
            "normal cipher update must refuse overwriting a missing attachment key",
        );

        assert!(
            check_hosted_attachment_update(&saved, &new_key, AttachmentUpdates::AllowRotation).unwrap(),
            "authenticated key rotation may update attachment keys and names",
        );
    }

    #[test]
    fn hosted_item_key_update_refuses_changes_with_attachments_outside_rotation_or_rewrap() {
        let key = Some("2.item-key");
        let other = Some("2.other-item-key");

        assert!(
            check_hosted_item_key_update(key, key, true, AttachmentUpdates::RejectChanges).is_ok(),
            "unchanged item key must be accepted on normal updates",
        );
        assert!(
            check_hosted_item_key_update(key, other, true, AttachmentUpdates::RejectChanges).is_err(),
            "normal update must refuse changing the item key while attachments exist",
        );
        assert!(
            check_hosted_item_key_update(key, None, true, AttachmentUpdates::RejectChanges).is_err(),
            "normal update must refuse removing the item key while attachments exist",
        );
        assert!(
            check_hosted_item_key_update(None, key, true, AttachmentUpdates::RejectChanges).is_err(),
            "normal update must refuse adding an item key while attachments exist",
        );
        assert!(
            check_hosted_item_key_update(None, None, true, AttachmentUpdates::RejectChanges).is_ok(),
            "unchanged null item key must be accepted on normal updates",
        );
        assert!(
            check_hosted_item_key_update(key, other, false, AttachmentUpdates::RejectChanges).is_ok(),
            "items without attachments may change item key on normal updates",
        );
        assert!(
            check_hosted_item_key_update(key, None, false, AttachmentUpdates::RejectChanges).is_ok(),
            "items without attachments may remove item key on normal updates",
        );
        assert!(
            check_hosted_item_key_update(key, other, true, AttachmentUpdates::AllowRotation).is_ok(),
            "authenticated key rotation may change item key with attachments",
        );
        assert!(
            check_hosted_item_key_update(key, other, true, AttachmentUpdates::AllowOwnershipRewrap).is_ok(),
            "personal-to-organization ownership rewrap may change item key with attachments",
        );
    }
}
