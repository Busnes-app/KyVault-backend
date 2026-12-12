//! Multi-tenant status, storage grant/quota visibility (P3), and strict zero-knowledge
//! user-owned Personal Recovery Kit endpoints (P2).
//!
//! All recovery blobs stored here are opaque client-encrypted ciphertexts; the server never
//! sees plaintext recovery keys or user keys, and there is no server-held or admin escrow.

use rocket::{
    Route,
    serde::json::{Json, Value},
};

use crate::{
    CONFIG,
    api::{
        EmptyResult, JsonResult, Notify,
        core::{CipherSyncData, CipherSyncType, log_user_event},
    },
    auth::{ExportHeaders, Headers},
    crypto::ct_eq,
    db::{
        DbConn,
        models::{
            Attachment, AttachmentId, Cipher, CipherId, EventType, Folder, Tenant, TenantRecoveryBundle, User,
            UserPatch,
        },
    },
};

const MAX_WRAPPED_KEY_LEN: usize = 65_536; // 64 KiB upper bound per wrapped blob
const MAX_KDF_PARAMS_LEN: usize = 4_096;
const MAX_HINT_LEN: usize = 256;

pub fn routes() -> Vec<Route> {
    routes![
        get_tenancy_status,
        put_personal_recovery,
        get_personal_recovery,
        delete_personal_recovery,
        reset_with_personal_recovery,
        get_restricted_export,
        get_restricted_export_attachment,
    ]
}

fn effective_tenant_id(user: &User) -> Result<String, crate::Error> {
    if CONFIG.is_multi_tenant() {
        Ok(crate::tenancy::require_user_tenant(user)?.to_owned())
    } else {
        Ok(user.tenant_id.clone().unwrap_or_else(|| "default".to_owned()))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersonalRecoveryPayload {
    #[serde(default = "default_version")]
    version: i32,
    kdf_params: Value,
    wrapped_user_key: String,
    wrapped_private_key: Option<String>,
    recovery_key_hint: Option<String>,
    /// Base64 of 32 bytes the client derives from the kit secret (HKDF info
    /// `KyVault personal recovery auth v1`). Only its hash is stored.
    recovery_auth: Option<String>,
    /// The current master password hash, always required: a session alone must not replace the
    /// kit or enrol a credential that can reset the master password.
    master_password_hash: Option<String>,
}

/// SHA-256 (hex) of a recovery proof, or `None` when it is not 32 bytes of base64.
fn recovery_auth_hash(proof: &str) -> Option<String> {
    let raw = data_encoding::BASE64.decode(proof.trim().as_bytes()).ok().filter(|b| b.len() == 32)?;
    Some(crate::crypto::sha256_hex(&raw))
}

const fn default_version() -> i32 {
    1
}

fn validate_recovery_blobs(
    version: i32,
    kdf_params_json: &str,
    wrapped_user_key: &str,
    wrapped_private_key: Option<&str>,
    hint: Option<&str>,
) -> EmptyResult {
    if !(1..=100).contains(&version) {
        err_code!("Invalid recovery bundle version", 400);
    }
    if kdf_params_json.len() > MAX_KDF_PARAMS_LEN {
        err_code!("Recovery KDF parameters exceed maximum size", 400);
    }
    if wrapped_user_key.trim().is_empty() || wrapped_user_key.len() > MAX_WRAPPED_KEY_LEN {
        err_code!("Invalid wrappedUserKey payload", 400);
    }
    if let Some(pk) = wrapped_private_key
        && pk.len() > MAX_WRAPPED_KEY_LEN
    {
        err_code!("wrappedPrivateKey exceeds maximum size", 400);
    }
    if let Some(h) = hint
        && h.len() > MAX_HINT_LEN
    {
        err_code!("recoveryKeyHint exceeds maximum size", 400);
    }
    Ok(())
}

fn bundle_to_json(bundle: &TenantRecoveryBundle) -> Value {
    let kdf_params: Value = serde_json::from_str(&bundle.kdf_params_json).unwrap_or(json!({}));
    json!({
        "id": bundle.uuid,
        "tenantId": bundle.tenant_id,
        "userId": bundle.user_uuid,
        "bundleType": bundle.bundle_type,
        "version": bundle.version,
        "kdfParams": kdf_params,
        "wrappedUserKey": bundle.wrapped_user_key,
        "wrappedPrivateKey": bundle.wrapped_private_key,
        "recoveryKeyHint": bundle.recovery_key_hint,
        "canResetPassword": bundle.recovery_auth_hash.is_some(),
        "createdAt": bundle.created_at.and_utc().to_rfc3339(),
        "updatedAt": bundle.updated_at.and_utc().to_rfc3339(),
    })
}

/// Returns tenant isolation status, reserved storage grant state, cipher quota consumption,
/// and personal recovery kit presence.
#[get("/tenancy/status")]
async fn get_tenancy_status(headers: Headers, conn: DbConn) -> JsonResult {
    let tid = effective_tenant_id(&headers.user)?;
    let tenant = Tenant::find_by_id(&tid, &conn).await;

    let (storage_used, cipher_count) = if CONFIG.is_multi_tenant() {
        (Tenant::committed_storage_bytes(&tid, &conn).await, Tenant::cipher_count(&tid, &conn).await)
    } else {
        (0, 0)
    };

    let has_personal_kit =
        TenantRecoveryBundle::find_active_personal_kit(&tid, &headers.user.uuid, &conn).await.is_some();

    Ok(Json(json!({
        "multiTenant": CONFIG.is_multi_tenant(),
        "tenantId": tid,
        "homeRegion": tenant.as_ref().map_or("", |t| t.home_region.as_str()),
        "cells": CONFIG.served_cells(),
        "status": tenant.as_ref().map_or("active", |t| t.status.as_str()),
        "appEnabled": tenant.as_ref().is_none_or(|t| t.app_enabled),
        "storagePoolBytes": tenant.as_ref().map(|t| t.storage_pool_bytes),
        "storageCeilingBytes": tenant.as_ref().map(|t| t.storage_ceiling_bytes),
        "storageReservedBytes": tenant.as_ref().map(|t| t.storage_reserved_bytes),
        "storageGrantExpiresAt": tenant
            .as_ref()
            .and_then(|t| t.storage_grant_expires_at)
            .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
            .map(|d| d.to_rfc3339()),
        "storageOrgUsedBytes": tenant.as_ref().map(|t| t.storage_org_used_bytes),
        "storageUsedBytes": storage_used,
        "storageOverSince": tenant
            .as_ref()
            .and_then(|t| t.storage_over_since)
            .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
            .map(|d| d.to_rfc3339()),
        "cipherCount": cipher_count,
        // The limit creation and restore enforce: the tenant's override, else the deployment default.
        "maxCiphersPerTenant": tenant
            .as_ref()
            .and_then(Tenant::max_ciphers_quota)
            .unwrap_or_else(|| CONFIG.tenancy_max_ciphers_per_tenant()),
        "maxImportCiphers": CONFIG.tenancy_max_import_ciphers(),
        "maxImportFolders": CONFIG.tenancy_max_import_folders(),
        "allowSends": CONFIG.is_sends_allowed(),
        "allowEmergencyAccess": CONFIG.is_emergency_access_allowed(),
        "recovery": {
            "hasPersonalRecoveryKit": has_personal_kit,
        }
    })))
}

/// Uploads or rotates the authenticated user's client-encrypted Personal Recovery Kit bundle.
#[put("/tenancy/recovery/personal", data = "<data>")]
async fn put_personal_recovery(data: Json<PersonalRecoveryPayload>, headers: Headers, conn: DbConn) -> JsonResult {
    let tid = effective_tenant_id(&headers.user)?;
    let data = data.into_inner();
    let kdf_params_json = serde_json::to_string(&data.kdf_params)?;

    validate_recovery_blobs(
        data.version,
        &kdf_params_json,
        &data.wrapped_user_key,
        data.wrapped_private_key.as_deref(),
        data.recovery_key_hint.as_deref(),
    )?;

    // A session alone must not replace the kit, or install one that can reset the password.
    if !data.master_password_hash.as_deref().is_some_and(|h| headers.user.check_valid_password(h)) {
        err_code!("Confirm your master password to save a recovery kit", 403);
    }
    let auth_hash = match data.recovery_auth.as_deref().map(recovery_auth_hash) {
        None => None,
        Some(Some(hash)) => Some(hash),
        Some(None) => err_code!("recoveryAuth must be 32 bytes of base64", 400),
    };

    let mut bundle = TenantRecoveryBundle::new_personal_kit(
        tid.clone(),
        headers.user.uuid.clone(),
        data.version,
        kdf_params_json,
        data.wrapped_user_key,
        data.wrapped_private_key,
        data.recovery_key_hint,
    );
    bundle.recovery_auth_hash = auth_hash;
    if CONFIG.is_multi_tenant() {
        bundle
            .upsert_personal_kit_enforcing_grant(&CONFIG.served_cells(), CONFIG.tenancy_authority_max_age_secs(), &conn)
            .await?;
    } else {
        bundle.upsert_personal_kit(&conn).await?;
    }

    info!("AUDIT: User {} updated personal_kit recovery bundle {} (tenant {})", headers.user.uuid, bundle.uuid, tid);

    Ok(Json(bundle_to_json(&bundle)))
}

/// Retrieves the authenticated user's active Personal Recovery Kit bundle.
#[get("/tenancy/recovery/personal")]
async fn get_personal_recovery(headers: Headers, conn: DbConn) -> JsonResult {
    let tid = effective_tenant_id(&headers.user)?;
    let Some(bundle) = TenantRecoveryBundle::find_active_personal_kit(&tid, &headers.user.uuid, &conn).await else {
        err_code!("Personal recovery kit not found", 404);
    };
    Ok(Json(bundle_to_json(&bundle)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MasterPasswordProof {
    master_password_hash: String,
}

/// Revokes the authenticated user's Personal Recovery Kit bundle, given the master password.
#[delete("/tenancy/recovery/personal", data = "<data>")]
async fn delete_personal_recovery(data: Json<MasterPasswordProof>, headers: Headers, conn: DbConn) -> EmptyResult {
    let tid = effective_tenant_id(&headers.user)?;
    if !headers.user.check_valid_password(&data.master_password_hash) {
        err_code!("Confirm your master password to revoke the recovery kit", 403);
    }
    TenantRecoveryBundle::revoke_personal_kit(&tid, &headers.user.uuid, &conn).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersonalRecoveryReset {
    recovery_auth: String,
    new_master_password_hash: String,
    /// The unchanged user key, wrapped with the new master key.
    key: String,
}

/// Sets a new master password for a signed-in user who proves they hold their Personal Recovery
/// Kit. The user key is unchanged, so the kit keeps working. `set_password` rotates every device's
/// refresh token, this one's too.
#[post("/tenancy/recovery/personal/reset", data = "<data>")]
async fn reset_with_personal_recovery(
    data: Json<PersonalRecoveryReset>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let data = data.into_inner();
    let tid = effective_tenant_id(&headers.user)?;
    let Some(bundle) = TenantRecoveryBundle::find_active_personal_kit(&tid, &headers.user.uuid, &conn).await else {
        err_code!("Personal recovery kit not found", 404);
    };
    let Some(stored) = bundle.recovery_auth_hash.as_deref() else {
        err_code!("This recovery kit cannot reset the master password: save a new kit", 409);
    };
    if !recovery_auth_hash(&data.recovery_auth).is_some_and(|h| ct_eq(h, stored)) {
        err_code!("The recovery kit does not match", 403);
    }
    if data.new_master_password_hash.trim().is_empty() || data.key.trim().is_empty() {
        err_code!("A new master password hash and key are required", 400);
    }

    let mut user = headers.user;
    let expected_stamp = user.security_stamp.clone();
    user.password_hint = None; // the hint was for the forgotten password
    user.set_password(&data.new_master_password_hash, Some(data.key), true, None, &conn).await?;
    user.update_active(
        &expected_stamp,
        UserPatch {
            password_hint: Some(None),
            password_hash: Some(user.password_hash.clone()),
            akey: Some(user.akey.clone()),
            security_stamp: Some(user.security_stamp.clone()),
            stamp_exception: Some(user.stamp_exception.clone()),
            ..Default::default()
        },
        &conn,
    )
    .await?;
    log_user_event(EventType::UserChangedPassword, &user.uuid, headers.device.atype, &headers.ip.ip, &conn).await;
    nt.send_logout(&user, Some(&headers.device), &conn).await;

    info!("AUDIT: User {} reset the master password with personal_kit {} (tenant {})", user.uuid, bundle.uuid, tid);
    Ok(())
}

/// The restricted account export (KyIdentity `export_only` claim, org `deletion_scheduled`).
/// Only the caller's own personal items (trashed ones included) and folders, as stored ciphertext with the key material
/// the user unlocks with their master password. No organisation data, and nothing in plaintext:
/// the server holds none, so neither staff nor an organisation admin can export a vault.
#[get("/tenancy/export")]
async fn get_restricted_export(headers: ExportHeaders, conn: DbConn) -> JsonResult {
    let Headers {
        host,
        user,
        ..
    } = headers.0;
    let sync_data = CipherSyncData::new(&user.uuid, CipherSyncType::User, &conn).await;
    let mut ciphers = Vec::new();
    // Trashed items too, with their `deletedDate`: the purge after this export is final (DB-M4).
    for c in Cipher::find_owned_by_user(&user.uuid, &conn).await {
        ciphers.push(c.to_json(&host, &user.uuid, Some(&sync_data), CipherSyncType::User, &conn).await?);
    }
    let folders: Vec<Value> = Folder::find_by_user(&user.uuid, &conn).await.iter().map(Folder::to_json).collect();
    let keyring = user.keyring_wrap(&conn).await;

    info!("AUDIT: User {} downloaded the restricted export (tenant {:?})", user.uuid, user.tenant_id);

    Ok(Json(json!({
        "object": "kyvaultRestrictedExport",
        "userId": user.uuid,
        "email": user.email,
        "kdf": {
            "kdfType": user.client_kdf_type,
            "iterations": user.client_kdf_iter,
            "memory": user.client_kdf_memory,
            "parallelism": user.client_kdf_parallelism,
        },
        "key": user.akey,
        "keyringUserKey": keyring.as_ref().map(|k| &k.0),
        "keyringKeyVersion": keyring.as_ref().map(|k| k.1),
        "privateKey": user.private_key,
        "folders": folders,
        "ciphers": ciphers,
    })))
}

/// A fresh download link for an attachment of one of the caller's own personal items, so the
/// restricted export can save attachment bodies (M5). The ordinary route refuses export sessions.
#[get("/tenancy/export/attachments/<cipher_id>/<attachment_id>")]
async fn get_restricted_export_attachment(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: ExportHeaders,
    conn: DbConn,
) -> JsonResult {
    let Headers {
        host,
        user,
        ..
    } = headers.0;
    let owned = Cipher::find_by_uuid(&cipher_id, &conn)
        .await
        .is_some_and(|c| c.user_uuid.as_ref() == Some(&user.uuid) && c.organization_uuid.is_none());
    match Attachment::find_by_id(&attachment_id, &conn).await {
        Some(a) if owned && a.cipher_uuid == cipher_id => Ok(Json(a.to_json(&host, &conn).await?)),
        _ => err_code!("Attachment not found", 404),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_proof_is_32_bytes_of_base64() {
        let proof = data_encoding::BASE64.encode(&[7u8; 32]);
        assert_eq!(recovery_auth_hash(&proof), Some(crate::crypto::sha256_hex(&[7u8; 32])));
        assert_ne!(recovery_auth_hash(&proof), recovery_auth_hash(&data_encoding::BASE64.encode(&[8u8; 32])));
        for bad in [
            data_encoding::BASE64.encode(&[7u8; 31]),
            data_encoding::BASE64.encode(&[7u8; 33]),
            "!".into(),
            String::new(),
        ] {
            assert_eq!(recovery_auth_hash(&bad), None, "{bad:?}");
        }
    }
}
