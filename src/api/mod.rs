mod admin;
pub mod core;
mod icons;
mod identity;
mod internal_tenancy;
mod notifications;
mod push;
mod web;

use rocket::serde::json::Json;
use serde_json::Value;

pub use crate::api::{
    admin::catchers as admin_catchers,
    admin::routes as admin_routes,
    core::catchers as core_catchers,
    core::purge_auth_requests,
    core::purge_sends,
    core::purge_trashed_ciphers,
    core::routes as core_routes,
    core::two_factor::send_incomplete_2fa_notifications,
    core::{emergency_notification_reminder_job, emergency_request_timeout_job},
    core::{event_cleanup_job, events_routes as core_events_routes},
    icons::routes as icons_routes,
    identity::routes as identity_routes,
    internal_tenancy::routes as internal_tenancy_routes,
    notifications::routes as notifications_routes,
    notifications::{AnonymousNotify, Notify, UpdateType, WS_ANONYMOUS_SUBSCRIPTIONS, WS_USERS},
    push::{
        push_cipher_update, push_folder_update, push_logout, push_logout_to_relay, push_send_update, push_user_update,
        register_push_device, unregister_push_device,
    },
    web::catchers as web_catchers,
    web::routes as web_routes,
    web::{STATIC_FILES, invalidate_css_cache},
};
use crate::{
    CONFIG,
    db::{
        DbConn,
        models::{OrgPolicy, OrgPolicyType, User},
    },
};

/// Multi-tenant mode mounts only the `/api` and `/identity` routes listed in
/// `multi_tenant_routes.txt`: no organisations, sharing or email change on hosted, and
/// routes added by upstream merges stay off until someone reviews and lists them.
const MULTI_TENANT_ROUTES: &str = include_str!("multi_tenant_routes.txt");

fn route_key(prefix: &str, route: &rocket::Route) -> String {
    format!("{} {prefix}{}", route.method, route.uri.path())
}

pub fn multi_tenant_routes(prefix: &str, routes: Vec<rocket::Route>) -> Vec<rocket::Route> {
    routes.into_iter().filter(|r| MULTI_TENANT_ROUTES.lines().any(|l| l == route_key(prefix, r))).collect()
}

// Type aliases for API methods results
pub type ApiResult<T> = Result<T, crate::error::Error>;
pub type JsonResult = ApiResult<Json<Value>>;
pub type EmptyResult = ApiResult<()>;

// Common structs representing JSON data received
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordOrOtpData {
    #[serde(alias = "MasterPasswordHash")]
    master_password_hash: Option<String>,
    otp: Option<String>,
}

impl PasswordOrOtpData {
    /// Tokens used via this struct can be used multiple times during the process
    /// First for the validation to continue, after that to enable or validate the following actions
    /// This is different per caller, so it can be adjusted to delete the token or not
    pub async fn validate(&self, user: &User, delete_if_valid: bool, conn: &DbConn) -> EmptyResult {
        use crate::api::core::two_factor::protected_actions::validate_protected_action_otp;

        match (self.master_password_hash.as_deref(), self.otp.as_deref()) {
            (Some(pw_hash), None) => {
                if !user.check_valid_password(pw_hash) {
                    err!("Invalid password");
                }
            }
            (None, Some(otp)) => {
                validate_protected_action_otp(otp, &user.uuid, delete_if_valid, conn).await?;
            }
            _ => err!("No validation provided"),
        }
        Ok(())
    }
}

#[expect(clippy::struct_excessive_bools, reason = "Bitwarden clients expect the data in this specific format")]
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MasterPasswordPolicy {
    min_complexity: Option<u8>,
    min_length: Option<u32>,
    require_lower: bool,
    require_upper: bool,
    require_numbers: bool,
    require_special: bool,
    enforce_on_login: bool,
}

// Fetch all valid Master Password Policies and merge them into one with all trues and largest numbers as one policy
async fn master_password_policy(user: &User, conn: &DbConn) -> Value {
    let master_password_policies: Vec<MasterPasswordPolicy> =
        OrgPolicy::find_accepted_and_confirmed_by_user_and_active_policy(
            &user.uuid,
            OrgPolicyType::MasterPassword,
            conn,
        )
        .await
        .into_iter()
        .filter_map(|p| serde_json::from_str(&p.data).ok())
        .collect();

    let mut mpp_json = if !master_password_policies.is_empty() {
        json!(master_password_policies.into_iter().reduce(|acc, policy| {
            MasterPasswordPolicy {
                min_complexity: acc.min_complexity.max(policy.min_complexity),
                min_length: acc.min_length.max(policy.min_length),
                require_lower: acc.require_lower || policy.require_lower,
                require_upper: acc.require_upper || policy.require_upper,
                require_numbers: acc.require_numbers || policy.require_numbers,
                require_special: acc.require_special || policy.require_special,
                enforce_on_login: acc.enforce_on_login || policy.enforce_on_login,
            }
        }))
    } else if CONFIG.sso_enabled() {
        CONFIG.sso_master_password_policy_value().unwrap_or(json!({}))
    } else {
        json!({})
    };

    // NOTE: Upstream still uses PascalCase here for `Object`!
    mpp_json["Object"] = json!("masterPasswordPolicy");
    mpp_json
}

// Identity responses use PascalCase keys like upstream, some clients (Android) only read those
async fn identity_master_password_policy(user: &User, conn: &DbConn) -> Value {
    match master_password_policy(user, conn).await {
        Value::Object(policy) => Value::Object(
            policy
                .into_iter()
                .map(|(mut key, value)| {
                    if let Some(first) = key.get_mut(..1) {
                        first.make_ascii_uppercase();
                    }
                    (key, value)
                })
                .collect(),
        ),
        policy => policy,
    }
}

#[cfg(test)]
mod multi_tenant_route_tests {
    use super::*;

    fn all_keys() -> Vec<String> {
        let mut keys: Vec<String> = core_routes().iter().map(|r| route_key("/api", r)).collect();
        keys.extend(identity_routes().iter().map(|r| route_key("/identity", r)));
        keys
    }

    #[test]
    fn every_listed_route_exists_once() {
        let keys = all_keys();
        let mut seen = std::collections::HashSet::new();
        for line in MULTI_TENANT_ROUTES.lines() {
            assert!(keys.contains(&line.to_owned()), "stale multi-tenant route: {line}");
            assert!(seen.insert(line), "duplicate multi-tenant route: {line}");
        }
    }

    const MULTI_TENANT_SSO_ORG_ROUTES: &[&str] = &[
        "POST /api/organizations/domain/sso/verified",
        "GET /api/organizations/00000000-01DC-01DC-01DC-000000000000/auto-enroll-status",
        "GET /api/organizations/00000000-01DC-01DC-01DC-000000000000/policies/master-password",
    ];

    #[test]
    fn organisations_sharing_and_email_change_are_not_mounted() {
        let mounted: Vec<String> = multi_tenant_routes("/api", core_routes())
            .iter()
            .map(|r| route_key("/api", r))
            .chain(multi_tenant_routes("/identity", identity_routes()).iter().map(|r| route_key("/identity", r)))
            .collect();
        let refused = |k: &str| {
            let path = k.split_once(' ').unwrap().1;
            (path.starts_with("/api/organizations") && !MULTI_TENANT_SSO_ORG_ROUTES.contains(&k))
                || path.starts_with("/api/public/")
                || path.starts_with("/api/plans")
                || path.starts_with("/api/ciphers/organization-details")
                || path.starts_with("/api/ciphers/import-organization")
                || path.starts_with("/api/ciphers/bulk-collections")
                || path.starts_with("/api/ciphers/admin")
                || path == "/api/ciphers/create"
                || path.ends_with("/share")
                || path.ends_with("admin")
                || path.contains("/collections")
                || path.starts_with("/api/accounts/email")
                || path.starts_with("/identity/accounts/register")
                // KyIdentity erasure is the only account deletion (L6); no custom Duo host (L7).
                || k == "DELETE /api/accounts"
                || path.starts_with("/api/accounts/delete")
                || path.ends_with("duo")
        };
        for k in &mounted {
            assert!(!refused(k), "{k} must not be mounted in multi-tenant mode");
        }
        // The personal vault, SSO sign-in (single-IdP fake identifier only) and the tenancy routes stay.
        for k in [
            "GET /api/sync",
            "POST /api/ciphers",
            "POST /identity/connect/token",
            "GET /api/tenancy/export",
            "POST /api/organizations/domain/sso/verified",
            "GET /api/organizations/00000000-01DC-01DC-01DC-000000000000/auto-enroll-status",
            "GET /api/organizations/00000000-01DC-01DC-01DC-000000000000/policies/master-password",
        ] {
            assert!(mounted.iter().any(|m| m == k), "{k} must stay mounted");
        }
        // Parameterised organisation routes stay unmounted even for auto-enroll and master-password.
        for k in [
            "GET /api/organizations/<identifier>/auto-enroll-status",
            "GET /api/organizations/<org_id>/policies/master-password",
            "POST /api/organizations",
            "GET /api/organizations/<org_id>/users",
        ] {
            assert!(!mounted.iter().any(|m| m == k), "{k} must stay unmounted");
        }
        // Everything not refused above is listed, so the filter is the only change.
        for k in all_keys() {
            assert_eq!(mounted.contains(&k), !refused(&k), "unexpected allowlist entry state for {k}");
        }
    }

    #[tokio::test]
    async fn multi_tenant_sso_org_routes_dispatch_only_fake_identifier() {
        use std::sync::{Arc, LazyLock};

        // Other tests initialise CONFIG; only a fresh process makes the final check meaningful.
        if !crate::util::in_own_process(
            "api::multi_tenant_route_tests::multi_tenant_sso_org_routes_dispatch_only_fake_identifier",
        ) {
            return;
        }

        use rocket::{http::Status, local::asynchronous::Client};

        let rocket = rocket::build()
            .mount("/api", multi_tenant_routes("/api", core_routes()))
            .manage(Arc::clone(&WS_USERS))
            .manage(Arc::clone(&WS_ANONYMOUS_SUBSCRIPTIONS));
        let client = Client::tracked(rocket).await.expect("valid rocket instance");

        // 1. Response payloads use only FAKE_SSO_IDENTIFIER and touch no organisation rows (or global CONFIG).
        let verified = core::organizations::verified_sso_domain_response("https://vault.example.test");
        assert_eq!(verified["data"][0]["organizationIdentifier"], crate::sso::FAKE_SSO_IDENTIFIER);

        let policy = core::organizations::dummy_master_password_policy_response(None);
        assert_eq!(policy["organizationId"], crate::sso::FAKE_SSO_IDENTIFIER);
        assert_eq!(policy["object"], "policy");
        assert_eq!(policy["enabled"], false);

        let auto_enroll =
            core::organizations::multi_tenant_auto_enroll_status_response(crate::sso::FAKE_SSO_IDENTIFIER)
                .expect("fake identifier must succeed")
                .into_inner();
        assert_eq!(auto_enroll["id"], crate::sso::FAKE_SSO_IDENTIFIER);
        assert_eq!(auto_enroll["identifier"], crate::sso::FAKE_SSO_IDENTIFIER);
        assert_eq!(auto_enroll["resetPasswordEnabled"], false);

        let other = "11111111-2222-3333-4444-555555555555";
        let err = core::organizations::multi_tenant_auto_enroll_status_response(other)
            .expect_err("non-fake identifier must be refused");
        assert_eq!(err.error_code(), Status::NotFound.code);

        // 2. Arbitrary org UUIDs and every other organisation route answer 404 before auth.
        for (method, uri) in [
            (rocket::http::Method::Get, format!("/api/organizations/{other}/auto-enroll-status")),
            (rocket::http::Method::Get, format!("/api/organizations/{other}/policies/master-password")),
            (rocket::http::Method::Post, "/api/organizations".to_owned()),
            (rocket::http::Method::Get, format!("/api/organizations/{other}/users")),
            (rocket::http::Method::Get, format!("/api/organizations/{other}/collections")),
            (rocket::http::Method::Get, format!("/api/organizations/{other}/export")),
        ] {
            let res = client.req(method, uri.clone()).dispatch().await;
            assert_eq!(res.status(), Status::NotFound, "{uri} must stay 404 in multi-tenant mode");
        }

        // Unit tests must not initialize the global CONFIG LazyLock (checked by http_client::tests).
        assert!(LazyLock::get(&CONFIG).is_none());
    }
}
