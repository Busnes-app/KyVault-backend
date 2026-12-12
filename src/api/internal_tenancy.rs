//! Private, versioned management API for the suite worker: `/internal/tenancy/v1/*`.
//!
//! Only exists in multi-tenant mode and only for the pre-provisioned bearer secret. Never route
//! it through the public proxy. Business logic lives in `crate::tenancy::ops`.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

use chrono::Utc;
use rocket::{
    Request, Route,
    http::Status,
    outcome::try_outcome,
    request::{FromRequest, Outcome},
    serde::json::{Json, Value},
};

use crate::{
    CONFIG,
    api::{ApiResult, WS_USERS},
    crypto::ct_eq,
    db::DbConn,
    tenancy::{
        is_strong_internal_secret,
        ops::{self, Kicks},
        pubsub,
    },
};

/// Failed bearer checks allowed per peer address and window, before the secret is compared.
const MAX_FAILURES: u32 = 10;
const FAILURE_WINDOW: Duration = Duration::from_secs(60);
static FAILURES: LazyLock<Mutex<HashMap<IpAddr, (Instant, u32)>>> = LazyLock::new(Mutex::default);

fn too_many_failures(ip: IpAddr) -> bool {
    FAILURES.lock().unwrap().get(&ip).is_some_and(|(start, n)| start.elapsed() < FAILURE_WINDOW && *n >= MAX_FAILURES)
}

fn record_failure(ip: IpAddr) {
    let mut failures = FAILURES.lock().unwrap();
    failures.retain(|_, (start, _)| start.elapsed() < FAILURE_WINDOW);
    let entry = failures.entry(ip).or_insert((Instant::now(), 0));
    entry.1 += 1;
}

pub fn routes() -> Vec<Route> {
    routes![
        health,
        reconcile_orgs,
        logout_user,
        sync_user,
        erase_user,
        purge_begin,
        cleanup_pending,
        cleanup_complete,
        storage_prepare,
        storage_apply,
        storage_repair_seq,
    ]
}

/// Health needs only the bearer so the worker can diagnose configuration drift.
struct InternalBearer;

fn authorize(multi_tenant: bool, secret: Option<&str>, authorization: Option<&str>) -> Result<(), Status> {
    if !multi_tenant {
        return Err(Status::NotFound);
    }
    let secret = secret.map(str::trim).filter(|s| is_strong_internal_secret(s)).ok_or(Status::ServiceUnavailable)?;
    let token = authorization.and_then(|h| h.strip_prefix("Bearer ")).ok_or(Status::Unauthorized)?;
    if ct_eq(token.trim(), secret) {
        Ok(())
    } else {
        Err(Status::Unauthorized)
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for InternalBearer {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        // The private listener has no proxy in front, so the socket peer is the caller.
        let ip = request.remote().map_or(IpAddr::from([0, 0, 0, 0]), |r| r.ip());
        if too_many_failures(ip) {
            return Outcome::Error((Status::TooManyRequests, ()));
        }
        let secret = CONFIG.tenancy_internal_api_secret();
        match authorize(CONFIG.is_multi_tenant(), secret.as_deref(), request.headers().get_one("Authorization")) {
            Ok(()) => Outcome::Success(Self),
            Err(status) => {
                if status == Status::Unauthorized {
                    record_failure(ip);
                }
                Outcome::Error((status, ()))
            }
        }
    }
}

/// Bind each operation to the replica handling it, including cleanup page reads.
struct InternalTenancyAuth {
    staff_org_id: String,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for InternalTenancyAuth {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        try_outcome!(InternalBearer::from_request(request).await);
        let Some(staff_org_id) = CONFIG.staff_org_id() else {
            return Outcome::Error((Status::ServiceUnavailable, ()));
        };
        if !request.headers().get("X-Ky-Staff-Org-ID").eq([staff_org_id.as_str()]) {
            return Outcome::Error((Status::PreconditionFailed, ()));
        }
        Outcome::Success(Self {
            staff_org_id,
        })
    }
}

/// Disconnects after the transaction committed, locally and on every replica.
fn deliver(kicks: Kicks) {
    for uid in kicks.users {
        WS_USERS.kick_local_user(&uid);
        pubsub::publish_user_logout(&uid);
    }
    for tid in kicks.tenants {
        WS_USERS.kick_local_tenant(&tid);
        pubsub::publish_tenant_kick(&tid);
    }
}

fn now() -> i64 {
    Utc::now().timestamp()
}

#[get("/health")]
fn health(_auth: InternalBearer) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "multi_tenant": CONFIG.is_multi_tenant(),
        "cells": CONFIG.served_cells(),
        "staff_org_id": CONFIG.staff_org_id().unwrap_or_default(),
    }))
}

#[post("/orgs/reconcile", data = "<data>")]
async fn reconcile_orgs(
    auth: InternalTenancyAuth,
    conn: DbConn,
    data: Json<ops::ReconcileRequest>,
) -> ApiResult<Json<ops::ReconcileResponse>> {
    let cells = CONFIG.served_cells();
    let (resp, kicks) =
        conn.run(move |c| ops::reconcile_orgs(c, &data, &cells, Some(&auth.staff_org_id), now())).await?;
    deliver(kicks);
    Ok(Json(resp))
}

#[post("/users/logout", data = "<data>")]
async fn logout_user(
    _auth: InternalTenancyAuth,
    conn: DbConn,
    data: Json<ops::LogoutRequest>,
) -> ApiResult<Json<ops::LogoutResponse>> {
    let cells = CONFIG.served_cells();
    let (resp, kicks) = conn.run(move |c| ops::logout_user(c, &data, &cells, now())).await?;
    deliver(kicks);
    Ok(Json(resp))
}

#[post("/users/sync", data = "<data>")]
async fn sync_user(
    _auth: InternalTenancyAuth,
    conn: DbConn,
    data: Json<ops::SyncRequest>,
) -> ApiResult<Json<ops::UserStatusResponse>> {
    let cells = CONFIG.served_cells();
    let (resp, kicks) = conn.run(move |c| ops::sync_user(c, &data, &cells, now())).await?;
    deliver(kicks);
    Ok(Json(resp))
}

#[post("/users/erase", data = "<data>")]
async fn erase_user(
    _auth: InternalTenancyAuth,
    conn: DbConn,
    data: Json<ops::EraseRequest>,
) -> ApiResult<Json<ops::EraseResponse>> {
    let cells = CONFIG.served_cells();
    let (resp, kicks) = conn.run(move |c| ops::erase_user(c, &data, &cells, now())).await?;
    deliver(kicks);
    Ok(Json(resp))
}

#[post("/tenants/<tenant_id>/purge/begin")]
async fn purge_begin(auth: InternalTenancyAuth, conn: DbConn, tenant_id: &str) -> ApiResult<Json<ops::PurgeResponse>> {
    let tid = tenant_id.to_owned();
    let authority = CONFIG.sso_authority();
    let cells = CONFIG.served_cells();
    let (resp, kicks) =
        conn.run(move |c| ops::purge_begin(c, &tid, &authority, &cells, Some(&auth.staff_org_id), now())).await?;
    deliver(kicks);
    Ok(Json(resp))
}

#[get("/cleanup/pending?<limit>")]
async fn cleanup_pending(
    auth: InternalTenancyAuth,
    conn: DbConn,
    limit: Option<i64>,
) -> ApiResult<Json<ops::PendingResponse>> {
    let cells = CONFIG.served_cells();
    Ok(Json(conn.run(move |c| ops::cleanup_pending(c, limit, &cells, Some(&auth.staff_org_id), now())).await?))
}

#[post("/cleanup/complete", data = "<data>")]
async fn cleanup_complete(
    auth: InternalTenancyAuth,
    conn: DbConn,
    data: Json<ops::CompleteRequest>,
) -> ApiResult<Json<ops::CompleteResponse>> {
    let cells = CONFIG.served_cells();
    Ok(Json(conn.run(move |c| ops::cleanup_complete(c, &data, &cells, Some(&auth.staff_org_id), now())).await?))
}

#[post("/storage/prepare", data = "<data>")]
async fn storage_prepare(
    _auth: InternalTenancyAuth,
    conn: DbConn,
    data: Json<ops::PrepareRequest>,
) -> ApiResult<Json<ops::PrepareResponse>> {
    let cells = CONFIG.served_cells();
    Ok(Json(conn.run(move |c| ops::storage_prepare(c, &data, &cells, Utc::now().timestamp())).await?))
}

#[post("/storage/apply", data = "<data>")]
async fn storage_apply(
    _auth: InternalTenancyAuth,
    conn: DbConn,
    data: Json<ops::ApplyRequest>,
) -> ApiResult<Json<ops::ApplyResponse>> {
    let cells = CONFIG.served_cells();
    Ok(Json(conn.run(move |c| ops::storage_apply(c, &data, &cells, now())).await?))
}

#[post("/storage/repair-seq", data = "<data>")]
async fn storage_repair_seq(
    _auth: InternalTenancyAuth,
    conn: DbConn,
    data: Json<ops::RepairSeqRequest>,
) -> ApiResult<Json<ops::RepairSeqResponse>> {
    let cells = CONFIG.served_cells();
    Ok(Json(conn.run(move |c| ops::storage_repair_seq(c, &data, &cells)).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "3f9c2a7e5b1d4086c8e2f0a9b7d3c5e1a4f6b8d0c2e9f7a5b3d1c8e6f4a2b0d9";

    #[test]
    fn failures_are_limited_per_peer() {
        let (ip, other) = (IpAddr::from([198, 51, 100, 7]), IpAddr::from([198, 51, 100, 8]));
        for _ in 0..MAX_FAILURES {
            assert!(!too_many_failures(ip));
            record_failure(ip);
        }
        assert!(too_many_failures(ip));
        assert!(!too_many_failures(other));
    }

    #[test]
    fn weak_secret_is_unavailable() {
        let weak = "a".repeat(64);
        assert_eq!(authorize(true, Some(&weak), Some(&format!("Bearer {weak}"))), Err(Status::ServiceUnavailable));
    }

    #[test]
    fn single_tenant_hides_routes() {
        assert_eq!(authorize(false, Some(SECRET), Some(&format!("Bearer {SECRET}"))), Err(Status::NotFound));
    }

    #[test]
    fn missing_or_short_secret_is_unavailable() {
        let header = format!("Bearer {SECRET}");
        assert_eq!(authorize(true, None, Some(&header)), Err(Status::ServiceUnavailable));
        assert_eq!(authorize(true, Some("short"), Some("Bearer short")), Err(Status::ServiceUnavailable));
        assert_eq!(authorize(true, Some("   "), Some("Bearer ")), Err(Status::ServiceUnavailable));
    }

    #[test]
    fn bearer_token_must_match() {
        assert_eq!(authorize(true, Some(SECRET), None), Err(Status::Unauthorized));
        assert_eq!(authorize(true, Some(SECRET), Some(SECRET)), Err(Status::Unauthorized));
        assert_eq!(authorize(true, Some(SECRET), Some(&format!("Basic {SECRET}"))), Err(Status::Unauthorized));
        assert_eq!(authorize(true, Some(SECRET), Some(&format!("Bearer {SECRET}x"))), Err(Status::Unauthorized));
        assert_eq!(authorize(true, Some(SECRET), Some("Bearer ")), Err(Status::Unauthorized));
        assert_eq!(authorize(true, Some(SECRET), Some(&format!("Bearer {SECRET}"))), Ok(()));
    }
}
