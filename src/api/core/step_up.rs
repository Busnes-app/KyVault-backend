//! Hosted (`TENANCY_MODE=multi`) step-up for destructive actions: a fresh KyIdentity sign-in with
//! a second factor, bound to one action and spent once. KyPost's `FactorProof` is the reference.
//!
//! A gated request without a grant mints a challenge for exactly that action and answers `400`
//! with `kyStepUp.challenge`. The web client starts it (`POST /api/accounts/step-up/start`, which
//! sets a browser-binding cookie and returns an authorize URL with `prompt=login`, `max_age=0` and
//! `acr_values=urn:kysignon:acr:mfa`), the user signs in again in a popup, and the normal
//! `oidc-signin` callback verifies the ID token. The client then replays the request with the
//! challenge in `X-Ky-Step-Up`. Self-hosted mode never calls into this module.

use chrono::Utc;
use openidconnect::{Nonce, PkceCodeChallenge};
use rocket::{
    Route,
    http::{Cookie, CookieJar, SameSite},
    request::{FromRequest, Outcome, Request},
    response::content::RawHtml,
    serde::json::Json,
};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{EmptyResult, JsonResult},
    auth::Headers,
    crypto,
    db::{
        DbConn,
        models::{DeviceId, SsoUser, TwoFactor, TwoFactorType, UserId},
    },
    error::Error,
    sso::OIDCIdentifier,
    sso_client::Client,
};

pub const MFA_ACR: &str = "urn:kysignon:acr:mfa";
const STATE_PREFIX: &str = "kystepup.";
const BINDING_COOKIE: &str = "KY_STEP_UP_BINDING";
/// A challenge must be started and confirmed within this many seconds of the refused request.
const CHALLENGE_TTL: i64 = 300;
/// A confirmed challenge must be spent within this many seconds.
const GRANT_TTL: i64 = 120;

pub fn routes() -> Vec<Route> {
    routes![start]
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Challenge {
    id: String,
    device: String,
    action: String,
    expires: i64,
    started: Option<Started>,
    verified: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Started {
    at: i64,
    nonce: String,
    verifier: String,
    binding_hash: String,
}

/// The `X-Ky-Step-Up` header: a confirmed challenge being spent.
pub struct StepUpGrant(Option<String>);

impl StepUpGrant {
    pub const fn is_present(&self) -> bool {
        self.0.is_some()
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for StepUpGrant {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(StepUpGrant(request.headers().get_one("X-Ky-Step-Up").map(str::to_owned)))
    }
}

/// KyPost `FactorProof`: `auth_time` inside `[start, now]` and not after `iat`, MFA assurance, and
/// `mfa` plus a TOTP, push or WebAuthn method in `amr`. A password alone or a recovery code never
/// counts; a passkey-only sign-in (`webauthn`, `mfa`) does.
pub fn factor_proof(acr: Option<&str>, amr: &[&str], auth_time: Option<i64>, iat: i64, start: i64, now: i64) -> bool {
    let Some(at) = auth_time else {
        return false;
    };
    if at < start || at > now || at > iat || acr != Some(MFA_ACR) || amr.contains(&"urn:kysignon:amr:recovery") {
        return false;
    }
    amr.contains(&"mfa")
        && amr.iter().any(|m| matches!(*m, "otp" | "urn:kysignon:amr:push" | "urn:kysignon:amr:webauthn"))
}

/// A grant is spendable once, by the device that was refused, for the same action, before expiry.
fn spendable(c: &Challenge, id: &str, device: &str, action: &str, now: i64) -> bool {
    crypto::ct_eq(&c.id, id) && c.device == device && c.action == action && c.verified && now < c.expires
}

/// Permanent delete of these items, whatever their order.
pub fn bulk_delete_action<'a>(ids: impl IntoIterator<Item = &'a str>) -> String {
    let mut ids: Vec<&str> = ids.into_iter().collect();
    ids.sort_unstable();
    ids.dedup();
    format!("ciphers.delete:{}", crypto::sha256_hex(ids.join("\n").as_bytes()))
}

fn load(row: &TwoFactor) -> Option<Challenge> {
    serde_json::from_str(&row.data).ok()
}

/// Lets a multi-tenant request through only with a confirmed grant for `action`; otherwise mints
/// a challenge for it and refuses. Always passes in single-tenant mode.
pub async fn require(
    action: String,
    grant: &StepUpGrant,
    user: &UserId,
    device: &DeviceId,
    conn: &DbConn,
) -> EmptyResult {
    if !CONFIG.is_multi_tenant() {
        return Ok(());
    }
    let now = Utc::now().timestamp();
    let row = TwoFactor::find_by_user_and_type(user, TwoFactorType::StepUp, conn).await;
    if let Some(id) = grant.0.as_deref() {
        if let Some(row) = row
            && load(&row).is_some_and(|c| spendable(&c, id, &device.to_string(), &action, now))
            && row.swap_data(None, conn).await?
        {
            info!("Step-up spent by user {user} for {action}");
            return Ok(());
        }
        err!("The KyIdentity confirmation is expired, already used or for a different action. Try again.")
    }

    let challenge = Challenge {
        id: crypto::encode_random_bytes::<18>(&data_encoding::BASE64URL_NOPAD),
        device: device.to_string(),
        action,
        expires: now + CHALLENGE_TTL,
        started: None,
        verified: false,
    };
    TwoFactor::new(user.clone(), TwoFactorType::StepUp, serde_json::to_string(&challenge)?).save(conn).await?;
    Err(step_up_required(&challenge.id))
}

/// A Bitwarden-shaped `400` (clients show `message`; a `403` would sign the web client out)
/// carrying the challenge for clients that can confirm it.
fn step_up_required(challenge: &str) -> Error {
    let msg = format!(
        "Confirm this with your second factor in the {} web app (KyIdentity step-up).",
        crate::config::PRODUCT_NAME
    );
    let body: Value = json!({
        "message": msg,
        "validationErrors": { "": [msg] },
        "errorModel": { "message": msg, "object": "error" },
        "object": "error",
        "kyStepUp": { "challenge": challenge },
    });
    Error::from((msg, body))
}

#[derive(Deserialize)]
struct StartData {
    challenge: String,
}

/// Claims a refused challenge once and returns the KyIdentity URL that confirms it. The binding
/// cookie ties the callback to this browser, so a phished authorize URL confirms nothing.
#[post("/accounts/step-up/start", data = "<data>")]
async fn start(data: Json<StartData>, headers: Headers, cookies: &CookieJar<'_>, conn: DbConn) -> JsonResult {
    if !CONFIG.is_multi_tenant() {
        err_code!("Not found", 404);
    }
    let now = Utc::now().timestamp();
    let id = data.into_inner().challenge;
    let Some(row) = TwoFactor::find_by_user_and_type(&headers.user.uuid, TwoFactorType::StepUp, &conn).await else {
        err!("Unknown confirmation; retry the action")
    };
    let Some(mut c) = load(&row).filter(|c| {
        crypto::ct_eq(&c.id, &id)
            && c.device == headers.device.uuid.to_string()
            && c.started.is_none()
            && now < c.expires
    }) else {
        err!("Unknown or already started confirmation; retry the action")
    };

    let binding = crypto::encode_random_bytes::<32>(&data_encoding::BASE64URL_NOPAD);
    let (pkce, verifier) = PkceCodeChallenge::new_random_sha256();
    let nonce = Nonce::new_random().secret().clone();
    let state = format!("{STATE_PREFIX}{}.{}", headers.user.uuid, c.id);
    let url = Client::step_up_url(&state, nonce.clone(), pkce).await?;
    c.started = Some(Started {
        at: now,
        nonce,
        verifier: verifier.secret().clone(),
        binding_hash: crypto::sha256_hex(binding.as_bytes()),
    });
    if !row.swap_data(Some(serde_json::to_string(&c)?), &conn).await? {
        err!("Unknown or already started confirmation; retry the action")
    }
    cookies.add(
        Cookie::build((BINDING_COOKIE, binding))
            .path(format!("{}/identity/connect/", CONFIG.domain_path()))
            .max_age(time::Duration::seconds(CHALLENGE_TTL))
            .same_site(SameSite::Lax) // the callback is a top-level navigation from KyIdentity
            .http_only(true)
            .secure(true) // multi-tenant mode requires an https DOMAIN
            .build(),
    );
    Ok(Json(json!({ "authorizeUrl": url.to_string() })))
}

pub fn is_step_up_state(state: &str) -> bool {
    state.starts_with(STATE_PREFIX)
}

/// The `oidc-signin` callback for a step-up. The page tells the opener how it went; there is
/// nothing to redirect to, since the popup only proves a factor.
pub async fn callback(state: &str, code: Option<String>, cookies: &CookieJar<'_>, conn: &DbConn) -> RawHtml<String> {
    let result = confirm(state, code, cookies, conn).await;
    cookies.remove(Cookie::build(BINDING_COOKIE).path(format!("{}/identity/connect/", CONFIG.domain_path())).build());
    let (outcome, text) = match result {
        Ok(()) => ("ok", "Confirmed. You can close this window."),
        Err(e) => {
            warn!("Step-up refused: {e:?}");
            ("refused", "Not confirmed: sign in again with your second factor (not a recovery code).")
        }
    };
    RawHtml(format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"ky-step-up\" content=\"{outcome}\">\
         <title>{}</title></head><body><p>{text}</p></body></html>",
        crate::config::PRODUCT_NAME
    ))
}

async fn confirm(state: &str, code: Option<String>, cookies: &CookieJar<'_>, conn: &DbConn) -> EmptyResult {
    let now = Utc::now().timestamp();
    let Some((user, id)) = state.strip_prefix(STATE_PREFIX).and_then(|s| s.split_once('.')) else {
        err!("Malformed step-up state")
    };
    let user = UserId::from(user.to_owned());
    let Some(row) = TwoFactor::find_by_user_and_type(&user, TwoFactorType::StepUp, conn).await else {
        err!("No step-up challenge")
    };
    let Some(mut c) = load(&row).filter(|c| crypto::ct_eq(&c.id, id) && !c.verified && now < c.expires) else {
        err!("Unknown, expired or used step-up challenge")
    };
    let Some(started) = c.started.clone() else {
        err!("Step-up challenge was never started")
    };
    let cookie_hash = cookies.get(BINDING_COOKIE).map(|k| crypto::sha256_hex(k.value().as_bytes()));
    if !cookie_hash.is_some_and(|h| crypto::ct_eq(h, &started.binding_hash)) {
        err!("Step-up browser binding mismatch")
    }

    // From here on the challenge is burnt unless the proof holds.
    let verified = async {
        let Some(code) = code else {
            err!("KyIdentity returned no code")
        };
        let claims =
            Client::cached().await?.step_up_claims(code, started.verifier.clone(), started.nonce.clone()).await?;
        let identifier = OIDCIdentifier::new(claims.issuer().as_str(), claims.subject().as_str());
        if !SsoUser::find_by_user(&user, conn).await.is_some_and(|l| l.identifier == identifier) {
            err!("Step-up signed in as a different KyIdentity account")
        }
        let amr: Vec<&str> =
            claims.auth_method_refs().map(|v| v.iter().map(|m| m.as_str()).collect()).unwrap_or_default();
        let acr = claims.auth_context_ref().map(|a| a.as_str());
        let auth_time = claims.auth_time().map(|t| t.timestamp());
        if !factor_proof(acr, &amr, auth_time, claims.issue_time().timestamp(), started.at, Utc::now().timestamp()) {
            err!(format!("Step-up without a fresh second factor (acr {acr:?}, amr {amr:?})"))
        }
        Ok(())
    }
    .await;
    if let Err(e) = verified {
        row.swap_data(None, conn).await.ok();
        return Err(e);
    }
    c.verified = true;
    c.expires = Utc::now().timestamp() + GRANT_TTL;
    if !row.swap_data(Some(serde_json::to_string(&c)?), conn).await? {
        err!("Step-up challenge changed while confirming")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: i64 = 1_800_000_000;
    const FACTOR: [&str; 3] = ["otp", "urn:kysignon:amr:push", "urn:kysignon:amr:webauthn"];

    fn proof(acr: Option<&str>, amr: &[&str], auth_time: Option<i64>) -> bool {
        factor_proof(acr, amr, auth_time, START + 20, START, START + 30)
    }

    #[test]
    fn a_fresh_second_factor_proves() {
        for f in FACTOR {
            assert!(proof(Some(MFA_ACR), &["pwd", f, "mfa"], Some(START + 10)), "{f}");
        }
        assert!(proof(Some(MFA_ACR), &["urn:kysignon:amr:webauthn", "mfa"], Some(START)), "passkey only");
    }

    #[test]
    fn password_recovery_or_wrong_assurance_never_proves() {
        let t = Some(START + 10);
        assert!(!proof(Some(MFA_ACR), &["pwd"], t));
        assert!(!proof(Some(MFA_ACR), &["pwd", "mfa"], t));
        assert!(!proof(Some(MFA_ACR), &["otp"], t), "factor without mfa");
        assert!(!proof(Some(MFA_ACR), &["otp", "mfa", "urn:kysignon:amr:recovery"], t));
        assert!(!proof(Some(MFA_ACR), &["urn:kysignon:amr:recovery", "mfa"], t));
        assert!(!proof(Some(MFA_ACR), &["hwk", "user", "mfa"], t), "device assertion is not a step-up");
        assert!(!proof(None, &["otp", "mfa"], t));
        assert!(!proof(Some("urn:kysignon:acr:pwd"), &["otp", "mfa"], t));
    }

    #[test]
    fn auth_time_must_fall_after_the_challenge() {
        let ok = ["otp", "mfa"];
        assert!(!proof(Some(MFA_ACR), &ok, None), "no auth_time");
        assert!(!proof(Some(MFA_ACR), &ok, Some(START - 1)), "an older session");
        assert!(!proof(Some(MFA_ACR), &ok, Some(START + 21)), "after iat");
        assert!(!factor_proof(Some(MFA_ACR), &ok, Some(START + 40), START + 50, START, START + 30), "after now");
    }

    fn grant() -> Challenge {
        Challenge {
            id: "abc".into(),
            device: "dev".into(),
            action: "cipher.delete:1".into(),
            expires: START + 100,
            started: None,
            verified: true,
        }
    }

    #[test]
    fn a_grant_is_spent_only_for_its_action_device_and_time() {
        let g = grant();
        assert!(spendable(&g, "abc", "dev", "cipher.delete:1", START));
        assert!(!spendable(&g, "xyz", "dev", "cipher.delete:1", START), "other id");
        assert!(!spendable(&g, "abc", "other", "cipher.delete:1", START), "other device");
        assert!(!spendable(&g, "abc", "dev", "cipher.delete:2", START), "other action");
        assert!(!spendable(&g, "abc", "dev", "cipher.delete:1", START + 100), "expired");
        assert!(
            !spendable(
                &Challenge {
                    verified: false,
                    ..g
                },
                "abc",
                "dev",
                "cipher.delete:1",
                START
            ),
            "unconfirmed"
        );
    }

    #[test]
    fn bulk_action_names_the_exact_set() {
        assert_eq!(bulk_delete_action(["b", "a"]), bulk_delete_action(["a", "b", "a"]));
        assert_ne!(bulk_delete_action(["a", "b"]), bulk_delete_action(["a"]));
        assert_ne!(bulk_delete_action(["a", "b"]), bulk_delete_action(["a", "c"]));
    }

    #[test]
    fn refusal_keeps_the_bitwarden_error_shape() {
        let body: Value = serde_json::from_str(&step_up_required("abc").to_string()).unwrap();
        assert_eq!(body["kyStepUp"]["challenge"], "abc");
        assert!(body["message"].as_str().unwrap().contains("second factor"));
        assert_eq!(body["validationErrors"][""][0], body["message"]);
    }

    #[test]
    fn only_step_up_states_are_claimed() {
        assert!(is_step_up_state("kystepup.u.c"));
        assert!(!is_step_up_state("an-sso-login-state"));
    }
}
