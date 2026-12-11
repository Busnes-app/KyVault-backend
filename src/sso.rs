use std::{sync::LazyLock, time::Duration};

use chrono::{DateTime, TimeDelta, Utc};
use derive_more::{AsRef, Deref, Display, From, Into};
use url::Url;

use crate::{
    CONFIG,
    api::ApiResult,
    auth,
    auth::{
        AuthMethod, AuthTokens, BW_EXPIRATION, DEFAULT_REFRESH_VALIDITY, HOSTED_ACCESS_MAX_VALIDITY,
        HOSTED_NATIVE_REFRESH_ABSOLUTE, HOSTED_NATIVE_REFRESH_IDLE, HOSTED_WEB_REFRESH_ABSOLUTE,
        HOSTED_WEB_REFRESH_IDLE, TokenWrapper,
    },
    db::{
        DbConn,
        models::{Device, DeviceType, OIDCAuthenticatedUser, SsoAuth, SsoUser, User},
    },
    sso_client::Client,
};

pub static FAKE_SSO_IDENTIFIER: &str = "00000000-01DC-01DC-01DC-000000000000";

static SSO_JWT_ISSUER: LazyLock<String> = LazyLock::new(|| format!("{}|sso", CONFIG.domain_origin()));

pub static SSO_AUTH_EXPIRATION: LazyLock<TimeDelta> = LazyLock::new(|| TimeDelta::try_minutes(10).unwrap());

#[derive(
    Clone,
    Debug,
    Default,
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
)]
#[deref(forward)]
#[from(forward)]
pub struct OIDCCode(String);

#[derive(
    Clone,
    Debug,
    Default,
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
    Into,
)]
#[deref(forward)]
#[into(owned)]
pub struct OIDCCodeChallenge(String);

#[derive(
    Clone,
    Debug,
    Default,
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
    Into,
)]
#[deref(forward)]
#[into(owned)]
pub struct OIDCCodeVerifier(String);

#[derive(
    Clone,
    Debug,
    Default,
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
)]
#[deref(forward)]
#[from(forward)]
pub struct OIDCState(String);

#[derive(Debug, Serialize, Deserialize)]
struct SsoTokenJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: String,
}

pub fn encode_ssotoken_claims() -> String {
    let time_now = Utc::now();
    let claims = SsoTokenJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + TimeDelta::try_minutes(2).unwrap()).timestamp(),
        iss: SSO_JWT_ISSUER.to_string(),
        sub: "vaultwarden".to_owned(),
    };

    auth::encode_jwt(&claims)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BasicTokenClaims {
    iat: Option<i64>,
    nbf: Option<i64>,
    exp: i64,
}

#[derive(Deserialize)]
struct BasicTokenClaimsValidation {
    exp: u64,
    iss: String,
}

impl BasicTokenClaims {
    fn nbf(&self) -> i64 {
        self.nbf.or(self.iat).unwrap_or_else(|| Utc::now().timestamp())
    }
}

fn decode_token_claims(token_name: &str, token: &str) -> ApiResult<BasicTokenClaims> {
    // We need to manually validate this token, since `insecure_decode` does not do this
    match jsonwebtoken::dangerous::insecure_decode::<BasicTokenClaimsValidation>(token) {
        Ok(btcv) => {
            let now = jsonwebtoken::get_current_timestamp();
            let validate_claim = btcv.claims;
            // Validate the exp in the claim with a leeway of 60 seconds, same as jsonwebtoken does
            if validate_claim.exp < now - 60 {
                err_silent!(format!("Expired Signature for base token claim from {token_name}"))
            }
            if validate_claim.iss.ne(&CONFIG.sso_authority()) {
                err_silent!(format!("Invalid Issuer for base token claim from {token_name}"))
            }

            // All is validated and ok, lets decode again using the wanted struct
            let btc = jsonwebtoken::dangerous::insecure_decode::<BasicTokenClaims>(token).unwrap();
            Ok(btc.claims)
        }
        Err(err) => err_silent!(format!("Failed to decode basic token claims from {token_name}: {err}")),
    }
}

pub fn decode_state(base64_state: &str) -> ApiResult<OIDCState> {
    let state = if let Ok(vec) = data_encoding::BASE64.decode(base64_state.as_bytes()) {
        if let Ok(valid) = String::from_utf8(vec) {
            OIDCState(valid)
        } else {
            err!(format!("Invalid utf8 chars in {} after base64 decoding", base64_state.escape_debug()))
        }
    } else {
        err!(format!("Failed to decode {} using base64", base64_state.escape_debug()))
    };

    Ok(state)
}

// redirect_uri from: https://github.com/bitwarden/server/blob/main/src/Identity/IdentityServer/StaticClientStore.cs
pub async fn authorize_url(
    state: OIDCState,
    client_challenge: OIDCCodeChallenge,
    client_id: &str,
    raw_redirect_uri: &str,
    binding_hash: Option<String>,
    conn: DbConn,
) -> ApiResult<Url> {
    // The desktop app uses the localhost callback when it can't register the custom scheme (AppImage, dev builds)
    let localhost_redirect_uri =
        (8065..=8070).map(|port| format!("http://localhost:{port}")).find(|uri| uri == raw_redirect_uri);

    let redirect_uri = match client_id {
        "web" | "browser" => format!("{}/sso-connector.html", CONFIG.domain()),
        "desktop" => localhost_redirect_uri.unwrap_or_else(|| "bitwarden://sso-callback".to_owned()),
        "mobile" => "bitwarden://sso-callback".to_owned(),
        "cli" => {
            let Some(uri) = localhost_redirect_uri else {
                err!(format!("Unsupported redirect uri {}", raw_redirect_uri.escape_debug()))
            };
            uri
        }
        _ => err!(format!("Unsupported client {}", client_id.escape_debug())),
    };

    let (auth_url, sso_auth) = Client::authorize_url(state, client_challenge, redirect_uri, binding_hash).await?;
    sso_auth.save(&conn).await?;
    Ok(auth_url)
}

#[derive(
    Clone,
    Debug,
    Default,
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
)]
#[deref(forward)]
#[from(forward)]
pub struct OIDCIdentifier(String);

impl OIDCIdentifier {
    pub fn new(issuer: &str, subject: &str) -> Self {
        // Single-tenant keeps upstream's verbatim format so existing `sso_users` rows still match.
        if CONFIG.is_multi_tenant() {
            OIDCIdentifier(crate::tenancy::format_oidc_identifier(issuer, subject))
        } else {
            OIDCIdentifier(format!("{issuer}/{subject}"))
        }
    }
}

// During the 2FA flow we will
//  - retrieve the user information and then only discover he needs 2FA.
//  - second time we will rely on `SsoAuth.auth_response` since the `code` has already been exchanged,
//    after checking the PKCE verifier again like upstream does on every redemption.
// The `SsoAuth` will ensure that the user is authorized only once.
pub async fn exchange_code(
    code: &OIDCCode,
    client_verifier: OIDCCodeVerifier,
    conn: &DbConn,
) -> ApiResult<(SsoAuth, OIDCAuthenticatedUser)> {
    use openidconnect::OAuth2TokenResponse;

    let Some(mut sso_auth) = SsoAuth::find_by_code(code, conn).await else {
        err!("Invalid code cannot retrieve sso auth")
    };

    if let Some(authenticated_user) = sso_auth.auth_response.clone() {
        Client::check_client_verifier(&client_verifier, &sso_auth)?;
        return Ok((sso_auth, authenticated_user));
    }

    let code = match (sso_auth.code_response.clone(), sso_auth.code_response_error.as_ref()) {
        (Some(code), None) => code,
        (_, Some(re)) => {
            let error_msg = format!(
                "SSO authorization failed: {}, {}",
                re.error.escape_debug(),
                re.error_description.as_deref().unwrap_or_default().escape_debug()
            );
            sso_auth.delete(conn).await?;
            err!(error_msg);
        }
        (None, _) => {
            sso_auth.delete(conn).await?;
            err!("Missing authorization provider return");
        }
    };

    let client = Client::cached().await?;
    let (token_response, id_claims) = client.exchange_code(code, client_verifier, &sso_auth).await?;

    let user_info = client.user_info(token_response.access_token().to_owned()).await?;

    let email = match id_claims.email().or(user_info.email()) {
        None => err!("Neither id token nor userinfo contained an email"),
        Some(e) => e.to_string().to_lowercase(),
    };

    let email_verified = id_claims.email_verified().or(user_info.email_verified());

    let user_name = id_claims.preferred_username().or(user_info.preferred_username()).map(|un| un.to_string());

    let id_extra = id_claims.additional_claims();
    let ui_extra = user_info.additional_claims();

    let org_id = id_extra.org_id.clone().or_else(|| ui_extra.org_id.clone());
    let export_only = id_extra.export_only.or(ui_extra.export_only).unwrap_or(false);
    let is_staff_admin = [id_extra.role.as_deref(), ui_extra.role.as_deref()]
        .into_iter()
        .flatten()
        .any(|r| r.eq_ignore_ascii_case("admin") || r.eq_ignore_ascii_case("staff_admin"))
        || [id_extra.roles.as_deref(), ui_extra.roles.as_deref()]
            .into_iter()
            .flatten()
            .flatten()
            .any(|r| r.eq_ignore_ascii_case("admin") || r.eq_ignore_ascii_case("staff_admin"));

    let refresh_token = token_response.refresh_token().map(openidconnect::RefreshToken::secret);
    if refresh_token.is_none()
        && !(CONFIG.is_multi_tenant() && export_only)
        && CONFIG.sso_scopes_vec().contains(&"offline_access".to_owned())
    {
        error!("Scope offline_access is present but response contain no refresh_token");
    }

    let issuer = crate::tenancy::canonical_issuer(id_claims.issuer().as_str()).to_owned();
    let subject = id_claims.subject().as_str().trim().to_owned();
    let identifier = OIDCIdentifier::new(id_claims.issuer().as_str(), id_claims.subject().as_str());

    let authenticated_user = OIDCAuthenticatedUser {
        refresh_token: refresh_token.cloned(),
        access_token: token_response.access_token().secret().clone(),
        expires_in: token_response.expires_in(),
        identifier: identifier.clone(),
        email: email.clone(),
        email_verified,
        user_name: user_name.clone(),
        org_id,
        export_only,
        issuer,
        subject,
        is_staff_admin,
    };

    if CONFIG.sso_debug_tokens() {
        debug!("Authenticated user {authenticated_user:?}");
    } else {
        debug!("Authenticated user {identifier}");
    }
    sso_auth.auth_response = Some(authenticated_user.clone());
    sso_auth.updated_at = Utc::now().naive_utc();
    sso_auth.save(conn).await?;

    Ok((sso_auth, authenticated_user))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HostedSessionPolicy {
    abs_exp: i64,
    native: bool,
}

impl HostedSessionPolicy {
    fn new(now: DateTime<Utc>, native: bool) -> Self {
        let abs_cap = if native {
            *HOSTED_NATIVE_REFRESH_ABSOLUTE
        } else {
            *HOSTED_WEB_REFRESH_ABSOLUTE
        };
        Self {
            abs_exp: (now + abs_cap).timestamp(),
            native,
        }
    }

    fn idle_cap(self) -> TimeDelta {
        if self.native {
            *HOSTED_NATIVE_REFRESH_IDLE
        } else {
            *HOSTED_WEB_REFRESH_IDLE
        }
    }

    fn abs_cap(self) -> TimeDelta {
        if self.native {
            *HOSTED_NATIVE_REFRESH_ABSOLUTE
        } else {
            *HOSTED_WEB_REFRESH_ABSOLUTE
        }
    }
}

/// Only mobile and desktop native apps using a non-web callback get the native ceiling (14 d idle / 30 d abs).
/// Browser, extension, CLI, unknown, or mismatched clients stay on the web ceiling (8 h idle / 24 h abs).
fn is_native_sso_session(device: &Device, client_id: Option<&str>, redirect_uri: &str, domain: &str) -> bool {
    let web_redirect = format!("{domain}/sso-connector.html");
    if redirect_uri == web_redirect {
        return false;
    }
    match client_id {
        Some("mobile") => matches!(
            DeviceType::from_i32(device.atype),
            DeviceType::Android | DeviceType::Ios | DeviceType::AndroidAmazon
        ),
        Some("desktop") => matches!(
            DeviceType::from_i32(device.atype),
            DeviceType::WindowsDesktop | DeviceType::MacOsDesktop | DeviceType::LinuxDesktop | DeviceType::Uwp
        ),
        _ => false,
    }
}

/// Enforces strict idle and absolute expiry boundaries for hosted multi-tenant refresh tokens.
/// Fails closed if `abs_exp` is missing or either boundary has been reached (no extra leeway).
pub fn validate_hosted_refresh_claims(refresh_claims: &auth::RefreshJwtClaims, now_ts: i64) -> ApiResult<i64> {
    if refresh_claims.sub != AuthMethod::Sso {
        err_silent!("Only SSO refresh tokens are permitted in hosted multi-tenant mode");
    }
    if refresh_claims.export_only.unwrap_or(false) {
        err_code!("Export-only sessions cannot refresh ordinary vault tokens", 403);
    }
    let Some(abs_exp) = refresh_claims.abs_exp else {
        err_silent!("Refresh token missing absolute expiry");
    };
    if now_ts >= refresh_claims.exp {
        err_silent!("Refresh token expired (idle timeout)");
    }
    if now_ts >= abs_exp {
        err_silent!("Refresh token expired (absolute session limit)");
    }
    Ok(abs_exp)
}

fn clamp_access_window(
    ap_nbf: i64,
    ap_exp: i64,
    now: DateTime<Utc>,
    multi_tenant: bool,
    abs_exp: Option<i64>,
) -> ApiResult<(i64, i64)> {
    if !multi_tenant {
        return Ok((ap_nbf, ap_exp));
    }
    let now_ts = now.timestamp();
    let mut max_exp = (now + *HOSTED_ACCESS_MAX_VALIDITY).timestamp();
    if let Some(abs_exp) = abs_exp {
        max_exp = max_exp.min(abs_exp);
    }
    let exp = ap_exp.min(max_exp);
    if exp <= now_ts {
        err_silent!("Access token has expired under hosted session ceiling");
    }
    if ap_nbf >= exp {
        err_silent!("Access token not-before exceeds hosted session ceiling");
    }
    Ok((ap_nbf, exp))
}

fn compute_refresh_window(
    idp_refresh_claims: Option<&BasicTokenClaims>,
    now: DateTime<Utc>,
    hosted_policy: Option<HostedSessionPolicy>,
) -> ApiResult<(i64, i64, Option<i64>)> {
    let now_ts = now.timestamp();
    match hosted_policy {
        None => match idp_refresh_claims {
            Some(rp) => Ok((rp.nbf(), rp.exp, None)),
            None => Ok((now_ts, (now + *DEFAULT_REFRESH_VALIDITY).timestamp(), None)),
        },
        Some(policy) => {
            let mut abs_exp = policy.abs_exp.min((now + policy.abs_cap()).timestamp());
            if let Some(rp) = idp_refresh_claims {
                abs_exp = abs_exp.min(rp.exp);
            }
            if abs_exp <= now_ts {
                err_silent!("Refresh token has reached its absolute session limit");
            }
            let mut idle_exp = (now + policy.idle_cap()).timestamp().min(abs_exp);
            let nbf = match idp_refresh_claims {
                Some(rp) => {
                    idle_exp = idle_exp.min(rp.exp);
                    rp.nbf()
                }
                None => now_ts,
            };
            if idle_exp <= now_ts {
                err_silent!("Refresh token has expired");
            }
            if nbf >= idle_exp {
                err_silent!("Refresh token not-before exceeds expiration");
            }
            Ok((nbf, idle_exp, Some(abs_exp)))
        }
    }
}

fn refresh_hosted_access_only_window(exp: i64, abs_exp: i64, now: DateTime<Utc>) -> ApiResult<i64> {
    let clamped_exp = exp.min(abs_exp).min((now + *HOSTED_ACCESS_MAX_VALIDITY).timestamp());
    let exp_limit = (now + *BW_EXPIRATION).timestamp();
    if clamped_exp < exp_limit {
        err_silent!("Access token is close to expiration but we have no refresh token");
    }
    Ok(clamped_exp)
}

fn decode_access_window(access_token: &str, expires_in: Option<Duration>, now: DateTime<Utc>) -> ApiResult<(i64, i64)> {
    match (decode_token_claims("access_token", access_token), expires_in) {
        (Ok(ap), _) => Ok((ap.nbf(), ap.exp)),
        (Err(_), Some(exp)) => {
            let exp_ts = TimeDelta::from_std(exp)
                .ok()
                .and_then(|delta| now.checked_add_signed(delta))
                .map_or(i64::MAX, |dt| dt.timestamp());
            Ok((now.timestamp(), exp_ts))
        }
        _ => err!("Non jwt access_token and empty expires_in"),
    }
}

struct SsoTokenInput {
    access_nbf: i64,
    access_exp: i64,
    access_token: String,
    refresh_token: Option<(String, Option<BasicTokenClaims>)>,
    client_id: Option<String>,
    now: DateTime<Utc>,
    multi_tenant: bool,
    export_only: bool,
    hosted_policy: Option<HostedSessionPolicy>,
}

fn build_sso_auth_tokens(device: &Device, user: &User, input: SsoTokenInput) -> ApiResult<AuthTokens> {
    let SsoTokenInput {
        access_nbf,
        access_exp,
        access_token,
        refresh_token,
        client_id,
        now,
        multi_tenant,
        export_only,
        hosted_policy,
    } = input;

    let refresh_token = if multi_tenant && export_only {
        None
    } else {
        refresh_token
    };

    let (rt_nbf, rt_exp, rt_abs_exp, rt_native, token, access_abs_cap) =
        if let Some((rt, idp_rt_claims)) = refresh_token {
            let policy = if multi_tenant {
                let Some(policy) = hosted_policy else {
                    err!("Hosted refresh token missing session ceiling policy");
                };
                Some(policy)
            } else {
                None
            };
            let (nbf, exp, abs_exp) = compute_refresh_window(idp_rt_claims.as_ref(), now, policy)?;
            let native_flag = policy.and_then(|p| p.native.then_some(true));
            if idp_rt_claims.is_some() {
                debug!("Refresh_payload: {idp_rt_claims:?}");
            } else {
                debug!("Non jwt refresh_token (expiration set to {exp})");
            }
            (nbf, exp, abs_exp, native_flag, TokenWrapper::Refresh(rt), abs_exp)
        } else {
            debug!("No refresh_token present");
            let access_cap = hosted_policy.map(|p| p.abs_exp);
            let (acc_nbf, acc_exp) = clamp_access_window(access_nbf, access_exp, now, multi_tenant, access_cap)?;
            let abs_exp = multi_tenant.then_some(acc_exp);
            let mut access_claims =
                auth::LoginJwtClaims::new(device, user, acc_nbf, acc_exp, AuthMethod::Sso.scope_vec(), client_id, now);
            if multi_tenant && export_only {
                access_claims.export_only = Some(true);
            }
            let refresh_claims = auth::RefreshJwtClaims {
                nbf: access_claims.nbf,
                exp: access_claims.exp,
                iss: auth::JWT_LOGIN_ISSUER.to_string(),
                sub: AuthMethod::Sso,
                device_token: device.refresh_token.clone(),
                token: Some(TokenWrapper::Access(access_token)),
                tid: access_claims.tid.clone(),
                export_only: access_claims.export_only,
                abs_exp,
                native_session: None,
            };
            return Ok(AuthTokens {
                refresh_claims,
                access_claims,
            });
        };

    let (acc_nbf, acc_exp) = clamp_access_window(access_nbf, access_exp, now, multi_tenant, access_abs_cap)?;
    let mut access_claims =
        auth::LoginJwtClaims::new(device, user, acc_nbf, acc_exp, AuthMethod::Sso.scope_vec(), client_id, now);
    if multi_tenant && export_only {
        access_claims.export_only = Some(true);
    }

    let refresh_claims = auth::RefreshJwtClaims {
        nbf: rt_nbf,
        exp: rt_exp,
        iss: auth::JWT_LOGIN_ISSUER.to_string(),
        sub: AuthMethod::Sso,
        device_token: device.refresh_token.clone(),
        token: Some(token),
        tid: access_claims.tid.clone(),
        export_only: access_claims.export_only,
        abs_exp: rt_abs_exp,
        native_session: rt_native,
    };

    Ok(AuthTokens {
        refresh_claims,
        access_claims,
    })
}

// User has passed 2FA flow we can delete auth info from database
pub async fn redeem(
    device: &Device,
    user: &User,
    client_id: Option<String>,
    sso_user: Option<SsoUser>,
    sso_auth: SsoAuth,
    auth_user: OIDCAuthenticatedUser,
    conn: &DbConn,
) -> ApiResult<AuthTokens> {
    let redirect_uri = sso_auth.redirect_uri.clone();
    sso_auth.delete(conn).await?;

    if sso_user.is_none() {
        let user_sso = SsoUser {
            user_uuid: user.uuid.clone(),
            identifier: auth_user.identifier.clone(),
            tenant_id: user.tenant_id.clone(),
        };
        user_sso.save(conn).await?;
    }

    let multi_tenant = CONFIG.is_multi_tenant();
    if !multi_tenant && CONFIG.sso_auth_only_not_session() {
        return Ok(AuthTokens::new(device, user, AuthMethod::Sso, client_id));
    }

    let now = Utc::now();
    let (access_nbf, access_exp) = decode_access_window(&auth_user.access_token, auth_user.expires_in, now)?;
    let hosted_policy = if multi_tenant && !auth_user.export_only {
        let native = is_native_sso_session(device, client_id.as_deref(), &redirect_uri, &CONFIG.domain());
        Some(HostedSessionPolicy::new(now, native))
    } else {
        None
    };
    let refresh_token = auth_user.refresh_token.map(|rt| {
        let claims = decode_token_claims("refresh_token", &rt).ok();
        (rt, claims)
    });

    build_sso_auth_tokens(
        device,
        user,
        SsoTokenInput {
            access_nbf,
            access_exp,
            access_token: auth_user.access_token,
            refresh_token,
            client_id,
            now,
            multi_tenant,
            export_only: auth_user.export_only,
            hosted_policy,
        },
    )
}

// We always return a refresh_token (with no refresh_token some secrets are not displayed in the web front).
// If there is no SSO refresh_token, we keep the access_token to be able to call user_info to check for validity
fn create_auth_tokens_with_policy(
    device: &Device,
    user: &User,
    client_id: Option<String>,
    refresh_token: Option<String>,
    access_token: String,
    expires_in: Option<Duration>,
    hosted_policy: Option<HostedSessionPolicy>,
) -> ApiResult<AuthTokens> {
    let multi_tenant = CONFIG.is_multi_tenant();
    if !multi_tenant && CONFIG.sso_auth_only_not_session() {
        return Ok(AuthTokens::new(device, user, AuthMethod::Sso, client_id));
    }

    let now = Utc::now();
    let (access_nbf, access_exp) = decode_access_window(&access_token, expires_in, now)?;
    let refresh_token = refresh_token.map(|rt| {
        let claims = decode_token_claims("refresh_token", &rt).ok();
        (rt, claims)
    });

    build_sso_auth_tokens(
        device,
        user,
        SsoTokenInput {
            access_nbf,
            access_exp,
            access_token,
            refresh_token,
            client_id,
            now,
            multi_tenant,
            export_only: false,
            hosted_policy,
        },
    )
}

// This endpoint is called in two case
//  - the session is close to expiration we will try to extend it
//  - the user is going to make an action and we check that the session is still valid
pub async fn exchange_refresh_token(
    device: &Device,
    user: &User,
    client_id: Option<String>,
    refresh_claims: auth::RefreshJwtClaims,
) -> ApiResult<AuthTokens> {
    let multi_tenant = CONFIG.is_multi_tenant();
    let now = Utc::now();
    let hosted_policy = if multi_tenant {
        let abs_exp = validate_hosted_refresh_claims(&refresh_claims, now.timestamp())?;
        // Require both the original signed session class and the stored device type to be native.
        let native = refresh_claims.native_session.unwrap_or(false) && device.is_native_device();
        let policy = HostedSessionPolicy {
            abs_exp,
            native,
        };
        let clamped_abs = policy.abs_exp.min((now + policy.abs_cap()).timestamp());
        if clamped_abs <= now.timestamp() {
            err_silent!("Refresh token has reached its absolute session limit");
        }
        Some(HostedSessionPolicy {
            abs_exp: clamped_abs,
            native,
        })
    } else {
        None
    };

    let exp = refresh_claims.exp;
    match refresh_claims.token {
        Some(TokenWrapper::Refresh(refresh_token)) => {
            // Use new refresh_token if returned
            let (new_refresh_token, access_token, expires_in) =
                Client::exchange_refresh_token(refresh_token.clone()).await?;

            create_auth_tokens_with_policy(
                device,
                user,
                client_id,
                new_refresh_token.or(Some(refresh_token)),
                access_token,
                expires_in,
                hosted_policy,
            )
        }
        Some(TokenWrapper::Access(access_token)) => {
            let now = Utc::now();
            let next_exp = if let Some(policy) = hosted_policy {
                refresh_hosted_access_only_window(exp, policy.abs_exp, now)?
            } else {
                let exp_limit = (now + *BW_EXPIRATION).timestamp();
                if exp < exp_limit {
                    err_silent!("Access token is close to expiration but we have no refresh token")
                }
                exp
            };

            Client::check_validity(access_token.clone()).await?;

            build_sso_auth_tokens(
                device,
                user,
                SsoTokenInput {
                    access_nbf: now.timestamp(),
                    access_exp: next_exp,
                    access_token,
                    refresh_token: None,
                    client_id,
                    now,
                    multi_tenant,
                    export_only: false,
                    hosted_policy,
                },
            )
        }
        None => err!("No token present while in SSO"),
    }
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, TimeDelta, Utc};

    use super::{
        BasicTokenClaims, HostedSessionPolicy, OIDCIdentifier, SsoTokenInput, build_sso_auth_tokens,
        is_native_sso_session, refresh_hosted_access_only_window, validate_hosted_refresh_claims,
    };
    use crate::{
        auth::{
            AuthMethod, DEFAULT_REFRESH_VALIDITY, HOSTED_ACCESS_MAX_VALIDITY, HOSTED_NATIVE_REFRESH_ABSOLUTE,
            HOSTED_NATIVE_REFRESH_IDLE, HOSTED_WEB_REFRESH_ABSOLUTE, HOSTED_WEB_REFRESH_IDLE, TokenWrapper,
        },
        db::models::{Device, DeviceId, DeviceType, User},
    };

    fn test_user(tenant_id: Option<&str>) -> User {
        let mut user = User::new("alice@example.test", Some("Alice".to_owned()));
        user.tenant_id = tenant_id.map(str::to_owned);
        user
    }

    fn test_device(user: &User, device_type: DeviceType) -> Device {
        Device::new(DeviceId::from("dev-1".to_owned()), user.uuid.clone(), "device".to_owned(), device_type as i32)
    }

    fn t(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap()
    }

    #[test]
    fn single_tenant_identifier_keeps_upstream_format() {
        assert_eq!(OIDCIdentifier::new("https://id.example/", "sub").to_string(), "https://id.example//sub");
        assert_eq!(OIDCIdentifier::new("https://id.example", "sub").to_string(), "https://id.example/sub");
    }

    #[test]
    fn hosted_web_refresh_caps_idle_slide_and_absolute_boundary() {
        let user = test_user(Some("org-1"));
        let device = test_device(&user, DeviceType::FirefoxBrowser);
        let t0 = t(0);
        let policy = HostedSessionPolicy::new(t0, false);

        // Initial sign-in with opaque KyIdentity refresh token + oversized 2 h access token.
        let initial = build_sso_auth_tokens(
            &device,
            &user,
            SsoTokenInput {
                access_nbf: t0.timestamp(),
                access_exp: (t0 + TimeDelta::try_hours(2).unwrap()).timestamp(),
                access_token: "at-1".to_owned(),
                refresh_token: Some(("rt-opaque-1".to_owned(), None)),
                client_id: Some("web".to_owned()),
                now: t0,
                multi_tenant: true,
                export_only: false,
                hosted_policy: Some(policy),
            },
        )
        .unwrap();

        assert_eq!(initial.access_claims.exp, (t0 + *HOSTED_ACCESS_MAX_VALIDITY).timestamp());
        assert_eq!(initial.refresh_claims.exp, (t0 + *HOSTED_WEB_REFRESH_IDLE).timestamp());
        assert_eq!(initial.refresh_claims.abs_exp, Some((t0 + *HOSTED_WEB_REFRESH_ABSOLUTE).timestamp()));
        assert_eq!(initial.refresh_claims.native_session, None);
        assert!(matches!(initial.refresh_claims.token, Some(TokenWrapper::Refresh(ref s)) if s == "rt-opaque-1"));

        // Idle expiry exact boundary: valid 1 s before 8 h, refused at exactly 8 h.
        let idle_boundary = (t0 + *HOSTED_WEB_REFRESH_IDLE).timestamp();
        assert!(validate_hosted_refresh_claims(&initial.refresh_claims, idle_boundary - 1).is_ok());
        assert!(validate_hosted_refresh_claims(&initial.refresh_claims, idle_boundary).is_err());

        // Active refresh at t = 5 h slides idle to t = 13 h while keeping abs_exp fixed at t = 24 h.
        let t5 = t(5 * 3600);
        let abs = validate_hosted_refresh_claims(&initial.refresh_claims, t5.timestamp()).unwrap();
        let after_t5 = build_sso_auth_tokens(
            &device,
            &user,
            SsoTokenInput {
                access_nbf: t5.timestamp(),
                access_exp: (t5 + TimeDelta::try_minutes(15).unwrap()).timestamp(),
                access_token: "at-2".to_owned(),
                refresh_token: Some(("rt-opaque-2".to_owned(), None)),
                client_id: Some("web".to_owned()),
                now: t5,
                multi_tenant: true,
                export_only: false,
                hosted_policy: Some(HostedSessionPolicy {
                    abs_exp: abs,
                    native: false,
                }),
            },
        )
        .unwrap();
        assert_eq!(after_t5.refresh_claims.exp, (t5 + *HOSTED_WEB_REFRESH_IDLE).timestamp());
        assert_eq!(after_t5.refresh_claims.abs_exp, Some((t0 + *HOSTED_WEB_REFRESH_ABSOLUTE).timestamp()));

        // Active refresh at t = 12 h slides idle to t = 20 h, then refresh at t = 19 h clamps to abs_exp (24 h).
        let t12 = t(12 * 3600);
        let abs_at_12 = validate_hosted_refresh_claims(&after_t5.refresh_claims, t12.timestamp()).unwrap();
        let after_t12 = build_sso_auth_tokens(
            &device,
            &user,
            SsoTokenInput {
                access_nbf: t12.timestamp(),
                access_exp: (t12 + TimeDelta::try_minutes(15).unwrap()).timestamp(),
                access_token: "at-3".to_owned(),
                refresh_token: Some(("rt-opaque-3".to_owned(), None)),
                client_id: Some("web".to_owned()),
                now: t12,
                multi_tenant: true,
                export_only: false,
                hosted_policy: Some(HostedSessionPolicy {
                    abs_exp: abs_at_12,
                    native: false,
                }),
            },
        )
        .unwrap();
        assert_eq!(after_t12.refresh_claims.exp, (t12 + *HOSTED_WEB_REFRESH_IDLE).timestamp());

        let t19 = t(19 * 3600);
        let abs_at_19 = validate_hosted_refresh_claims(&after_t12.refresh_claims, t19.timestamp()).unwrap();
        let after_t19 = build_sso_auth_tokens(
            &device,
            &user,
            SsoTokenInput {
                access_nbf: t19.timestamp(),
                access_exp: (t19 + TimeDelta::try_minutes(15).unwrap()).timestamp(),
                access_token: "at-4".to_owned(),
                refresh_token: Some(("rt-opaque-4".to_owned(), None)),
                client_id: Some("web".to_owned()),
                now: t19,
                multi_tenant: true,
                export_only: false,
                hosted_policy: Some(HostedSessionPolicy {
                    abs_exp: abs_at_19,
                    native: false,
                }),
            },
        )
        .unwrap();
        assert_eq!(after_t19.refresh_claims.exp, (t0 + *HOSTED_WEB_REFRESH_ABSOLUTE).timestamp());
        assert_eq!(after_t19.refresh_claims.abs_exp, Some((t0 + *HOSTED_WEB_REFRESH_ABSOLUTE).timestamp()));

        // Refresh 2 minutes before the 24 h cap clamps even the 15-minute access token to 24 h.
        let t_near_end = t(24 * 3600 - 120);
        let near_end = build_sso_auth_tokens(
            &device,
            &user,
            SsoTokenInput {
                access_nbf: t_near_end.timestamp(),
                access_exp: (t_near_end + TimeDelta::try_minutes(15).unwrap()).timestamp(),
                access_token: "at-5".to_owned(),
                refresh_token: Some(("rt-opaque-5".to_owned(), None)),
                client_id: Some("web".to_owned()),
                now: t_near_end,
                multi_tenant: true,
                export_only: false,
                hosted_policy: Some(HostedSessionPolicy {
                    abs_exp: abs_at_19,
                    native: false,
                }),
            },
        )
        .unwrap();
        assert_eq!(near_end.access_claims.exp, (t0 + *HOSTED_WEB_REFRESH_ABSOLUTE).timestamp());

        // Absolute expiry exact boundary: valid 1 s before 24 h, refused at exactly 24 h.
        let abs_boundary = (t0 + *HOSTED_WEB_REFRESH_ABSOLUTE).timestamp();
        assert!(validate_hosted_refresh_claims(&after_t19.refresh_claims, abs_boundary - 1).is_ok());
        assert!(validate_hosted_refresh_claims(&after_t19.refresh_claims, abs_boundary).is_err());
    }

    #[test]
    fn hosted_native_refresh_caps_at_14d_idle_and_30d_absolute() {
        let user = test_user(Some("org-1"));
        let device = test_device(&user, DeviceType::Android);
        let t0 = t(0);
        let native = is_native_sso_session(&device, Some("mobile"), "bitwarden://sso-callback", "https://vault.test");
        assert!(native);

        let initial = build_sso_auth_tokens(
            &device,
            &user,
            SsoTokenInput {
                access_nbf: t0.timestamp(),
                access_exp: (t0 + TimeDelta::try_minutes(15).unwrap()).timestamp(),
                access_token: "at-mob-1".to_owned(),
                refresh_token: Some(("rt-mob-1".to_owned(), None)),
                client_id: Some("mobile".to_owned()),
                now: t0,
                multi_tenant: true,
                export_only: false,
                hosted_policy: Some(HostedSessionPolicy::new(t0, native)),
            },
        )
        .unwrap();

        assert_eq!(initial.refresh_claims.exp, (t0 + *HOSTED_NATIVE_REFRESH_IDLE).timestamp());
        assert_eq!(initial.refresh_claims.abs_exp, Some((t0 + *HOSTED_NATIVE_REFRESH_ABSOLUTE).timestamp()));
        assert_eq!(initial.refresh_claims.native_session, Some(true));

        // Idle boundary at 14 d.
        let idle_boundary = (t0 + *HOSTED_NATIVE_REFRESH_IDLE).timestamp();
        assert!(validate_hosted_refresh_claims(&initial.refresh_claims, idle_boundary - 1).is_ok());
        assert!(validate_hosted_refresh_claims(&initial.refresh_claims, idle_boundary).is_err());

        // Active refresh at day 10 slides idle to day 24; refresh at day 20 clamps idle to day 30 absolute cap.
        let t10d = t(10 * 86_400);
        let abs_10 = validate_hosted_refresh_claims(&initial.refresh_claims, t10d.timestamp()).unwrap();
        let after_10d = build_sso_auth_tokens(
            &device,
            &user,
            SsoTokenInput {
                access_nbf: t10d.timestamp(),
                access_exp: (t10d + TimeDelta::try_minutes(15).unwrap()).timestamp(),
                access_token: "at-mob-2".to_owned(),
                refresh_token: Some(("rt-mob-2".to_owned(), None)),
                client_id: Some("mobile".to_owned()),
                now: t10d,
                multi_tenant: true,
                export_only: false,
                hosted_policy: Some(HostedSessionPolicy {
                    abs_exp: abs_10,
                    native: true,
                }),
            },
        )
        .unwrap();
        assert_eq!(after_10d.refresh_claims.exp, (t10d + *HOSTED_NATIVE_REFRESH_IDLE).timestamp());

        let t20d = t(20 * 86_400);
        let abs = validate_hosted_refresh_claims(&after_10d.refresh_claims, t20d.timestamp()).unwrap();
        let after_20d = build_sso_auth_tokens(
            &device,
            &user,
            SsoTokenInput {
                access_nbf: t20d.timestamp(),
                access_exp: (t20d + TimeDelta::try_minutes(15).unwrap()).timestamp(),
                access_token: "at-mob-3".to_owned(),
                refresh_token: Some(("rt-mob-3".to_owned(), None)),
                client_id: Some("mobile".to_owned()),
                now: t20d,
                multi_tenant: true,
                export_only: false,
                hosted_policy: Some(HostedSessionPolicy {
                    abs_exp: abs,
                    native: true,
                }),
            },
        )
        .unwrap();
        assert_eq!(after_20d.refresh_claims.exp, (t0 + *HOSTED_NATIVE_REFRESH_ABSOLUTE).timestamp());

        let abs_boundary = (t0 + *HOSTED_NATIVE_REFRESH_ABSOLUTE).timestamp();
        assert!(validate_hosted_refresh_claims(&after_20d.refresh_claims, abs_boundary - 1).is_ok());
        assert!(validate_hosted_refresh_claims(&after_20d.refresh_claims, abs_boundary).is_err());
    }

    #[test]
    fn native_session_classification_refuses_web_spoofing() {
        let user = test_user(Some("org-1"));
        let android = test_device(&user, DeviceType::Android);
        let linux = test_device(&user, DeviceType::LinuxDesktop);
        let chrome = test_device(&user, DeviceType::ChromeBrowser);
        let ext = test_device(&user, DeviceType::ChromeExtension);
        let cli = test_device(&user, DeviceType::LinuxCLI);
        let domain = "https://vault.krotri.app";
        let web_cb = "https://vault.krotri.app/sso-connector.html";

        assert!(is_native_sso_session(&android, Some("mobile"), "bitwarden://sso-callback", domain));
        assert!(is_native_sso_session(&linux, Some("desktop"), "http://localhost:8065", domain));
        // Web callback never gets native TTL even if client claims mobile/Android on /token.
        assert!(!is_native_sso_session(&android, Some("mobile"), web_cb, domain));
        assert!(!is_native_sso_session(&linux, Some("desktop"), web_cb, domain));
        // Browser, extension, CLI, and mismatched client_id stay on web TTL.
        assert!(!is_native_sso_session(&chrome, Some("web"), web_cb, domain));
        assert!(!is_native_sso_session(&chrome, Some("mobile"), "bitwarden://sso-callback", domain));
        assert!(!is_native_sso_session(&ext, Some("browser"), web_cb, domain));
        assert!(!is_native_sso_session(&cli, Some("cli"), "http://localhost:8065", domain));
    }

    #[test]
    fn hosted_never_loosens_shorter_idp_tokens_and_clamps_longer_jwt_refresh() {
        let user = test_user(Some("org-1"));
        let device = test_device(&user, DeviceType::ChromeBrowser);
        let t0 = t(0);

        // Shorter IdP tokens (5 min access, 4 h JWT refresh) stay shorter.
        let shorter = build_sso_auth_tokens(
            &device,
            &user,
            SsoTokenInput {
                access_nbf: t0.timestamp(),
                access_exp: (t0 + TimeDelta::try_minutes(5).unwrap()).timestamp(),
                access_token: "at-short".to_owned(),
                refresh_token: Some((
                    "rt-jwt-short".to_owned(),
                    Some(BasicTokenClaims {
                        iat: Some(t0.timestamp()),
                        nbf: Some(t0.timestamp()),
                        exp: (t0 + TimeDelta::try_hours(4).unwrap()).timestamp(),
                    }),
                )),
                client_id: Some("web".to_owned()),
                now: t0,
                multi_tenant: true,
                export_only: false,
                hosted_policy: Some(HostedSessionPolicy::new(t0, false)),
            },
        )
        .unwrap();
        assert_eq!(shorter.access_claims.exp, (t0 + TimeDelta::try_minutes(5).unwrap()).timestamp());
        assert_eq!(shorter.refresh_claims.exp, (t0 + TimeDelta::try_hours(4).unwrap()).timestamp());
        assert_eq!(shorter.refresh_claims.abs_exp, Some((t0 + TimeDelta::try_hours(4).unwrap()).timestamp()));

        // Longer 7-day JWT refresh token is still clamped to 8 h idle / 24 h abs.
        let longer = build_sso_auth_tokens(
            &device,
            &user,
            SsoTokenInput {
                access_nbf: t0.timestamp(),
                access_exp: (t0 + TimeDelta::try_hours(2).unwrap()).timestamp(),
                access_token: "at-long".to_owned(),
                refresh_token: Some((
                    "rt-jwt-long".to_owned(),
                    Some(BasicTokenClaims {
                        iat: Some(t0.timestamp()),
                        nbf: Some(t0.timestamp()),
                        exp: (t0 + TimeDelta::try_days(7).unwrap()).timestamp(),
                    }),
                )),
                client_id: Some("web".to_owned()),
                now: t0,
                multi_tenant: true,
                export_only: false,
                hosted_policy: Some(HostedSessionPolicy::new(t0, false)),
            },
        )
        .unwrap();
        assert_eq!(longer.access_claims.exp, (t0 + *HOSTED_ACCESS_MAX_VALIDITY).timestamp());
        assert_eq!(longer.refresh_claims.exp, (t0 + *HOSTED_WEB_REFRESH_IDLE).timestamp());
        assert_eq!(longer.refresh_claims.abs_exp, Some((t0 + *HOSTED_WEB_REFRESH_ABSOLUTE).timestamp()));
    }

    #[test]
    fn hosted_export_only_drops_refresh_and_refuses_refresh_grant() {
        let user = test_user(Some("org-1"));
        let device = test_device(&user, DeviceType::FirefoxBrowser);
        let t0 = t(0);

        let export = build_sso_auth_tokens(
            &device,
            &user,
            SsoTokenInput {
                access_nbf: t0.timestamp(),
                access_exp: (t0 + TimeDelta::try_hours(2).unwrap()).timestamp(),
                access_token: "at-export".to_owned(),
                // Even if an IdP sent a refresh token on an export-only login, Vault drops it.
                refresh_token: Some(("rt-should-drop".to_owned(), None)),
                client_id: Some("web".to_owned()),
                now: t0,
                multi_tenant: true,
                export_only: true,
                hosted_policy: None,
            },
        )
        .unwrap();

        assert_eq!(export.access_claims.export_only, Some(true));
        assert_eq!(export.refresh_claims.export_only, Some(true));
        // Capped to <= 15 min (strictly <= 1 h export-only ceiling).
        assert_eq!(export.access_claims.exp, (t0 + *HOSTED_ACCESS_MAX_VALIDITY).timestamp());
        assert!(matches!(export.refresh_claims.token, Some(TokenWrapper::Access(_))));
        assert!(validate_hosted_refresh_claims(&export.refresh_claims, t0.timestamp()).is_err());
    }

    #[test]
    fn hosted_refresh_validation_fails_closed_without_abs_exp_or_non_sso() {
        let user = test_user(Some("org-1"));
        let device = test_device(&user, DeviceType::ChromeBrowser);
        let t0 = t(0);
        let mut claims = build_sso_auth_tokens(
            &device,
            &user,
            SsoTokenInput {
                access_nbf: t0.timestamp(),
                access_exp: (t0 + TimeDelta::try_minutes(15).unwrap()).timestamp(),
                access_token: "at-1".to_owned(),
                refresh_token: Some(("rt-1".to_owned(), None)),
                client_id: Some("web".to_owned()),
                now: t0,
                multi_tenant: true,
                export_only: false,
                hosted_policy: Some(HostedSessionPolicy::new(t0, false)),
            },
        )
        .unwrap()
        .refresh_claims;

        claims.abs_exp = None;
        assert!(validate_hosted_refresh_claims(&claims, t0.timestamp()).is_err());

        claims.abs_exp = Some((t0 + TimeDelta::try_hours(24).unwrap()).timestamp());
        claims.sub = AuthMethod::Password;
        assert!(validate_hosted_refresh_claims(&claims, t0.timestamp()).is_err());
    }

    #[test]
    fn hosted_access_only_refresh_does_not_slide_and_stops_within_bw_window() {
        let t0 = t(0);
        let exp = (t0 + TimeDelta::try_minutes(15).unwrap()).timestamp();
        // At t = 9 m (6 m remaining > 5 m BW_EXPIRATION): accepted, unchanged exp.
        assert_eq!(refresh_hosted_access_only_window(exp, exp, t(9 * 60)).unwrap(), exp);
        // At t = 10 m + 1 s (< 5 m remaining): refused.
        assert!(refresh_hosted_access_only_window(exp, exp, t(10 * 60 + 1)).is_err());
    }

    #[test]
    fn single_tenant_sso_keeps_upstream_30d_and_unclamped_access() {
        let user = test_user(None);
        let device = test_device(&user, DeviceType::FirefoxBrowser);
        let t0 = t(0);

        let tokens = build_sso_auth_tokens(
            &device,
            &user,
            SsoTokenInput {
                access_nbf: t0.timestamp(),
                access_exp: (t0 + TimeDelta::try_hours(2).unwrap()).timestamp(),
                access_token: "at-single".to_owned(),
                refresh_token: Some(("rt-single-opaque".to_owned(), None)),
                client_id: Some("web".to_owned()),
                now: t0,
                multi_tenant: false,
                export_only: false,
                hosted_policy: None,
            },
        )
        .unwrap();

        assert_eq!(tokens.access_claims.exp, (t0 + TimeDelta::try_hours(2).unwrap()).timestamp());
        assert_eq!(tokens.refresh_claims.exp, (t0 + *DEFAULT_REFRESH_VALIDITY).timestamp());
        assert_eq!(tokens.refresh_claims.abs_exp, None);
        assert_eq!(tokens.refresh_claims.native_session, None);
    }
}
