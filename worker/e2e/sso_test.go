package e2e

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// KyIdentity as the OIDC provider: discovery, authorization code with PKCE, userinfo.
// ID tokens are signed with the JWKS key (k1) the worker also verifies logout tokens with.

type oidcGrant struct {
	claims        map[string]any
	nonce         string
	challenge     string
	redirectURI   string
	authorizedFor string // client_id
}

// signIn queues the claims KyIdentity puts in the next sign-in's ID token and userinfo.
func (k *kyid) signIn(claims map[string]any) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.signIns = append(k.signIns, claims)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (k *kyid) oidcRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{
			"issuer":                                issuer,
			"authorization_endpoint":                k.authorizeBase() + "/authorize",
			"token_endpoint":                        issuer + "/token",
			"userinfo_endpoint":                     issuer + "/userinfo",
			"jwks_uri":                              issuer + "/.well-known/jwks.json",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
			"code_challenge_methods_supported":      []string{"S256"},
		})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		k.mu.Lock()
		defer k.mu.Unlock()
		if q.Get("client_id") != clientID || q.Get("response_type") != "code" || len(k.signIns) == 0 {
			writeJSON(w, 400, map[string]string{"error": "invalid_request"})
			return
		}
		code := randHex(16)
		k.codes[code] = oidcGrant{claims: k.signIns[0], nonce: q.Get("nonce"), challenge: q.Get("code_challenge"),
			redirectURI: q.Get("redirect_uri"), authorizedFor: q.Get("client_id")}
		k.signIns = k.signIns[1:]
		back, _ := url.Parse(q.Get("redirect_uri"))
		v := back.Query()
		v.Set("code", code)
		v.Set("state", q.Get("state"))
		back.RawQuery = v.Encode()
		http.Redirect(w, r, back.String(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		id, sec, ok := r.BasicAuth()
		if !ok || id != clientID || sec != clientSecret || r.ParseForm() != nil {
			writeJSON(w, 401, map[string]string{"error": "invalid_client"})
			return
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			g, ok := k.codes[r.PostForm.Get("code")]
			delete(k.codes, r.PostForm.Get("code"))
			sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if !ok || g.redirectURI != r.PostForm.Get("redirect_uri") ||
				(g.challenge != "" && g.challenge != b64(sum[:])) {
				writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
				return
			}
			now := time.Now().Unix()
			claims := map[string]any{"iss": issuer, "aud": g.authorizedFor, "iat": now, "exp": now + 900, "nonce": g.nonce}
			for key, v := range g.claims {
				claims[key] = v
			}
			at := randHex(24)
			k.access[at] = g.claims
			res := map[string]any{
				"access_token": at, "token_type": "Bearer", "expires_in": 900,
				"id_token": signRS256(k.logoutKey, map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"}, claims),
			}
			if expOnly, _ := g.claims["export_only"].(bool); !expOnly {
				rt := randHex(32)
				k.refreshes[rt] = g.claims
				res["refresh_token"] = rt
			}
			writeJSON(w, 200, res)
		case "refresh_token":
			oldRT := r.PostForm.Get("refresh_token")
			claims, ok := k.refreshes[oldRT]
			if !ok {
				writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
				return
			}
			delete(k.refreshes, oldRT)
			at := randHex(24)
			newRT := randHex(32)
			k.access[at] = claims
			k.refreshes[newRT] = claims
			writeJSON(w, 200, map[string]any{
				"access_token": at, "token_type": "Bearer", "expires_in": 900,
				"refresh_token": newRT,
			})
		default:
			writeJSON(w, 400, map[string]string{"error": "unsupported_grant_type"})
		}
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		k.mu.Lock()
		claims, ok := k.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		k.mu.Unlock()
		if !ok {
			writeJSON(w, 401, map[string]string{"error": "invalid_token"})
			return
		}
		writeJSON(w, 200, claims)
	})
}

// ---------------------------------------------------------------------------
// The web client's side of SSO sign-in, against a replica.

// noRedirect is httpc without redirect following, so each hop of the flow is visible.
var noRedirect = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}}

const webRedirect = domain + "/sso-connector.html"

// ssoSignIn runs the web client's SSO sign-in on base for a KyIdentity user with claims:
// /identity/connect/authorize, KyIdentity's /authorize, the vault's oidc-signin callback,
// then the authorization_code grant. It returns the token endpoint's answer.
func (e *env) ssoSignIn(t *testing.T, base string, claims map[string]any, device string) resp {
	t.Helper()
	return e.ssoSignInAs(t, base, claims, device, "web", webRedirect, "10")
}

func (e *env) ssoSignInAs(t *testing.T, base string, claims map[string]any, device, client, redirect, deviceType string) resp {
	t.Helper()
	e.kyid.signIn(claims)
	verifier := randHex(32)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {client}, "redirect_uri": {redirect}, "response_type": {"code"},
		"scope": {"api offline_access"}, "state": {"client-" + randHex(8)},
		"code_challenge": {b64(sum[:])}, "code_challenge_method": {"S256"}}
	hop := func(u string, cookie string) *http.Response {
		t.Helper()
		req, err := http.NewRequest("GET", u, nil)
		must(t, err)
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		res, err := noRedirect.Do(req)
		must(t, err)
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode/100 != 3 {
			t.Fatalf("GET %s: want a redirect, got %d %s", u, res.StatusCode, body)
		}
		return res
	}
	// The vault sends the browser to KyIdentity and binds the flow to a cookie.
	res := hop(base+"/identity/connect/authorize?"+q.Encode(), "")
	var cookie string
	for _, c := range res.Cookies() {
		// Plain HTTP to the replica, yet hosted always marks the cookie Secure (L8).
		if !c.Secure {
			t.Fatalf("binding cookie %s is not Secure", c.Name)
		}
		cookie = c.Name + "=" + c.Value
	}
	toIdP, err := url.Parse(res.Header.Get("Location"))
	must(t, err)
	if !strings.HasPrefix(toIdP.String(), issuer+"/authorize?") {
		t.Fatalf("authorize redirected to %s, want %s/authorize", toIdP, issuer)
	}
	// KyIdentity answers on the vault's public DOMAIN; this test reaches both by loopback.
	back, err := url.Parse(hop(kyidURL+"/authorize?"+toIdP.RawQuery, "").Header.Get("Location"))
	must(t, err)
	if !strings.HasPrefix(back.String(), domain+"/identity/connect/oidc-signin?") {
		t.Fatalf("KyIdentity redirected to %s", back)
	}
	toClient, err := url.Parse(hop(base+back.RequestURI(), cookie).Header.Get("Location"))
	must(t, err)
	code := toClient.Query().Get("code")
	wantPrefix := redirect
	if u, err := url.Parse(redirect); err == nil && u.Path == "" {
		wantPrefix += "/"
	}
	if !strings.HasPrefix(toClient.String(), wantPrefix+"?") || code == "" {
		t.Fatalf("oidc-signin redirected to %s", toClient)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
		"client_id": {client}, "redirect_uri": {redirect}, "scope": {"api offline_access"},
		"device_identifier": {device}, "device_name": {"e2e"}, "device_type": {deviceType}}
	return call(t, "POST", base+"/identity/connect/token",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(form.Encode()))
}

// ssoSignInKeyring runs the hosted keyring web SSO sign-in flow through
// POST /identity/connect/authorize/keyring with a canonical X-Wing keyring_pk.
func (e *env) ssoSignInKeyring(t *testing.T, base string, claims map[string]any, device string) resp {
	t.Helper()
	pkBytes := make([]byte, 1216)
	pkBytes[1215] = 1
	keyringPK := b64(pkBytes)
	orgID, _ := claims["org_id"].(string)
	e.kyid.signIn(with(claims, "keyring_handoff", map[string]any{"delivered": true, "org_id": orgID}))

	verifier := randHex(32)
	sum := sha256.Sum256([]byte(verifier))
	startForm := url.Values{"client_id": {"web"}, "redirect_uri": {webRedirect}, "response_type": {"code"},
		"scope": {"api offline_access"}, "state": {"client-" + randHex(8)},
		"code_challenge": {b64(sum[:])}, "code_challenge_method": {"S256"}, "keyring_pk": {keyringPK}}
	req, err := http.NewRequest("POST", base+"/identity/connect/authorize/keyring", strings.NewReader(startForm.Encode()))
	must(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := noRedirect.Do(req)
	must(t, err)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("POST /identity/connect/authorize/keyring: want 200, got %d %s", res.StatusCode, body)
	}
	var cookie string
	for _, c := range res.Cookies() {
		if !c.Secure {
			t.Fatalf("keyring binding cookie %s is not Secure", c.Name)
		}
		cookie = c.Name + "=" + c.Value
	}
	var started struct {
		URL string `json:"url"`
	}
	must(t, json.Unmarshal(body, &started))
	toIdP, err := url.Parse(started.URL)
	must(t, err)
	if !strings.HasPrefix(toIdP.String(), issuer+"/authorize?") || toIdP.Query().Get("keyring_pk") != keyringPK {
		t.Fatalf("authorize/keyring returned %s", toIdP)
	}
	hop := func(u, ck string) *http.Response {
		t.Helper()
		r, err := http.NewRequest("GET", u, nil)
		must(t, err)
		if ck != "" {
			r.Header.Set("Cookie", ck)
		}
		resp, err := noRedirect.Do(r)
		must(t, err)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode/100 != 3 {
			t.Fatalf("GET %s: want redirect, got %d %s", u, resp.StatusCode, b)
		}
		return resp
	}
	back, err := url.Parse(hop(kyidURL+"/authorize?"+toIdP.RawQuery, "").Header.Get("Location"))
	must(t, err)
	toClient, err := url.Parse(hop(base+back.RequestURI(), cookie).Header.Get("Location"))
	must(t, err)
	code := toClient.Query().Get("code")
	if !strings.HasPrefix(toClient.String(), webRedirect+"?") || code == "" {
		t.Fatalf("keyring oidc-signin redirected to %s", toClient)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
		"client_id": {"web"}, "redirect_uri": {webRedirect}, "scope": {"api offline_access"},
		"device_identifier": {device}, "device_name": {"e2e"}, "device_type": {"10"}}
	return call(t, "POST", base+"/identity/connect/token",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(form.Encode()))
}

// kyClaims are KyIdentity's claims for a member of org.
func kyClaims(sub, email, org string) map[string]any {
	return map[string]any{"sub": sub, "email": email, "email_verified": true, "org_id": org,
		"preferred_username": strings.Split(email, "@")[0]}
}

func with(c map[string]any, key string, v any) map[string]any {
	out := map[string]any{key: v}
	for k, x := range c {
		if k != key {
			out[k] = x
		}
	}
	return out
}

const mfaACR = "urn:kysignon:acr:mfa"

// refusedChallenge is the step-up challenge a hosted replica minted when it refused a request.
func refusedChallenge(t *testing.T, r resp) string {
	t.Helper()
	var body struct {
		KyStepUp struct {
			Challenge string `json:"challenge"`
		} `json:"kyStepUp"`
	}
	if r.code != 400 || json.Unmarshal(r.body, &body) != nil || body.KyStepUp.Challenge == "" {
		t.Fatalf("want a 400 step-up refusal, got %d %s", r.code, r.body)
	}
	return body.KyStepUp.Challenge
}

// stepUp confirms a challenge the way the web client does: start it (binding cookie, authorize
// URL), sign in again at KyIdentity with claims, then land on the vault's oidc-signin in the same
// browser (without the cookie when keepCookie is false). It returns the callback's outcome.
func (e *env) stepUp(t *testing.T, base, token, challenge string, claims map[string]any, keepCookie bool) string {
	t.Helper()
	req, err := http.NewRequest("POST", base+"/api/accounts/step-up/start", strings.NewReader(`{"challenge":"`+challenge+`"}`))
	must(t, err)
	for k, v := range bearer(token) {
		req.Header.Set(k, v)
	}
	res, err := noRedirect.Do(req)
	must(t, err)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("step-up start: %d %s", res.StatusCode, body)
	}
	var started struct {
		AuthorizeURL string `json:"authorizeUrl"`
	}
	must(t, json.Unmarshal(body, &started))
	var cookie string
	for _, c := range res.Cookies() {
		if !c.Secure || !c.HttpOnly {
			t.Fatalf("step-up binding cookie %s is not Secure and HttpOnly", c.Name)
		}
		cookie = c.Name + "=" + c.Value
	}
	if !keepCookie {
		cookie = ""
	}
	toIdP, err := url.Parse(started.AuthorizeURL)
	must(t, err)
	q := toIdP.Query()
	if !strings.HasPrefix(started.AuthorizeURL, issuer+"/authorize?") || q.Get("prompt") != "login" ||
		q.Get("max_age") != "0" || q.Get("acr_values") != mfaACR || q.Get("nonce") == "" || q.Get("code_challenge") == "" {
		t.Fatalf("step-up authorize URL lacks a fresh MFA login: %s", started.AuthorizeURL)
	}
	if _, set := claims["auth_time"]; !set {
		claims = with(claims, "auth_time", time.Now().Unix()) // signed in just now, after the start
	}
	e.kyid.signIn(claims)
	get := func(u, cookie string) *http.Response {
		req, err := http.NewRequest("GET", u, nil)
		must(t, err)
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		res, err := noRedirect.Do(req)
		must(t, err)
		return res
	}
	res = get(kyidURL+"/authorize?"+toIdP.RawQuery, "")
	res.Body.Close()
	back, err := url.Parse(res.Header.Get("Location"))
	must(t, err)
	if !strings.HasPrefix(back.String(), domain+"/identity/connect/oidc-signin?") {
		t.Fatalf("KyIdentity redirected to %s", back)
	}
	res = get(base+back.RequestURI(), cookie)
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	for _, outcome := range []string{"ok", "refused"} {
		if res.StatusCode == 200 && strings.Contains(string(page), `name="ky-step-up" content="`+outcome+`"`) {
			return outcome
		}
	}
	t.Fatalf("step-up callback: %d %s", res.StatusCode, page)
	return ""
}

// factorClaims are a KyIdentity sign-in with amr and acr; stepUp stamps auth_time when it happens.
func factorClaims(c map[string]any, acr string, amr ...string) map[string]any {
	return with(with(c, "acr", acr), "amr", amr)
}

func with2(h map[string]string, key, v string) map[string]string {
	out := map[string]string{key: v}
	for k, x := range h {
		if k != key {
			out[k] = x
		}
	}
	return out
}
