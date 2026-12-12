// Package e2e drives the real vault binary (two multi-tenant replicas on PostgreSQL 18 and
// one single-tenant SQLite instance), the real worker binary, RustFS for S3 and a TLS
// KyIdentity speaking the SUITE-DIRECTORY.md wire format. Run it with worker/e2e/run.sh;
// without KYVAULT_E2E_PG=1 it skips.
package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	orgA = "aaaaaaaa-0000-4000-8000-000000000001"
	orgB = "bbbbbbbb-0000-4000-8000-000000000002"
	orgC = "cccccccc-0000-4000-8000-000000000003" // another region's org
)

var (
	a1 = vaultUser{"a1000000-0000-4000-8000-000000000001", orgA, "sub-a1"}
	a2 = vaultUser{"a2000000-0000-4000-8000-000000000002", orgA, "sub-a2"}
	a3 = vaultUser{"a3000000-0000-4000-8000-000000000003", orgA, "sub-a3"}
	b1 = vaultUser{"b1000000-0000-4000-8000-000000000001", orgB, "sub-b1"}
)

const (
	orgOA   = "0a000000-0000-4000-8000-0000000000aa"
	orgOB   = "0b000000-0000-4000-8000-0000000000bb"
	ocA     = "c0a00000-0000-4000-8000-00000000000a" // org cipher of OA
	ocB     = "c0b00000-0000-4000-8000-00000000000b"
	pcA1    = "c1a10000-0000-4000-8000-0000000000a1" // personal ciphers
	pcA2    = "c1a20000-0000-4000-8000-0000000000a2"
	pcB1    = "c1b10000-0000-4000-8000-0000000000b1"
	bundleA = "ba000000-0000-4000-8000-0000000000a1"
)

// seedUser inserts an enabled SSO user with one device whose refresh token is "rt-<uuid>".
func (e *env) seedUser(t *testing.T, u vaultUser) {
	t.Helper()
	e.exec(t, `INSERT INTO users (uuid, enabled, created_at, updated_at, email, name, password_hash, salt,
		password_iterations, akey, security_stamp, equivalent_domains, excluded_globals, client_kdf_type,
		client_kdf_iter, tenant_id) VALUES ($1::text, TRUE, now(), now(), $1::text || '@e2e.test', $1::text, '\x00', '\x00',
		600000, 'akey', 'stamp-' || $1::text, '[]', '[]', 0, 600000, $2)`, u.uuid, u.tenant)
	e.exec(t, `INSERT INTO sso_users (user_uuid, identifier, tenant_id) VALUES ($1, $2, $3)`,
		u.uuid, issuer+"/"+u.subject, u.tenant)
	e.exec(t, `INSERT INTO devices (uuid, created_at, updated_at, user_uuid, name, atype, refresh_token)
		VALUES ($1, now(), now(), $2::text, 'e2e', 8, 'rt-' || $2::text)`, u.device(), u.uuid)
}

func (e *env) seed(t *testing.T) {
	t.Helper()
	for _, u := range []vaultUser{a1, a2, a3, b1} {
		e.seedUser(t, u)
	}
	for _, o := range [][2]string{{orgOA, orgA}, {orgOB, orgB}} {
		e.exec(t, `INSERT INTO organizations (uuid, name, billing_email, tenant_id) VALUES ($1, 'org', 'b@e2e.test', $2)`, o[0], o[1])
	}
	for _, m := range [][2]string{{a1.uuid, orgOA}, {a2.uuid, orgOA}, {b1.uuid, orgOB}} {
		e.exec(t, `INSERT INTO users_organizations (uuid, user_uuid, org_uuid, access_all, akey, status, atype)
			VALUES (gen_random_uuid()::text, $1, $2, TRUE, 'envelope', 2, 2)`, m[0], m[1])
	}
	cipher := func(id string, user, org *string, tenant string) {
		e.exec(t, `INSERT INTO ciphers (uuid, created_at, updated_at, user_uuid, organization_uuid, atype, name, data, tenant_id)
			VALUES ($1, now(), now(), $2, $3, 1, '2.n|a|b', $4, $5)`, id, user, org, strings.Repeat("d", 1000), tenant)
	}
	p := func(s string) *string { return &s }
	cipher(ocA, nil, p(orgOA), orgA)
	cipher(ocB, nil, p(orgOB), orgB)
	cipher(pcA1, p(a1.uuid), nil, orgA)
	cipher(pcA2, p(a2.uuid), nil, orgA)
	cipher(pcB1, p(b1.uuid), nil, orgB)
	e.exec(t, `INSERT INTO tenant_recovery_bundles (uuid, tenant_id, user_uuid, bundle_type, version, kdf_params_json,
		wrapped_user_key, wrapped_private_key) VALUES ($1, $2, $3, 'personal_kit', 1, '{}', $4, $4)`,
		bundleA, orgA, a1.uuid, strings.Repeat("w", 300))
}

// committed is the vault's committed-bytes formula, computed independently in SQL.
func (e *env) committed(t *testing.T, tenant string) int64 {
	return e.num(t, `SELECT
		(SELECT COALESCE(SUM(file_size), 0) FROM attachments WHERE tenant_id = $1) +
		(SELECT COALESCE(SUM(
			COALESCE(OCTET_LENGTH(name), 0) + COALESCE(OCTET_LENGTH(notes), 0) +
			COALESCE(OCTET_LENGTH(fields), 0) + COALESCE(OCTET_LENGTH(data), 0) +
			COALESCE(OCTET_LENGTH(password_history), 0) + COALESCE(OCTET_LENGTH(key), 0)
		), 0) FROM ciphers WHERE tenant_id = $1) +
		(SELECT COALESCE(SUM(
			COALESCE(OCTET_LENGTH(name), 0) + COALESCE(OCTET_LENGTH(notes), 0) +
			COALESCE(OCTET_LENGTH(fields), 0) + COALESCE(OCTET_LENGTH(data), 0) +
			COALESCE(OCTET_LENGTH(password_history), 0) + COALESCE(OCTET_LENGTH(key), 0)
		), 0) FROM cipher_revisions WHERE tenant_id = $1) +
		(SELECT COALESCE(SUM(OCTET_LENGTH(wrapped_user_key) + COALESCE(OCTET_LENGTH(wrapped_private_key), 0)), 0)
		   FROM tenant_recovery_bundles WHERE tenant_id = $1)`, tenant)
}

type tenantRow struct {
	Status                           string
	HomeRegion                       string
	AppEnabled                       bool
	Epoch, Ceiling, Pool, Reserved   int64
	ReportSeq, Applied               int64
	Expires, PendingSeq, AuthorityAt *int64
	Stale                            bool
	ErasedAt                         *time.Time
}

func (e *env) tenant(t *testing.T, id string) (tenantRow, bool) {
	t.Helper()
	var r tenantRow
	err := e.db.QueryRow(context.Background(), `SELECT status, home_region, app_enabled, access_epoch, storage_ceiling_bytes,
		storage_pool_bytes, storage_reserved_bytes, storage_report_seq, storage_last_applied_seq,
		storage_grant_expires_at, storage_pending_seq, authority_refreshed_at, storage_seq_stale, erased_at
		FROM tenants WHERE id = $1`, id).Scan(&r.Status, &r.HomeRegion, &r.AppEnabled, &r.Epoch, &r.Ceiling, &r.Pool, &r.Reserved,
		&r.ReportSeq, &r.Applied, &r.Expires, &r.PendingSeq, &r.AuthorityAt, &r.Stale, &r.ErasedAt)
	if err == pgx.ErrNoRows {
		return r, false
	}
	must(t, err)
	return r, true
}

func (e *env) mustTenant(t *testing.T, id string) tenantRow {
	t.Helper()
	r, ok := e.tenant(t, id)
	if !ok {
		t.Fatalf("tenant %s missing", id)
	}
	return r
}

func (e *env) stamp(t *testing.T, u vaultUser) (stamp, refresh string) {
	t.Helper()
	return e.str(t, "SELECT security_stamp FROM users WHERE uuid = $1", u.uuid),
		e.str(t, "SELECT refresh_token FROM devices WHERE user_uuid = $1", u.uuid)
}

// fence opens a transaction that writes what logout and sync_user(active=false) write
// (ops::fence_user), in their lock order: users, then devices. The caller commits it.
func (e *env) fence(t *testing.T, u vaultUser, disable bool) pgx.Tx {
	t.Helper()
	ctx := context.Background()
	tx, err := e.db.Begin(ctx)
	must(t, err)
	t.Cleanup(func() { _ = tx.Rollback(ctx) }) // releases the locks if the step fails first
	_, err = tx.Exec(ctx, `UPDATE users SET enabled = enabled AND NOT $2, security_stamp = 'fenced-' || uuid,
		stamp_exception = NULL, updated_at = now() WHERE uuid = $1`, u.uuid, disable)
	must(t, err)
	_, err = tx.Exec(ctx, `UPDATE devices SET refresh_token = 'rt-fenced-' || user_uuid, twofactor_remember = NULL
		WHERE user_uuid = $1`, u.uuid)
	must(t, err)
	return tx
}

func revisionDate(t *testing.T, base, token string) int {
	t.Helper()
	return call(t, "GET", base+"/api/accounts/revision-date", bearer(token), nil).code
}

// lastOK returns KyIdentity's last ok exchange for org with seq, if any.
func lastOK(k *kyid, org string, seq int64) (exchange, bool) {
	h := k.history(org)
	for i := len(h) - 1; i >= 0; i-- {
		if h[i].Result == "ok" && h[i].Seq == seq {
			return h[i], true
		}
	}
	return exchange{}, false
}

func cellFor(tenant string) string {
	if tenant == orgB {
		return cellB
	}
	return cellA
}

func TestLivePostgres(t *testing.T) {
	e := setup(t)
	ctx := context.Background()

	e.kyid.setOrg(orgA, "active", true, cellA)
	e.kyid.setOrg(orgB, "active", true, cellB)
	e.kyid.setOrg(orgC, "active", true, foreignCell)
	e.seed(t)
	e.startWorker(t, false)

	t.Run("1 migrations and health", func(t *testing.T) {
		for _, base := range []string{r1, r2} {
			r := internal(t, base, "GET", "health", nil)
			var h struct {
				Status      string   `json:"status"`
				MultiTenant bool     `json:"multi_tenant"`
				Cells       []string `json:"cells"`
			}
			r.json(t, &h)
			if r.code != 200 || h.Status != "ok" || !h.MultiTenant || strings.Join(h.Cells, ",") != servedCells {
				t.Fatalf("%s health: %d %s", base, r.code, r.body)
			}
		}
		if r := internal(t, single, "GET", "health", nil); r.code != 404 {
			t.Fatalf("single-tenant health: want 404, got %d %s", r.code, r.body)
		}
		for _, tbl := range []string{"tenants", "tenant_pending_deletions", "tenant_erased_subjects",
			"tenant_recovery_bundles", "worker_sync_cursors", "worker_processed_events", "worker_known_orgs"} {
			if e.num(t, "SELECT count(*) FROM information_schema.tables WHERE table_name = $1", tbl) != 1 {
				t.Fatalf("table %s missing on PostgreSQL", tbl)
			}
		}
	})

	t.Run("1b hosted surface", func(t *testing.T) {
		// Multi mode mounts no organisation, sharing, email-change or registration route
		// except the three single-IdP fake-identifier SSO enrollment routes:
		// unmounted answers 404 before auth; a mounted auth-gated route answers 401.
		const fakeSSO = "00000000-01DC-01DC-01DC-000000000000"
		tokA1 := e.accessToken(t, a1)
		for _, base := range []string{r1, r2} {
			for _, c := range []struct{ method, path string }{
				{"POST", "/api/accounts/email-token"},
				{"POST", "/api/accounts/email"},
				{"POST", "/api/organizations"},
				{"GET", "/api/organizations/" + orgA + "/users"},
				{"GET", "/api/organizations/" + orgOA + "/auto-enroll-status"},
				{"GET", "/api/organizations/" + orgOA + "/policies/master-password"},
				{"PUT", "/api/ciphers/" + orgA + "/share"},
				{"POST", "/identity/accounts/register/send-verification-email"},
				// KyIdentity erasure is the only way to delete an account (L6); no custom Duo host (L7).
				{"DELETE", "/api/accounts"},
				{"POST", "/api/accounts/delete"},
				{"POST", "/api/accounts/delete-recover"},
				{"PUT", "/api/two-factor/duo"},
				{"POST", "/api/two-factor/get-duo"},
			} {
				if r := call(t, c.method, base+c.path, nil, []byte("{}")); r.code != 404 {
					t.Fatalf("%s %s%s: want 404, got %d", c.method, base, c.path, r.code)
				}
			}
			// Even an authenticated org member gets 404 for real org UUIDs.
			for _, path := range []string{
				"/api/organizations/" + orgOA + "/auto-enroll-status",
				"/api/organizations/" + orgOA + "/policies/master-password",
			} {
				if r := call(t, "GET", base+path, bearer(tokA1), nil); r.code != 404 {
					t.Fatalf("authenticated GET %s%s: want 404, got %d %s", base, path, r.code, r.body)
				}
			}
			// The three single-IdP SSO enrollment routes answer with only the fake identifier.
			var verified struct {
				Data []struct {
					OrganizationIdentifier string `json:"organizationIdentifier"`
				} `json:"data"`
			}
			if r := call(t, "POST", base+"/api/organizations/domain/sso/verified", nil, []byte(`{"email":"a1@e2e.test"}`)); r.code != 200 {
				t.Fatalf("%s domain/sso/verified: want 200, got %d %s", base, r.code, r.body)
			} else {
				r.json(t, &verified)
				if len(verified.Data) != 1 || verified.Data[0].OrganizationIdentifier != fakeSSO {
					t.Fatalf("%s domain/sso/verified: unexpected %+v", base, verified)
				}
			}
			var mpPolicy struct {
				OrganizationID string `json:"organizationId"`
			}
			if r := call(t, "GET", base+"/api/organizations/"+fakeSSO+"/policies/master-password", nil, nil); r.code != 200 {
				t.Fatalf("%s dummy master-password policy: want 200, got %d %s", base, r.code, r.body)
			} else {
				r.json(t, &mpPolicy)
				if mpPolicy.OrganizationID != fakeSSO {
					t.Fatalf("%s dummy master-password policy: want %s, got %+v", base, fakeSSO, mpPolicy)
				}
			}
			if r := call(t, "GET", base+"/api/organizations/"+fakeSSO+"/auto-enroll-status", nil, nil); r.code != 401 {
				t.Fatalf("%s unauthenticated auto-enroll-status: want 401, got %d", base, r.code)
			}
			var autoEnroll struct {
				ID                   string `json:"id"`
				Identifier           string `json:"identifier"`
				ResetPasswordEnabled bool   `json:"resetPasswordEnabled"`
			}
			if r := call(t, "GET", base+"/api/organizations/"+fakeSSO+"/auto-enroll-status", bearer(tokA1), nil); r.code != 200 {
				t.Fatalf("%s authenticated auto-enroll-status: want 200, got %d %s", base, r.code, r.body)
			} else {
				r.json(t, &autoEnroll)
				if autoEnroll.ID != fakeSSO || autoEnroll.Identifier != fakeSSO || autoEnroll.ResetPasswordEnabled {
					t.Fatalf("%s auto-enroll-status leaked org or unexpected body: %+v", base, autoEnroll)
				}
			}
			if r := call(t, "POST", base+"/api/ciphers", nil, []byte("{}")); r.code != 401 {
				t.Fatalf("%s personal cipher route: want 401, got %d", base, r.code)
			}
		}
		if r := call(t, "POST", single+"/api/accounts/email-token", nil, []byte("{}")); r.code != 401 {
			t.Fatalf("single-tenant email change: want 401, got %d", r.code)
		}
	})

	t.Run("1c single mode refuses a tenant database", func(t *testing.T) {
		name := "kyvault-e2e-single-on-pg"
		startReplica(t, name, t.TempDir(), []string{
			"DATA_FOLDER=/data", "DATABASE_URL=postgresql://vault:vaultpw@127.0.0.1:" + pgPort + "/vault",
			"ROCKET_ADDRESS=127.0.0.1", "ROCKET_PORT=58086", "WEB_VAULT_ENABLED=false", "DOMAIN=http://127.0.0.1:58086",
		})
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "docker", "wait", name).Output()
		if err != nil || strings.TrimSpace(string(out)) == "0" {
			dockerLogs(t, name)
			t.Fatalf("single mode on a tenant database must exit non-zero: %q %v", out, err)
		}
		if logs, _ := exec.Command("docker", "logs", name).CombinedOutput(); !strings.Contains(string(logs), "This database holds tenants") {
			t.Fatalf("single mode exited for another reason:\n%s", logs)
		}
	})

	t.Run("2 bearer guard over HTTP", func(t *testing.T) {
		for _, base := range []string{r1, r2} {
			for _, h := range []map[string]string{
				nil,
				{"Authorization": "Bearer wrong-secret-wrong-secret-wrong-secret"},
				{"Authorization": "Bearer " + internalToken + "x"},
				{"Authorization": "Basic " + internalToken},
			} {
				if r := call(t, "GET", internalBase[base]+"/internal/tenancy/v1/health", h, nil); r.code != 401 {
					t.Fatalf("%s health with %v: want 401, got %d", base, h, r.code)
				}
			}
			body := []byte(`{"orgs":[{"id":"dddddddd-0000-4000-8000-000000000004","status":"active","enabled":true,"home_region":"eu-west-1"}]}`)
			if r := call(t, "POST", internalBase[base]+"/internal/tenancy/v1/orgs/reconcile",
				map[string]string{"Authorization": "Bearer nope", "Content-Type": "application/json"}, body); r.code != 401 {
				t.Fatalf("unauthenticated reconcile: %d", r.code)
			}
		}
		if _, ok := e.tenant(t, "dddddddd-0000-4000-8000-000000000004"); ok {
			t.Fatal("unauthenticated reconcile created a tenant")
		}

	})

	t.Run("2b management API only on the private listener", func(t *testing.T) {
		// The public listener does not serve the management API, even with the right secret.
		good := map[string]string{"Authorization": "Bearer " + internalToken}
		for _, base := range []string{r1, r2} {
			if r := call(t, "GET", base+"/internal/tenancy/v1/health", good, nil); r.code != 404 {
				t.Fatalf("%s public management API: want 404, got %d", base, r.code)
			}
		}

	})

	t.Run("2c failure limit per peer", func(t *testing.T) {
		// After 10 failures a peer is refused before the secret is compared; other peers are not.
		peer := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}).DialContext,
		}}
		peerGet := func(token string) int {
			req, _ := http.NewRequest("GET", internalBase[r2]+"/internal/tenancy/v1/health", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			res, err := peer.Do(req)
			if err != nil {
				t.Fatalf("peer request: %v", err)
			}
			res.Body.Close()
			return res.StatusCode
		}
		for i := 0; i < 10; i++ {
			if code := peerGet("wrong-" + internalToken); code != 401 {
				t.Fatalf("failure %d: want 401, got %d", i+1, code)
			}
		}
		if code := peerGet(internalToken); code != 429 {
			t.Fatalf("limited peer with the right secret: want 429, got %d", code)
		}
		if r := internal(t, r2, "GET", "health", nil); r.code != 200 {
			t.Fatalf("worker address after another peer's failures: want 200, got %d", r.code)
		}
	})

	t.Run("3 org reconcile and two-replica fencing", func(t *testing.T) {
		for _, id := range []string{orgA, orgB} {
			r := e.mustTenant(t, id)
			if r.Status != "active" || !r.AppEnabled || r.HomeRegion != cellFor(id) || r.AuthorityAt == nil || time.Now().Unix()-*r.AuthorityAt > 60 {
				t.Fatalf("tenant %s after initial reconcile: %+v", id, r)
			}
		}
		if _, ok := e.tenant(t, orgC); ok {
			t.Fatal("other cell's org was provisioned here")
		}

		// Hub connections on replica 2; the fence is applied through replica 1.
		wsA := dialHub(t, r2, e.accessToken(t, a2))
		wsB := dialHub(t, r2, e.accessToken(t, b1))
		oldA2 := e.accessToken(t, a2)
		tokB1 := e.accessToken(t, b1)
		if c := revisionDate(t, r2, oldA2); c != 200 {
			t.Fatalf("a2 before fence on r2: %d", c)
		}

		listen, err := pgx.Connect(ctx, pgURL)
		must(t, err)
		defer listen.Close(ctx)
		_, err = listen.Exec(ctx, `LISTEN kyvault_notify`)
		must(t, err)

		before := e.mustTenant(t, orgA)
		stampA2, rtA2 := e.stamp(t, a2)
		stampB1, _ := e.stamp(t, b1)
		e.kyid.setOrg(orgA, "suspended", true, cellA)

		eventually(t, 15*time.Second, "tenant A suspended", func() error {
			if r := e.mustTenant(t, orgA); r.Status != "suspended" || r.Epoch != before.Epoch+1 {
				return fmt.Errorf("%+v", r)
			}
			return nil
		})
		if s, rt := e.stamp(t, a2); s == stampA2 || rt == rtA2 {
			t.Fatal("tenant A user's stamp or refresh token was not rotated")
		}
		if s, _ := e.stamp(t, b1); s != stampB1 {
			t.Fatal("tenant B user was fenced")
		}
		r := e.mustTenant(t, orgA)
		if r.Ceiling != 0 || r.Expires != nil {
			t.Fatalf("fenced tenant kept a storage grant: %+v", r)
		}

		nctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		for {
			n, err := listen.WaitForNotification(nctx)
			if err != nil {
				t.Fatalf("no tenant_kick NOTIFY: %v", err)
			}
			var env struct {
				Kind     string `json:"kind"`
				TenantID string `json:"tenant_id"`
			}
			_ = json.Unmarshal([]byte(n.Payload), &env)
			if env.Kind == "tenant_kick" && env.TenantID == orgA {
				break
			}
		}
		if !wsA.closedWithin(10 * time.Second) {
			t.Fatal("replica 2 kept tenant A's hub connection open after the fence on replica 1")
		}
		if wsB.closedWithin(2 * time.Second) {
			t.Fatal("replica 2 closed tenant B's hub connection")
		}
		// L1: a NOTIFY from any database role, unsigned or with a guessed MAC, kicks nobody.
		for _, forged := range []string{
			fmt.Sprintf(`{"origin":"x","kind":"tenant_kick","tenant_id":"%s"}`, orgB),
			fmt.Sprintf(`{"origin":"x","kind":"tenant_kick","tenant_id":"%s","at":%d,"mac":"%s"}`, orgB, time.Now().Unix(), strings.Repeat("ab", 32)),
		} {
			e.exec(t, "SELECT /* forged */ pg_notify('kyvault_notify', $1)", forged)
		}
		if wsB.closedWithin(3 * time.Second) {
			t.Fatal("a forged NOTIFY closed tenant B's hub connection")
		}
		if c := revisionDate(t, r2, oldA2); c == 200 {
			t.Fatal("replica 2 still accepts tenant A's old token")
		}
		if c := revisionDate(t, r2, tokB1); c != 200 {
			t.Fatalf("replica 2 rejected tenant B: %d", c)
		}

		e.kyid.setOrg(orgA, "active", true, cellA)
		eventually(t, 15*time.Second, "tenant A reactivated", func() error {
			if r := e.mustTenant(t, orgA); r.Status != "active" || r.Epoch != before.Epoch+1 {
				return fmt.Errorf("%+v", r)
			}
			return nil
		})
		if c := revisionDate(t, r2, e.accessToken(t, a2)); c != 200 {
			t.Fatalf("reactivated tenant A rejected on r2: %d", c)
		}
	})

	t.Run("3b hub sockets are re-checked without a NOTIFY", func(t *testing.T) {
		// The stamp changes in the database alone, so no kick is ever sent.
		ws := dialHub(t, r2, e.accessToken(t, b1))
		stamp, _ := e.stamp(t, b1)
		e.exec(t, "UPDATE users SET security_stamp = $1 WHERE uuid = $2", stamp+"-x", b1.uuid)
		closed := ws.closedWithin(20 * time.Second)
		e.exec(t, "UPDATE users SET security_stamp = $1 WHERE uuid = $2", stamp, b1.uuid)
		if !closed {
			t.Fatal("a socket outlived its session's security stamp")
		}

		// An access token that expires closes its socket.
		now := time.Now().Unix()
		short := signRS256(e.vaultKey, map[string]any{"alg": "RS256", "typ": "JWT"}, map[string]any{
			"nbf": now - 5, "exp": now + 3, "iss": domain + "|login", "sub": b1.uuid,
			"premium": true, "name": b1.uuid, "email": b1.uuid + "@e2e.test", "email_verified": true,
			"sstamp": stamp, "device": b1.device(), "devicetype": "Linux", "client_id": "web",
			"scope": []string{"api", "offline_access"}, "amr": []string{"Application"}, "tid": b1.tenant,
		})
		if !dialHub(t, r2, short).closedWithin(20 * time.Second) {
			t.Fatal("a socket outlived its access token")
		}

		// The replicas' LISTEN connections drop: kicks may have been lost, so every socket goes.
		ws = dialHub(t, r2, e.accessToken(t, b1))
		e.exec(t, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
			WHERE pid <> pg_backend_pid() AND (query LIKE 'LISTEN %' OR query = 'SELECT pg_notify($1, $2)')`)
		if !ws.closedWithin(10 * time.Second) {
			t.Fatal("a socket survived the listener reconnect")
		}
	})

	t.Run("4 storage grants", func(t *testing.T) {
		// (a) Grant anchored to the send time, bytes from the live OCTET_LENGTH formula.
		eventually(t, 15*time.Second, "tenant A grant", func() error {
			r := e.mustTenant(t, orgA)
			x, ok := lastOK(e.kyid, orgA, r.Applied)
			if r.Applied == 0 || !ok || r.Expires == nil {
				return fmt.Errorf("no applied grant yet: %+v", r)
			}
			if r.Ceiling != x.Ceiling || r.Pool != poolBytes {
				return fmt.Errorf("ceiling %d pool %d, KyIdentity granted %d", r.Ceiling, r.Pool, x.Ceiling)
			}
			if *r.Expires > x.At+ttlSeconds || *r.Expires < x.At+ttlSeconds-5 {
				return fmt.Errorf("expires %d not anchored to send time %d+%d", *r.Expires, x.At, ttlSeconds)
			}
			if want := e.committed(t, orgA); x.UsedBytes != want {
				return fmt.Errorf("reported used %d, committed %d", x.UsedBytes, want)
			}
			return nil
		})

		// (b) KyIdentity fails; the same seq and bytes are resent.
		e.kyid.setFailing(true)
		var failed exchange
		eventually(t, 10*time.Second, "failed exchange", func() error {
			for _, x := range e.kyid.history(orgA) {
				if x.Result == "failed" {
					failed = x
					return nil
				}
			}
			return fmt.Errorf("none")
		})
		if r := e.mustTenant(t, orgA); r.PendingSeq == nil || *r.PendingSeq != failed.Seq {
			t.Fatalf("pending seq %v, failed report seq %d", r.PendingSeq, failed.Seq)
		}
		time.Sleep(2 * time.Second) // more failed retries
		e.kyid.setFailing(false)
		eventually(t, 10*time.Second, "replayed report", func() error {
			if _, ok := lastOK(e.kyid, orgA, failed.Seq); !ok {
				return fmt.Errorf("seq %d not answered yet", failed.Seq)
			}
			return nil
		})
		for _, x := range e.kyid.history(orgA) {
			if x.Seq == failed.Seq && x.UsedBytes != failed.UsedBytes {
				t.Fatalf("replay of seq %d changed bytes %d -> %d", x.Seq, failed.UsedBytes, x.UsedBytes)
			}
			if x.Seq > failed.Seq && x.At < failed.At {
				t.Fatal("a newer seq was sent before the failed one was answered")
			}
		}

		// (c) stale keeps the grant, never resets seq, needs repair-seq.
		bBefore := e.mustTenant(t, orgB)
		kySeq := bBefore.ReportSeq + 1000
		e.kyid.setStale(orgB, kySeq)
		eventually(t, 10*time.Second, "tenant B stale", func() error {
			if r := e.mustTenant(t, orgB); !r.Stale {
				return fmt.Errorf("%+v", r)
			}
			return nil
		})
		stale := e.mustTenant(t, orgB)
		x, ok := lastOK(e.kyid, orgB, stale.Applied)
		if !ok || stale.Ceiling != x.Ceiling || stale.Expires == nil ||
			*stale.Expires > x.At+ttlSeconds || *stale.Expires < x.At+ttlSeconds-5 {
			t.Fatalf("stale lost the existing grant: %+v (last ok %+v)", stale, x)
		}
		nReports := len(e.kyid.history(orgB))
		time.Sleep(3 * time.Second)
		after := e.mustTenant(t, orgB)
		if after.ReportSeq != stale.ReportSeq || len(e.kyid.history(orgB)) != nReports {
			t.Fatalf("stale tenant kept reporting or seq moved: %d -> %d", stale.ReportSeq, after.ReportSeq)
		}
		if after.ReportSeq >= kySeq {
			t.Fatal("worker reset seq to KyIdentity's on its own")
		}
		if r := internal(t, r2, "POST", "storage/repair-seq", map[string]any{"org_id": orgB, "next_seq": after.ReportSeq}); r.code != 400 {
			t.Fatalf("repair-seq not above current: want 400, got %d", r.code)
		}
		if r := internal(t, r2, "POST", "storage/repair-seq", map[string]any{"org_id": orgB, "next_seq": kySeq + 1}); r.code != 200 {
			t.Fatalf("repair-seq: %d %s", r.code, r.body)
		}
		e.kyid.setStale(orgB, 0)
		eventually(t, 10*time.Second, "tenant B repaired", func() error {
			r := e.mustTenant(t, orgB)
			if r.Stale || r.Applied < kySeq+1 {
				return fmt.Errorf("%+v", r)
			}
			if _, ok := lastOK(e.kyid, orgB, kySeq+1); !ok {
				return fmt.Errorf("first repaired report was not seq %d", kySeq+1)
			}
			return nil
		})

		// (d) Concurrent admission on both replicas against one frozen grant.
		e.kyid.setFailing(true)
		mark := len(e.kyid.history(orgA))
		eventually(t, 10*time.Second, "exchange loop frozen", func() error {
			for _, x := range e.kyid.history(orgA)[mark:] {
				if x.Result == "failed" {
					return nil
				}
			}
			return fmt.Errorf("no failure yet")
		})
		g := e.mustTenant(t, orgA)
		free := g.Ceiling - e.committed(t, orgA) - g.Reserved
		if free <= 0 {
			t.Fatalf("no free grant: %+v", g)
		}
		// Ten simultaneous requests, alternating replicas, each a quarter of the free bytes
		// plus one: exactly three fit. A lost update on storage_reserved_bytes admits more.
		size := free/4 + 1
		tokA2 := e.accessToken(t, a2)
		var wg sync.WaitGroup
		start := make(chan struct{})
		codes := make([]resp, 10)
		for i := range codes {
			base := []string{r1, r2}[i%2]
			wg.Add(1)
			go func() { defer wg.Done(); <-start; codes[i], _ = callErrAttach(base, tokA2, pcA2, size) }()
		}
		close(start)
		wg.Wait()
		var won resp
		wins := 0
		for _, c := range codes {
			if c.code == 200 {
				wins++
				won = c
			} else if !strings.Contains(string(c.body), "quota exceeded") {
				t.Fatalf("loser failed for the wrong reason: %d %s", c.code, c.body)
			}
		}
		if wins != 3 {
			t.Fatalf("want exactly 3 of 10 concurrent %d-byte admissions into %d free bytes, got %d", size, free, wins)
		}
		if r := createAttachment(t, r1, tokA2, pcA2, size); r.code == 200 {
			t.Fatal("upload beyond the ceiling was admitted")
		}
		// A create whose name fits the grant but whose payload does not leaves no cipher behind.
		left := g.Ceiling - e.committed(t, orgA) - e.mustTenant(t, orgA).Reserved
		big, _ := json.Marshal(map[string]any{
			"type": 1, "name": "2.refused|a|b", "encryptedFor": a2.uuid,
			"login": map[string]any{"password": strings.Repeat("p", int(left)+1)},
		})
		if r := call(t, "POST", r2+"/api/ciphers", bearer(tokA2), big); r.code == 200 ||
			!strings.Contains(string(r.body), "quota exceeded") {
			t.Fatalf("oversized create: %d %s", r.code, r.body)
		}
		if n := e.num(t, "SELECT count(*) FROM ciphers WHERE name = '2.refused|a|b'"); n != 0 {
			t.Fatalf("refused create left %d cipher rows", n)
		}
		var att struct {
			AttachmentID string `json:"attachmentId"`
		}
		won.json(t, &att)
		if r := uploadAttachment(t, r2, tokA2, pcA2, att.AttachmentID, int(size)); r.code != 200 {
			t.Fatalf("upload to admitted attachment: %d %s", r.code, r.body)
		}
		if !s3Exists(t, attachmentKey(cellA, orgA, pcA2, att.AttachmentID)) {
			t.Fatal("admitted upload not in S3")
		}
		if r := e.mustTenant(t, orgA); r.Reserved != 0 {
			t.Fatalf("reservation leaked: %d", r.Reserved)
		}
		e.exec(t, "UPDATE ciphers SET notes = $1 WHERE uuid = $2", att.AttachmentID, pcA2) // remember for later
		e.kyid.setFailing(false)

		// (e) A suspended tenant cannot finalize an upload it was admitted for.
		tokA1 := e.accessToken(t, a1)
		pre := createAttachment(t, r1, tokA1, pcA1, 1000)
		if pre.code != 200 {
			t.Fatalf("pre-fence create: %d %s", pre.code, pre.body)
		}
		var preAtt struct {
			AttachmentID string `json:"attachmentId"`
		}
		pre.json(t, &preAtt)
		epoch := e.mustTenant(t, orgA).Epoch
		e.kyid.setOrg(orgA, "suspended", true, cellA)
		eventually(t, 15*time.Second, "tenant A fenced", func() error {
			if r := e.mustTenant(t, orgA); r.Epoch != epoch+1 {
				return fmt.Errorf("%+v", r)
			}
			return nil
		})
		if r := uploadAttachment(t, r2, tokA1, pcA1, preAtt.AttachmentID, 1000); r.code == 200 {
			t.Fatal("fenced tenant finalized an upload")
		}
		if s3Exists(t, attachmentKey(cellA, orgA, pcA1, preAtt.AttachmentID)) {
			t.Fatal("fenced upload reached S3")
		}
		e.kyid.setOrg(orgA, "active", true, cellA)
		// The fence's release report (want 0) can be answered after reactivation; wait for real headroom.
		eventually(t, 15*time.Second, "tenant A grant after reactivation", func() error {
			r := e.mustTenant(t, orgA)
			if r.Status != "active" || r.Expires == nil || *r.Expires < time.Now().Unix() ||
				r.Ceiling-e.committed(t, orgA)-r.Reserved < 600_000 {
				return fmt.Errorf("%+v", r)
			}
			return nil
		})

		// (f) Overlapping uploads to one attachment on both replicas, shrinking and growing it,
		// while new admissions compete for the bytes. Uploads to one attachment are serialized
		// and sized from its current row, so committed plus reserved never passes the grant.
		e.kyid.setFailing(true)
		tokOv := e.accessToken(t, a2)
		var ovCreated resp
		eventually(t, 10*time.Second, "grant for overlap test", func() error {
			ovCreated = createAttachment(t, r1, tokOv, pcA2, 600_000)
			if ovCreated.code != 200 {
				return fmt.Errorf("%d %s", ovCreated.code, ovCreated.body)
			}
			return nil
		})
		var ov struct {
			AttachmentID string `json:"attachmentId"`
		}
		ovCreated.json(t, &ov)
		if r := uploadAttachment(t, r1, tokOv, pcA2, ov.AttachmentID, 600_000); r.code != 200 {
			t.Fatalf("seed overlap attachment: %d %s", r.code, r.body)
		}
		ovStart := make(chan struct{})
		var ovWG sync.WaitGroup
		ovCodes := make([]resp, 12)
		for i := range ovCodes {
			base := []string{r1, r2}[i%2]
			ovWG.Add(1)
			go func() {
				defer ovWG.Done()
				<-ovStart
				switch i % 3 {
				case 0:
					ovCodes[i], _ = callErrUpload(base, tokOv, pcA2, ov.AttachmentID, 100_000)
				case 1:
					ovCodes[i], _ = callErrUpload(base, tokOv, pcA2, ov.AttachmentID, 1_100_000)
				default:
					ovCodes[i], _ = callErrAttach(base, tokOv, pcA2, 400_000)
				}
			}()
		}
		close(ovStart)
		ovWG.Wait()
		for i, c := range ovCodes {
			if c.code == 0 || c.code >= 500 {
				t.Fatalf("overlap request %d: %d %s", i, c.code, c.body)
			}
		}
		if g := e.mustTenant(t, orgA); e.committed(t, orgA)+g.Reserved > g.Ceiling || g.Reserved != 0 {
			t.Fatalf("overlapping uploads broke the grant: committed %d reserved %d ceiling %d",
				e.committed(t, orgA), g.Reserved, g.Ceiling)
		}
		e.kyid.setFailing(false)

		// Real objects for erasure and purge: A1 personal, B1 personal.
		for _, up := range []struct {
			u      vaultUser
			base   string
			cipher string
		}{{a1, r1, pcA1}, {b1, r2, pcB1}} {
			tok := e.accessToken(t, up.u)
			var created resp
			eventually(t, 10*time.Second, "grant for "+up.u.uuid, func() error {
				created = createAttachment(t, up.base, tok, up.cipher, 4096)
				if created.code != 200 {
					return fmt.Errorf("%d %s", created.code, created.body)
				}
				return nil
			})
			var a struct {
				AttachmentID string `json:"attachmentId"`
			}
			created.json(t, &a)
			if r := uploadAttachment(t, up.base, tok, up.cipher, a.AttachmentID, 4096); r.code != 200 {
				t.Fatalf("upload for %s: %d %s", up.u.uuid, r.code, r.body)
			}
			if !s3Exists(t, attachmentKey(cellFor(up.u.tenant), up.u.tenant, up.cipher, a.AttachmentID)) {
				t.Fatal("upload not in S3")
			}
			e.exec(t, "UPDATE ciphers SET notes = $1 WHERE uuid = $2", a.AttachmentID, up.cipher)
		}

		// (g) A hosted import saves as one batch: it all lands, folder links included, or none of it.
		tokImp := e.accessToken(t, a2)
		item := func(name string, password int) map[string]any {
			return map[string]any{"type": 1, "name": name, "encryptedFor": a2.uuid,
				"login": map[string]any{"password": strings.Repeat("p", password)}}
		}
		imp, _ := json.Marshal(map[string]any{
			"folders":             []map[string]any{{"name": "2.import-f|a|b"}},
			"folderRelationships": []map[string]any{{"key": 1, "value": 0}},
			"ciphers":             []map[string]any{item("2.import-0|a|b", 8), item("2.import-1|a|b", 8), item("2.import-2|a|b", 8)},
		})
		eventually(t, 10*time.Second, "grant for import", func() error {
			if r := call(t, "POST", r1+"/api/ciphers/import", bearer(tokImp), imp); r.code != 200 {
				return fmt.Errorf("%d %s", r.code, r.body)
			}
			return nil
		})
		if n := e.num(t, "SELECT count(*) FROM ciphers WHERE name LIKE '2.import-%' AND user_uuid = $1", a2.uuid); n != 3 {
			t.Fatalf("import landed %d of 3 ciphers", n)
		}
		if n := e.num(t, `SELECT count(*) FROM folders_ciphers fc JOIN ciphers c ON c.uuid = fc.cipher_uuid
			WHERE c.name = '2.import-1|a|b'`); n != 1 {
			t.Fatalf("imported folder link: %d", n)
		}
		gi := e.mustTenant(t, orgA)
		room := gi.Ceiling - e.committed(t, orgA) - gi.Reserved
		over, _ := json.Marshal(map[string]any{
			"folders":             []map[string]any{{"name": "2.over-f|a|b"}},
			"folderRelationships": []map[string]any{{"key": 0, "value": 0}},
			"ciphers":             []map[string]any{item("2.over-0|a|b", 8), item("2.over-1|a|b", int(room))},
		})
		if r := call(t, "POST", r2+"/api/ciphers/import", bearer(tokImp), over); r.code == 200 ||
			!strings.Contains(string(r.body), "quota exceeded") {
			t.Fatalf("import over the grant: %d %s", r.code, r.body)
		}
		if n := e.num(t, "SELECT count(*) FROM ciphers WHERE name LIKE '2.over-%'"); n != 0 {
			t.Fatalf("refused import left %d cipher rows", n)
		}
		// A retry would duplicate a folder the refused import left behind.
		if n := e.num(t, "SELECT count(*) FROM folders WHERE name = '2.over-f|a|b'"); n != 0 {
			t.Errorf("refused import left %d folder rows", n)
		}
		// Organisation import and sharing are not mounted on hosted (owner decision D17): they
		// are refused (the import path falls through to the cipher-by-id route) and write nothing.
		// Restore their grant and atomicity tests with the routes.
		orgItem := item("2.over-org|a|b", int(room))
		orgItem["organizationId"] = orgOA
		overOrg, _ := json.Marshal(map[string]any{"ciphers": []map[string]any{orgItem}})
		shareID := e.str(t, "SELECT uuid FROM ciphers WHERE name = '2.import-0|a|b'")
		share, _ := json.Marshal(map[string]any{"collectionIds": []string{}, "cipher": orgItem})
		for _, c := range []struct {
			method, path string
			body         []byte
		}{
			{"POST", "/api/ciphers/import-organization?organizationId=" + orgOA, overOrg},
			{"PUT", "/api/ciphers/" + shareID + "/share", share},
		} {
			if r := call(t, c.method, r1+c.path, bearer(tokImp), c.body); r.code < 400 || r.code >= 500 {
				t.Fatalf("%s %s on hosted: want a refusal, got %d %s", c.method, c.path, r.code, r.body)
			}
		}
		if n := e.num(t, "SELECT count(*) FROM ciphers WHERE name = '2.over-org|a|b' OR (uuid = $1 AND organization_uuid IS NOT NULL)", shareID); n != 0 {
			t.Fatalf("organisation routes wrote %d ciphers", n)
		}
	})

	t.Run("4b refresh racing a logout keeps the rotated token", func(t *testing.T) {
		rr := vaultUser{"ae100000-0000-4000-8000-0000000000e1", orgA, "sub-race-refresh"}
		e.seedUser(t, rr)
		oldRefresh := e.refreshToken(rr, "rt-"+rr.uuid)
		r0, err := refresh(r1, oldRefresh)
		if err != nil || r0.code != 200 {
			t.Fatalf("refresh before logout: %v %d %s", err, r0.code, r0.body)
		}
		var rotated struct {
			RefreshToken string `json:"refresh_token"`
		}
		r0.json(t, &rotated)
		liveRefresh := rotated.RefreshToken
		if liveRefresh == "" {
			t.Fatalf("refresh before logout returned no refresh_token: %s", r0.body)
		}
		r := e.commitWhenBlocked(t, e.fence(t, rr, false), func() (resp, error) { return refresh(r1, liveRefresh) })
		if r.code == 200 {
			t.Errorf("refresh overlapping logout issued tokens: %s", r.body)
		}
		if _, rt := e.stamp(t, rr); rt != "rt-fenced-"+rr.uuid {
			t.Fatalf("refresh undid the logout's token rotation: refresh token %q", rt)
		}
		if r, err := refresh(r2, liveRefresh); err != nil || r.code == 200 {
			t.Fatalf("revoked refresh token still works: %v %d", err, r.code)
		}
	})

	t.Run("4c profile save racing a deactivation keeps the user disabled", func(t *testing.T) {
		rp := vaultUser{"ae200000-0000-4000-8000-0000000000e2", orgA, "sub-race-profile"}
		e.seedUser(t, rp)
		tokP := e.accessToken(t, rp)
		if c := revisionDate(t, r1, tokP); c != 200 {
			t.Fatalf("access token before sync: %d", c)
		}
		profile, _ := json.Marshal(map[string]any{"name": "2.race-name"})
		r := e.commitWhenBlocked(t, e.fence(t, rp, true), func() (resp, error) {
			return callErr("PUT", r2+"/api/accounts/profile", bearer(tokP), profile)
		})
		if r.code == 200 {
			t.Errorf("profile save overlapping deactivation succeeded: %s", r.body)
		}
		if n := e.num(t, "SELECT count(*) FROM users WHERE uuid = $1 AND NOT enabled AND security_stamp = 'fenced-' || uuid",
			rp.uuid); n != 1 {
			t.Fatal("profile save undid the deactivation")
		}
		if c := revisionDate(t, r1, tokP); c != 401 {
			t.Fatalf("deactivated user's old access token: want 401, got %d", c)
		}
	})

	t.Run("5 back-channel logout and webhook claim after success", func(t *testing.T) {
		stamp0, rt0 := e.stamp(t, a3)
		jti := fmt.Sprintf("jti-%d", time.Now().UnixNano())
		tok := e.logoutToken(e.kyid.logoutKey, "k1", a3.subject, jti)
		r := e.backchannel(t, tok)
		if r.code != 200 || !strings.Contains(string(r.body), `"ok"`) {
			t.Fatalf("logout: %d %s", r.code, r.body)
		}
		if s, rt := e.stamp(t, a3); s == stamp0 || rt == rt0 {
			t.Fatal("logout did not rotate stamp and refresh token")
		}
		stamp1, _ := e.stamp(t, a3)
		if r := e.backchannel(t, tok); r.code != 200 || !strings.Contains(string(r.body), "duplicate") {
			t.Fatalf("logout replay: %d %s", r.code, r.body)
		}
		if s, _ := e.stamp(t, a3); s != stamp1 {
			t.Fatal("replay rotated the stamp again")
		}
		forged, _ := rsa.GenerateKey(rand.Reader, 2048)
		if r := e.backchannel(t, e.logoutToken(forged, "k1", a3.subject, jti+"-forged")); r.code != 400 {
			t.Fatalf("forged logout: want 400, got %d", r.code)
		}
		for _, req := range []map[string]any{
			{"issuer": issuer + "/other", "subject": a3.subject},
			{"issuer": issuer, "subject": "sub-a"},
			{"issuer": issuer, "subject": a3.subject, "tenant_id": orgB},
		} {
			r := internal(t, r1, "POST", "users/logout", req)
			if r.code != 200 || !strings.Contains(string(r.body), `"found":false`) {
				t.Fatalf("inexact logout %v matched: %d %s", req, r.code, r.body)
			}
		}

		// user.deleted while the vault is down stays retryable.
		ev := map[string]any{"id": a3.subject, "externalId": a3.subject, "userName": "a3", "active": false, "org_id": orgA}
		id := fmt.Sprintf("evt-%d", time.Now().UnixNano())
		run(t, "docker", "stop", "-t", "10", "kyvault-e2e-r1")
		if r := e.webhook(t, "user.deleted", id, ev); r.code != 502 {
			t.Fatalf("webhook with vault down: want 502, got %d %s", r.code, r.body)
		}
		if n := e.num(t, `SELECT count(*) FROM worker_processed_events WHERE event_key = $1 AND status = 'completed'`, "sync:"+id); n != 0 {
			t.Fatal("failed webhook was marked completed")
		}
		run(t, "docker", "start", "kyvault-e2e-r1")
		waitAlive(t, "kyvault-e2e-r1", r1)
		if r := e.webhook(t, "user.deleted", id, ev); r.code != 200 || !strings.Contains(string(r.body), `"ok"`) {
			t.Fatalf("webhook retry: %d %s", r.code, r.body)
		}
		// Deletion is final: the account is erased, not disabled.
		if e.num(t, "SELECT count(*) FROM users WHERE uuid = $1", a3.uuid) != 0 {
			t.Fatal("user.deleted did not erase the user")
		}
		if r := e.webhook(t, "user.deleted", id, ev); r.code != 200 || !strings.Contains(string(r.body), "duplicate") {
			t.Fatalf("webhook replay: %d %s", r.code, r.body)
		}
	})

	t.Run("5b hosted emergency access off for existing grants", func(t *testing.T) {
		// Grants that predate the policy: confirmed, past-due recovery, approved view.
		grant := func(id string, status, days int) {
			e.exec(t, `INSERT INTO emergency_access (uuid, grantor_uuid, grantee_uuid, email, key_encrypted, atype, status,
				wait_time_days, recovery_initiated_at, updated_at, created_at)
				VALUES ($1, $2, $3, NULL, 'k', 0, $4, $5, now() - interval '3 days', now(), now())`,
				id, a1.uuid, a2.uuid, status, days)
		}
		const confirmed, initiated, approved = "ea000000-0000-4000-8000-000000000001",
			"ea000000-0000-4000-8000-000000000002", "ea000000-0000-4000-8000-000000000003"
		grant(confirmed, 2, 1)
		grant(initiated, 3, 1)
		grant(approved, 4, 1)
		defer e.exec(t, "DELETE FROM emergency_access WHERE grantor_uuid = $1", a1.uuid)

		tok := e.accessToken(t, a2)
		for _, path := range []string{confirmed + "/initiate", approved + "/view", approved + "/policies"} {
			method := "POST"
			if strings.HasSuffix(path, "/policies") {
				method = "GET"
			}
			r := call(t, method, r1+"/api/emergency-access/"+path, bearer(tok), nil)
			if r.code == 200 || !strings.Contains(string(r.body), "Emergency access is not enabled") {
				t.Fatalf("%s: %d %s", path, r.code, r.body)
			}
		}
		// The timeout job runs every second here; it must not auto-approve the past-due request.
		time.Sleep(3 * time.Second)
		if s := e.num(t, "SELECT status FROM emergency_access WHERE uuid = $1", initiated); s != 3 {
			t.Fatalf("timeout job changed a hosted grant to status %d", s)
		}
	})

	t.Run("5c erasure waits on the subject lock hosted sign-up holds", func(t *testing.T) {
		ctx := context.Background()
		held, err := e.db.Acquire(ctx)
		must(t, err)
		defer held.Release()
		const sub = "sub-locked"
		lockSQL := "SELECT pg_advisory_%s(hashtextextended($1, 0))"
		_, err = held.Exec(ctx, fmt.Sprintf(lockSQL, "lock"), issuer+"/"+sub)
		must(t, err)

		body, _ := json.Marshal(map[string]any{"issuer": issuer, "subject": sub, "tenant_id": orgA, "revision": 1})
		hdr := bearer(internalToken)
		hdr["X-Ky-Staff-Org-ID"] = staffOrgID
		done := make(chan resp, 1)
		go func() {
			r, err := callErr("POST", internalBase[r1]+"/internal/tenancy/v1/users/erase", hdr, body)
			if err != nil {
				r = resp{0, []byte(err.Error())}
			}
			done <- r
		}()
		select {
		case r := <-done:
			t.Fatalf("erase finished while the subject lock was held: %d %s", r.code, r.body)
		case <-time.After(time.Second):
		}
		_, err = held.Exec(ctx, fmt.Sprintf(lockSQL, "unlock"), issuer+"/"+sub)
		must(t, err)
		select {
		case r := <-done:
			if r.code != 200 {
				t.Fatalf("erase after unlock: %d %s", r.code, r.body)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("erase still blocked after unlock")
		}
		if e.num(t, "SELECT count(*) FROM tenant_erased_subjects WHERE subject = $1", sub) != 1 {
			t.Fatal("no tombstone recorded")
		}
	})

	t.Run("6 user erasure keeps shared org data", func(t *testing.T) {
		attA1 := e.str(t, "SELECT notes FROM ciphers WHERE uuid = $1", pcA1)
		keyA1 := attachmentKey(cellA, orgA, pcA1, attA1)
		if !s3Exists(t, keyA1) {
			t.Fatal("precondition: A1 attachment in S3")
		}
		e.kyid.erase(a1.subject, orgA)
		eventually(t, 15*time.Second, "A1 erased", func() error {
			if n := e.num(t, "SELECT count(*) FROM users WHERE uuid = $1", a1.uuid); n != 0 {
				return fmt.Errorf("user still present")
			}
			return nil
		})
		for q, want := range map[string]int64{
			"SELECT count(*) FROM ciphers WHERE uuid = '" + pcA1 + "'":                                                             0,
			"SELECT count(*) FROM attachments WHERE cipher_uuid = '" + pcA1 + "'":                                                  0,
			"SELECT count(*) FROM tenant_recovery_bundles WHERE user_uuid = '" + a1.uuid + "'":                                     0,
			"SELECT count(*) FROM sso_users WHERE user_uuid = '" + a1.uuid + "'":                                                   0,
			"SELECT count(*) FROM users_organizations WHERE user_uuid = '" + a1.uuid + "'":                                         0,
			"SELECT count(*) FROM devices WHERE user_uuid = '" + a1.uuid + "'":                                                     0,
			"SELECT count(*) FROM ciphers WHERE uuid = '" + ocA + "'":                                                              1,
			"SELECT count(*) FROM users WHERE uuid = '" + a2.uuid + "'":                                                            1,
			"SELECT count(*) FROM users_organizations WHERE user_uuid = '" + a2.uuid + "'":                                         1,
			"SELECT count(*) FROM organizations WHERE uuid = '" + orgOA + "'":                                                      1,
			"SELECT count(*) FROM tenant_erased_subjects WHERE subject = 'sub-a1' AND tenant_id = '" + orgA + "' AND revision > 0": 1,
		} {
			if got := e.num(t, q); got != want {
				t.Fatalf("%s = %d, want %d", q, got, want)
			}
		}
		eventually(t, 15*time.Second, "A1 object deleted", func() error {
			if s3Exists(t, keyA1) {
				return fmt.Errorf("still in S3")
			}
			if n := e.num(t, "SELECT count(*) FROM tenant_pending_deletions WHERE user_uuid = $1", a1.uuid); n != 0 {
				return fmt.Errorf("%d pending", n)
			}
			return nil
		})
		r := internal(t, r1, "POST", "users/sync", map[string]any{
			"event_type": "user.updated", "issuer": issuer, "subject": a1.subject, "tenant_id": orgA, "active": true,
		})
		if r.code != 200 || !strings.Contains(string(r.body), "erased_tombstone") {
			t.Fatalf("tombstoned subject sync: %d %s", r.code, r.body)
		}
		ev := map[string]any{"id": a1.subject, "externalId": a1.subject, "userName": "a1", "active": true, "org_id": orgA}
		if r := e.webhook(t, "user.updated", fmt.Sprintf("evt-re-%d", time.Now().UnixNano()), ev); r.code != 200 {
			t.Fatalf("reactivation webhook: %d %s", r.code, r.body)
		}
		if n := e.num(t, "SELECT count(*) FROM users WHERE uuid = $1", a1.uuid); n != 0 {
			t.Fatal("erased subject came back")
		}
	})

	t.Run("7 tenant purge with cleanup failure, tenant B untouched", func(t *testing.T) {
		snapB := func() string {
			var parts []string
			for _, q := range []string{
				"SELECT count(*) FROM users WHERE tenant_id = $1",
				"SELECT count(*) FROM ciphers WHERE tenant_id = $1",
				"SELECT count(*) FROM organizations WHERE tenant_id = $1",
				"SELECT count(*) FROM attachments WHERE tenant_id = $1",
				"SELECT count(*) FROM users_organizations uo JOIN users u ON u.uuid = uo.user_uuid WHERE u.tenant_id = $1",
				"SELECT count(*) FROM sso_users WHERE tenant_id = $1",
				"SELECT count(*) FROM devices d JOIN users u ON u.uuid = d.user_uuid WHERE u.tenant_id = $1",
			} {
				parts = append(parts, fmt.Sprint(e.num(t, q, orgB)))
			}
			parts = append(parts, e.str(t, "SELECT security_stamp FROM users WHERE uuid = $1", b1.uuid))
			return strings.Join(parts, ",")
		}
		before := snapB()
		attB1 := e.str(t, "SELECT notes FROM ciphers WHERE uuid = $1", pcB1)
		keyB1 := attachmentKey(cellB, orgB, pcB1, attB1)
		keyA2 := attachmentKey(cellA, orgA, pcA2, e.str(t, "SELECT notes FROM ciphers WHERE uuid = $1", pcA2))
		if !s3Exists(t, keyB1) || !s3Exists(t, keyA2) {
			t.Fatal("precondition: objects in S3")
		}
		if _, err := os.Stat(e.sendsDir); !os.IsNotExist(err) {
			t.Fatalf("precondition: sends root must be missing: %v", err)
		}

		e.kyid.setOrg(orgA, "deleted", false, cellA)
		eventually(t, 15*time.Second, "purge with failing prefix cleanup", func() error {
			r := e.mustTenant(t, orgA)
			if r.Status != "purge_pending" {
				return fmt.Errorf("%+v", r)
			}
			var attempts int64
			var lastErr *string
			err := e.db.QueryRow(ctx, `SELECT attempts, last_error FROM tenant_pending_deletions
				WHERE tenant_id = $1 AND storage_kind = 'tenant_prefix'`, orgA).Scan(&attempts, &lastErr)
			if err != nil || attempts < 1 || lastErr == nil || !strings.Contains(*lastErr, "storage root") {
				return fmt.Errorf("prefix item: attempts %d err %v %v", attempts, lastErr, err)
			}
			return nil
		})
		for _, q := range []string{
			"SELECT count(*) FROM users WHERE tenant_id = $1",
			"SELECT count(*) FROM ciphers WHERE tenant_id = $1",
			"SELECT count(*) FROM organizations WHERE tenant_id = $1",
			"SELECT count(*) FROM attachments WHERE tenant_id = $1",
			"SELECT count(*) FROM sso_users WHERE tenant_id = $1",
		} {
			if n := e.num(t, q, orgA); n != 0 {
				t.Fatalf("%s: %d rows left", q, n)
			}
		}
		if n := e.num(t, "SELECT count(*) FROM tenant_erased_subjects WHERE subject IN ('sub-a2','sub-a3') AND tenant_id = $1", orgA); n != 2 {
			t.Fatalf("purge tombstones: %d", n)
		}
		eventually(t, 10*time.Second, "A2 object deleted while prefix pending", func() error {
			if s3Exists(t, keyA2) {
				return fmt.Errorf("still in S3")
			}
			return nil
		})
		if r := e.mustTenant(t, orgA); r.Status != "purge_pending" || r.ErasedAt != nil {
			t.Fatalf("finalized before cleanup succeeded: %+v", r)
		}

		must(t, os.MkdirAll(e.sendsDir, 0o755)) // storage restored
		eventually(t, 15*time.Second, "tenant A finalized", func() error {
			r := e.mustTenant(t, orgA)
			if r.Status != "deleted" || r.ErasedAt == nil {
				return fmt.Errorf("%+v", r)
			}
			return nil
		})
		if n := e.num(t, "SELECT count(*) FROM tenant_pending_deletions WHERE tenant_id = $1", orgA); n != 0 {
			t.Fatalf("%d pending deletions left", n)
		}
		if n := s3Count(t, "attachments/cells/"+cellA+"/tenants/"+orgA+"/"); n != 0 {
			t.Fatalf("%d tenant A objects left", n)
		}
		if after := snapB(); after != before {
			t.Fatalf("tenant B changed: %s -> %s", before, after)
		}
		if !s3Exists(t, keyB1) {
			t.Fatal("tenant B object was deleted")
		}
		if c := revisionDate(t, r2, e.accessToken(t, b1)); c != 200 {
			t.Fatalf("tenant B rejected after A's purge: %d", c)
		}
		time.Sleep(2 * time.Second) // more polls must not resurrect A
		if r := e.mustTenant(t, orgA); r.Status != "deleted" {
			t.Fatalf("deleted tenant changed: %+v", r)
		}
	})

	t.Run("8 restart and restore reconciliation", func(t *testing.T) {
		cursor := func(name string) int64 {
			return e.num(t, "SELECT COALESCE((SELECT revision FROM worker_sync_cursors WHERE name = $1), 0)", name)
		}
		orgsCur, erasedCur := cursor("suite_orgs"), cursor("suite_erased")
		if orgsCur == 0 || erasedCur == 0 {
			t.Fatalf("cursors not saved: orgs %d erased %d", orgsCur, erasedCur)
		}

		e.stopWorker(t)
		e.kyid.resetSinces()
		e.startWorker(t, false)
		if o, er := e.kyid.sinces(); len(o) == 0 || o[0] != orgsCur || len(er) == 0 || er[0] != erasedCur {
			t.Fatalf("normal restart did not resume from cursors %d/%d: %v %v", orgsCur, erasedCur, o, er)
		}

		seqB := e.mustTenant(t, orgB).ReportSeq
		e.stopWorker(t)
		e.kyid.resetSinces()
		e.startWorker(t, true)
		if o, er := e.kyid.sinces(); len(o) == 0 || o[0] != 0 || len(er) == 0 || er[0] != 0 {
			t.Fatalf("from-zero restart did not start at 0: %v %v", o, er)
		}
		eventually(t, 10*time.Second, "B reports after restore", func() error {
			r := e.mustTenant(t, orgB)
			if r.ReportSeq <= seqB || r.Applied <= seqB {
				return fmt.Errorf("seq %d applied %d, before %d", r.ReportSeq, r.Applied, seqB)
			}
			return nil
		})
		for _, x := range e.kyid.history(orgB) {
			if x.Result == "stale" && x.Seq > seqB {
				t.Fatalf("restore produced a stale report: %+v", x)
			}
		}
		if r := e.mustTenant(t, orgA); r.Status != "deleted" {
			t.Fatalf("restore replay changed deleted tenant A: %+v", r)
		}
		if n := e.num(t, "SELECT count(*) FROM users WHERE uuid = $1", a1.uuid); n != 0 {
			t.Fatal("restore replay resurrected the erased user")
		}
		if cursor("suite_orgs") < orgsCur || cursor("suite_erased") < erasedCur {
			t.Fatal("cursor moved backwards")
		}
	})

	t.Run("9 cells C4 and C5 invariants", func(t *testing.T) {
		// C5: direct internal API and signed webhook refuse unserved-cell orgC with 403.
		if r := internal(t, r1, "POST", "orgs/reconcile", map[string]any{
			"orgs": []map[string]any{{
				"id": orgC, "status": "active", "enabled": true, "home_region": foreignCell, "revision": 100,
			}},
			"touch_all_active": false,
		}); r.code != 403 {
			t.Fatalf("reconcile for unserved cell: want 403, got %d %s", r.code, r.body)
		}
		if _, ok := e.tenant(t, orgC); ok {
			t.Fatal("unserved-cell orgC was created by direct reconcile")
		}
		if r := internal(t, r1, "POST", "users/sync", map[string]any{
			"event_type": "user.updated", "issuer": issuer, "subject": "sub-c1",
			"tenant_id": orgC, "email": "c1@e2e.test", "display_name": "C1", "active": true,
		}); r.code != 403 {
			t.Fatalf("users/sync for unserved cell: want 403, got %d %s", r.code, r.body)
		}
		evC := map[string]any{"id": "sub-c1", "externalId": "sub-c1", "userName": "c1", "active": true, "org_id": orgC}
		if r := e.webhook(t, "user.updated", fmt.Sprintf("evt-c5-%d", time.Now().UnixNano()), evC); r.code != 403 {
			t.Fatalf("webhook for unserved cell: want 403, got %d %s", r.code, r.body)
		}

		// C5: an erasure for foreign orgC advances suite_erased cursor without stalling.
		erasedBefore := e.num(t, "SELECT COALESCE((SELECT revision FROM worker_sync_cursors WHERE name = 'suite_erased'), 0)")
		e.kyid.erase("sub-c-erased", orgC)
		eventually(t, 15*time.Second, "foreign erasure skipped and cursor advanced", func() error {
			cur := e.num(t, "SELECT COALESCE((SELECT revision FROM worker_sync_cursors WHERE name = 'suite_erased'), 0)")
			if cur <= erasedBefore {
				return fmt.Errorf("cursor still %d", cur)
			}
			return nil
		})

		// C4: mutating orgB's home_region refuses the move, fences orgB, and stays fenced across polls.
		tokB1 := e.accessToken(t, b1)
		if c := revisionDate(t, r2, tokB1); c != 200 {
			t.Fatalf("b1 before C4 move: %d", c)
		}
		beforeB := e.mustTenant(t, orgB)
		e.kyid.setOrg(orgB, "active", true, foreignCell)
		eventually(t, 15*time.Second, "orgB fenced on C4 home_region mismatch", func() error {
			r := e.mustTenant(t, orgB)
			if r.Epoch != beforeB.Epoch+1 || r.AuthorityAt != nil {
				return fmt.Errorf("%+v", r)
			}
			return nil
		})
		// Wait past a subsequent empty heartbeat poll to prove touch_all_active does not un-fence orgB.
		time.Sleep(2 * time.Second)
		afterB := e.mustTenant(t, orgB)
		if afterB.HomeRegion != cellB {
			t.Fatalf("C4 violation: orgB home_region mutated to %q, want %q", afterB.HomeRegion, cellB)
		}
		if afterB.AuthorityAt != nil || afterB.Ceiling != 0 {
			t.Fatalf("orgB did not stay fenced after C4 mismatch: %+v", afterB)
		}
		if c := revisionDate(t, r2, tokB1); c == 200 {
			t.Fatal("replica 2 still accepts b1 token after C4 mismatch fence")
		}
	})
}

func callErrAttach(base, token, cipher string, size int64) (resp, error) {
	body, _ := json.Marshal(map[string]any{"key": "2.a|b|c", "fileName": "2.f|g|h", "fileSize": size})
	return callErr("POST", base+"/api/ciphers/"+cipher+"/attachment/v2", bearer(token), body)
}

// The worker can reach a different replica after its startup health check.
func TestLiveHostedJourneyStaffBinding(t *testing.T) {
	e := setup(t)
	health := call(t, "GET", internalBase[r1]+"/internal/tenancy/v1/health", bearer(internalToken), nil)
	if health.code != http.StatusOK {
		t.Fatalf("health without binding: %d", health.code)
	}

	org := map[string]any{"id": orgA, "status": "active", "enabled": true, "home_region": cellA}
	user := map[string]any{"issuer": issuer, "subject": "staff-binding-test", "tenant_id": orgA}
	syncUser := map[string]any{
		"issuer": issuer, "subject": "staff-binding-test", "tenant_id": orgA,
		"event_type": "user.created", "active": true,
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"POST", "orgs/reconcile", map[string]any{"orgs": []any{org}}},
		{"POST", "users/logout", user},
		{"POST", "users/sync", syncUser},
		{"POST", "users/erase", user},
		{"POST", "storage/prepare", map[string]any{}},
		{"POST", "storage/apply", map[string]any{"sent_at": time.Now().Unix()}},
		{"POST", "storage/repair-seq", map[string]any{"org_id": orgA, "next_seq": 100}},
		{"POST", "tenants/" + orgA + "/purge/begin", nil},
		{"GET", "cleanup/pending?limit=1", nil},
		{"POST", "cleanup/complete", map[string]any{}},
	} {
		if tc.path == "cleanup/complete" {
			id := e.str(t, "SELECT id FROM tenant_pending_deletions WHERE tenant_id = $1", orgA)
			tc.body = map[string]any{"completed_ids": []string{id}}
		}
		var raw []byte
		if tc.body != nil {
			var err error
			raw, err = json.Marshal(tc.body)
			must(t, err)
		}
		for _, ids := range [][]string{nil, {orgA}, {staffOrgID, orgA}} {
			req, err := http.NewRequest(tc.method, internalBase[r2]+"/internal/tenancy/v1/"+tc.path, bytes.NewReader(raw))
			must(t, err)
			req.Header.Set("Authorization", "Bearer "+internalToken)
			req.Header.Set("Content-Type", "application/json")
			for _, id := range ids {
				req.Header.Add("X-Ky-Staff-Org-ID", id)
			}
			res, err := httpc.Do(req)
			must(t, err)
			res.Body.Close()
			if res.StatusCode != http.StatusPreconditionFailed {
				t.Errorf("%s with staff IDs %v: want 412, got %d", tc.path, ids, res.StatusCode)
			}
		}
		if tc.path == "orgs/reconcile" {
			if _, ok := e.tenant(t, orgA); ok {
				t.Error("refused reconcile created a tenant")
			}
		}
		if strings.HasSuffix(tc.path, "/purge/begin") {
			if row, _ := e.tenant(t, orgA); row.Status != "active" {
				t.Error("refused purge changed tenant status")
			}
		}
		if tc.path == "cleanup/complete" && e.mustTenant(t, orgA).Status != "purge_pending" {
			t.Error("refused cleanup finalized the purge")
		}
		if r := internal(t, r2, tc.method, tc.path, tc.body); r.code != http.StatusOK {
			t.Fatalf("%s with matching staff ID: %d %s", tc.path, r.code, r.body)
		}
	}
	if e.mustTenant(t, orgA).Status != "deleted" {
		t.Error("matching cleanup did not finalize the customer purge")
	}
}
