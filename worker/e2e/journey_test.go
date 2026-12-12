package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// member is a KyIdentity user and the vault keys only their own client holds.
type member struct {
	sub, email, org, password string
	uuid                      string
	userKey, privateKey       []byte // privateKey is PKCS#8 DER
	kitSecret                 string
}

const kdfIterations = 600000

func (m *member) claims() map[string]any { return kyClaims(m.sub, m.email, m.org) }

func (m *member) device() string { return "e2e-device-" + m.sub }

type tokenAnswer struct {
	AccessToken   string  `json:"access_token"`
	RefreshToken  *string `json:"refresh_token"`
	Key           string  `json:"Key"`
	PrivateKey    string  `json:"PrivateKey"`
	KdfIterations int     `json:"KdfIterations"`
}

func signedIn(t *testing.T, r resp) tokenAnswer {
	t.Helper()
	if r.code != 200 {
		t.Fatalf("sign-in: %d %s", r.code, r.body)
	}
	var a tokenAnswer
	r.json(t, &a)
	return a
}

// onboard is a member's first sign-in: KyIdentity SSO provisions the account, then the client
// sets it up the hosted way (spec §2.3: stock set-password is refused) and keeps a master
// password only, as a Bitwarden client would have wrapped it.
func (e *env) onboard(t *testing.T, m *member) {
	t.Helper()
	tok := signedIn(t, e.ssoSignIn(t, r1, m.claims(), m.device()))
	m.uuid = e.str(t, "SELECT uuid FROM users WHERE email = $1", m.email)
	if e.str(t, "SELECT tenant_id FROM users WHERE uuid = $1", m.uuid) != m.org {
		t.Fatalf("%s provisioned outside org %s", m.email, m.org)
	}
	e.keyringSetup(t, r1, tok.AccessToken, m, true)
	if r := call(t, "DELETE", r1+"/api/tenancy/keyring/wrap", bearer(tok.AccessToken),
		[]byte(`{"masterPasswordHash":"`+masterPasswordHash(masterKey(m.password, m.email, kdfIterations), m.password)+`"}`)); r.code != 200 {
		t.Fatalf("remove keyring wrap for %s: %d %s", m.email, r.code, r.body)
	}
}

func jwtPayload(t *testing.T, jwt string) map[string]any {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("malformed JWT: %q", jwt)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	must(t, err)
	var claims map[string]any
	must(t, json.Unmarshal(raw, &claims))
	return claims
}

func jwtSID(t *testing.T, jwt string) string {
	t.Helper()
	sid, _ := jwtPayload(t, jwt)["sid"].(string)
	if sid == "" {
		t.Fatalf("hosted JWT missing sid claim: %v", jwtPayload(t, jwt))
	}
	return sid
}

// keyringSetup is a hosted first open through POST /api/tenancy/keyring/initialize, then, with
// m.password set, the optional master password (§3.2). Only the proofs are seeded: the
// one-shot allowance a delivered keyring handoff grants, and a verified KyIdentity step-up.
// Every key write goes through the real routes.
func (e *env) keyringSetup(t *testing.T, base, token string, m *member, withPassword bool) {
	t.Helper()
	sid := jwtSID(t, token)
	m.userKey = make([]byte, 64)
	_, _ = rand.Read(m.userKey)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	m.privateKey, err = x509.MarshalPKCS8PrivateKey(rk)
	must(t, err)
	pub, err := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	must(t, err)
	// keyring/1 envelope shape: 0x01 | key_version (BE) | nonce | AES-GCM(user key) | tag. The
	// vault stores it opaquely; no stock client reads it.
	envelope := make([]byte, 97)
	_, _ = rand.Read(envelope)
	copy(envelope, []byte{1, 0, 0, 0, 1})
	e.exec(t, `INSERT INTO sso_key_setup (device_uuid, user_uuid, session_id, expires_at)
		VALUES ($1, $2, $3, (now() AT TIME ZONE 'utc') + interval '1 minute')`, m.device(), m.uuid, sid)
	body, _ := json.Marshal(map[string]any{
		"keyringUserKey": std.EncodeToString(envelope), "keyVersion": 1,
		"publicKey": std.EncodeToString(pub), "encryptedPrivateKey": encString(m.userKey, m.privateKey),
	})
	if r := call(t, "POST", base+"/api/tenancy/keyring/initialize", bearer(token), body); r.code != 200 {
		t.Fatalf("keyring initialize for %s: %d %s", m.email, r.code, r.body)
	}
	if !withPassword {
		return
	}
	e.exec(t, `INSERT INTO sso_stepup (device_uuid, user_uuid, session_id, state, verifier, verified, created_at, expires_at)
		VALUES ($1, $2, $3, 'kykeyring.e2e', 'v', TRUE, now() AT TIME ZONE 'utc', (now() AT TIME ZONE 'utc') + interval '5 minutes')`,
		m.device(), m.uuid, sid)
	mk := masterKey(m.password, m.email, kdfIterations)
	body, _ = json.Marshal(map[string]any{
		"kdf": 0, "kdfIterations": kdfIterations,
		"key": encString(stretch(mk), m.userKey), "masterPasswordHash": masterPasswordHash(mk, m.password),
	})
	if r := call(t, "POST", base+"/api/tenancy/keyring/master-password", bearer(token), body); r.code != 200 {
		t.Fatalf("keyring master password for %s: %d %s", m.email, r.code, r.body)
	}
}

// unlock is the client after sign-in: the master password unwraps the user key the vault
// returned, and that key opens the private key.
func (m *member) unlock(t *testing.T, a tokenAnswer) []byte {
	t.Helper()
	if a.KdfIterations != kdfIterations {
		t.Fatalf("%s: KdfIterations %d", m.email, a.KdfIterations)
	}
	uk, err := decString(stretch(masterKey(m.password, m.email, a.KdfIterations)), a.Key)
	if err != nil || !bytes.Equal(uk, m.userKey) {
		t.Fatalf("%s: master password did not unlock the vault: %v", m.email, err)
	}
	pk, err := decString(uk, a.PrivateKey)
	if err != nil || !bytes.Equal(pk, m.privateKey) {
		t.Fatalf("%s: private key did not open: %v", m.email, err)
	}
	return uk
}

func (m *member) addItem(t *testing.T, base, token, name string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"type": 2, "name": encString(m.userKey, []byte(name)),
		"secureNote": map[string]int{"type": 0}, "encryptedFor": m.uuid})
	var r resp
	// Hosted writes need a storage grant; the worker installs one within a few seconds.
	eventually(t, 20*time.Second, "create item "+name, func() error {
		r = call(t, "POST", base+"/api/ciphers", bearer(token), body)
		if r.code != 200 {
			return fmt.Errorf("%d %s", r.code, r.body)
		}
		return nil
	})
	var c struct {
		ID string `json:"id"`
	}
	r.json(t, &c)
	return c.ID
}

// items decrypts every cipher name in a sync or export answer with key.
func items(t *testing.T, r resp, key []byte) map[string]string {
	t.Helper()
	if r.code != 200 {
		t.Fatalf("read vault: %d %s", r.code, r.body)
	}
	var v struct {
		Ciphers []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"ciphers"`
	}
	r.json(t, &v)
	out := map[string]string{}
	for _, c := range v.Ciphers {
		name, err := decString(key, c.Name)
		if err != nil {
			out[c.ID] = "<not this user's key>"
			continue
		}
		out[c.ID] = string(name)
	}
	return out
}

func (e *env) saveKit(t *testing.T, m *member, token string) {
	t.Helper()
	secret, p := newKit(m.userKey, m.privateKey, m.org, m.uuid)
	p.MasterPasswordHash = masterPasswordHash(masterKey(m.password, m.email, kdfIterations), m.password)
	body, _ := json.Marshal(p)
	eventually(t, 20*time.Second, "save recovery kit", func() error {
		if r := call(t, "PUT", r1+"/api/tenancy/recovery/personal", bearer(token), body); r.code != 200 {
			return fmt.Errorf("%d %s", r.code, r.body)
		}
		return nil
	})
	m.kitSecret = secret
}

// recover is the Personal Recovery Kit path: the kit secret, not the master password,
// opens the stored envelope; the recovered user key must open the private key and items.
func (m *member) recover(t *testing.T, base, token string) []byte {
	t.Helper()
	r := call(t, "GET", base+"/api/tenancy/recovery/personal", bearer(token), nil)
	if r.code != 200 {
		t.Fatalf("%s: read kit: %d %s", m.email, r.code, r.body)
	}
	var p kitPayload
	r.json(t, &p)
	uk, pk, err := openKit(p, m.kitSecret, m.org, m.uuid)
	if err != nil || !bytes.Equal(uk, m.userKey) || !bytes.Equal(pk, m.privateKey) {
		t.Fatalf("%s: recovery kit did not recover the keys: %v", m.email, err)
	}
	return uk
}

// backup and restore the vault database the way an operator would: pg_dump, then drop the
// database and pg_restore it with every replica and the worker stopped.
func (e *env) backup(t *testing.T) {
	run(t, "docker", "exec", "kyvault-e2e-pg", "pg_dump", "-U", "vault", "-d", "vault", "-Fc", "-f", "/tmp/vault.dump")
}

func (e *env) restore(t *testing.T) {
	t.Helper()
	e.stopWorker(t)
	run(t, "docker", "rm", "-f", "kyvault-e2e-r1", "kyvault-e2e-r2")
	run(t, "docker", "exec", "kyvault-e2e-pg", "psql", "-U", "vault", "-d", "postgres", "-v", "ON_ERROR_STOP=1",
		"-c", "DROP DATABASE vault WITH (FORCE)", "-c", "CREATE DATABASE vault")
	run(t, "docker", "exec", "kyvault-e2e-pg", "pg_restore", "-U", "vault", "-d", "vault", "--exit-on-error", "/tmp/vault.dump")
	e.db.Reset()
	data := filepath.Join(e.dir, "data")
	startReplica(t, "kyvault-e2e-r1", data, replicaEnv(r1Port))
	waitAlive(t, "kyvault-e2e-r1", r1)
	startReplica(t, "kyvault-e2e-r2", data, replicaEnv(r2Port))
	waitAlive(t, "kyvault-e2e-r2", r2)
	e.startWorker(t, true) // TENANCY_RECONCILE_FROM_ZERO, as MULTI_TENANCY.md prescribes
}

func (e *env) waitStatus(t *testing.T, org, status string) {
	t.Helper()
	eventually(t, 20*time.Second, org+" "+status, func() error {
		if r, ok := e.tenant(t, org); !ok || r.Status != status || r.AuthorityAt == nil {
			return fmt.Errorf("%+v", r)
		}
		return nil
	})
}

// TestLiveHostedJourney is the hosted product path end to end on the real binaries: KyIdentity
// SSO sign-in, master-password unlock, Personal Recovery Kit recovery, a database backup and
// restore, isolation afterwards, and the restricted export of a deletion-scheduled org.
func TestLiveHostedJourney(t *testing.T) {
	e := setup(t)
	e.kyid.setOrg(orgA, "active", true, cellA)
	e.kyid.setOrg(orgB, "active", true, cellB)
	e.startWorker(t, false)
	e.waitStatus(t, orgA, "active")
	e.waitStatus(t, orgB, "active")

	alice := &member{sub: "sub-alice", email: "alice@e2e.test", org: orgA, password: "alice master password"}
	carol := &member{sub: "sub-carol", email: "carol@e2e.test", org: orgA, password: "carol master password"}
	bob := &member{sub: "sub-bob", email: "bob@e2e.test", org: orgB, password: "bob master password"}
	ids := map[string]string{}
	var orgItem string

	t.Run("1 SSO sign-in, unlock and items across replicas", func(t *testing.T) {
		for _, m := range []*member{alice, carol, bob} {
			e.onboard(t, m)
			tok := signedIn(t, e.ssoSignIn(t, r2, m.claims(), m.device()))
			key := m.unlock(t, tok)
			ids[m.sub] = m.addItem(t, r1, tok.AccessToken, m.email+" secret")
			if got := items(t, call(t, "GET", r2+"/api/sync", bearer(tok.AccessToken), nil), key); got[ids[m.sub]] != m.email+" secret" || len(got) != 1 {
				t.Fatalf("%s sync on the other replica: %v", m.email, got)
			}
		}
		// Alice owns an organisation in orgA with one shared item: the export must leave it out.
		org := "0a000000-0000-4000-8000-0000000000a9"
		orgItem = "c0a90000-0000-4000-8000-0000000000a9"
		e.exec(t, `INSERT INTO organizations (uuid, name, billing_email, tenant_id) VALUES ($1, 'org', 'o@e2e.test', $2)`, org, orgA)
		for _, u := range []struct {
			uuid  string
			atype int
		}{{alice.uuid, 0}, {carol.uuid, 2}} {
			e.exec(t, `INSERT INTO users_organizations (uuid, user_uuid, org_uuid, access_all, akey, status, atype)
				VALUES (gen_random_uuid()::text, $1, $2, TRUE, 'envelope', 2, $3)`, u.uuid, org, u.atype)
		}
		e.exec(t, `INSERT INTO ciphers (uuid, created_at, updated_at, user_uuid, organization_uuid, atype, name, data, tenant_id)
			VALUES ($1, now(), now(), NULL, $2, 2, '2.n|a|b', '{}', $3)`, orgItem, org, orgA)
	})

	t.Run("1b sync ignores edges into another tenant", func(t *testing.T) {
		// A replica that ran misconfigured left alice (orgA) a membership in an orgB organisation,
		// with a collection, a policy and two items: one of orgB's, and one stamped with orgA.
		const foreign, theirs, stamped, coll = "0b000000-0000-4000-8000-0000000000b9",
			"c0b90000-0000-4000-8000-0000000000b9", "c0b90000-0000-4000-8000-0000000000ba", "c1b90000-0000-4000-8000-0000000000b9"
		e.exec(t, `INSERT INTO organizations (uuid, name, billing_email, tenant_id) VALUES ($1, 'theirs', 'b@e2e.test', $2)`, foreign, orgB)
		e.exec(t, `INSERT INTO users_organizations (uuid, user_uuid, org_uuid, access_all, akey, status, atype)
			VALUES (gen_random_uuid()::text, $1, $2, TRUE, 'envelope', 2, 0)`, alice.uuid, foreign)
		for _, c := range []struct{ id, tenant string }{{theirs, orgB}, {stamped, orgA}} {
			e.exec(t, `INSERT INTO ciphers (uuid, created_at, updated_at, user_uuid, organization_uuid, atype, name, data, tenant_id)
				VALUES ($1, now(), now(), NULL, $2, 2, '2.n|a|b', '{}', $3)`, c.id, foreign, c.tenant)
		}
		e.exec(t, `INSERT INTO collections (uuid, org_uuid, name) VALUES ($1, $2, '2.c|a|b')`, coll, foreign)
		e.exec(t, `INSERT INTO users_collections (user_uuid, collection_uuid, read_only, hide_passwords, manage)
			VALUES ($1, $2, FALSE, FALSE, TRUE)`, alice.uuid, coll)
		e.exec(t, `INSERT INTO org_policies (uuid, org_uuid, atype, enabled, data, revision_date)
			VALUES (gen_random_uuid()::text, $1, 1, TRUE, '{}', now())`, foreign)
		defer func() {
			for _, q := range []string{"DELETE FROM org_policies WHERE org_uuid = $1", "DELETE FROM users_collections WHERE collection_uuid IN (SELECT uuid FROM collections WHERE org_uuid = $1)",
				"DELETE FROM collections WHERE org_uuid = $1", "DELETE FROM ciphers WHERE organization_uuid = $1",
				"DELETE FROM users_organizations WHERE org_uuid = $1", "DELETE FROM organizations WHERE uuid = $1"} {
				e.exec(t, q, foreign)
			}
		}()

		tok := signedIn(t, e.ssoSignIn(t, r1, alice.claims(), alice.device())).AccessToken
		r := call(t, "GET", r2+"/api/sync", bearer(tok), nil)
		got := items(t, r, alice.userKey)
		if _, ok := got[orgItem]; !ok || len(got) != 2 {
			t.Fatalf("alice's sync should hold her item and her own org's item %s: %v", orgItem, got)
		}
		var v struct {
			Profile struct {
				Organizations []struct {
					ID string `json:"id"`
				} `json:"organizations"`
			} `json:"profile"`
			Collections []struct {
				ID string `json:"id"`
			} `json:"collections"`
			Policies []struct {
				OrganizationID string `json:"organizationId"`
			} `json:"policies"`
		}
		r.json(t, &v)
		if len(v.Profile.Organizations) != 1 || len(v.Collections) != 0 || len(v.Policies) != 0 {
			t.Fatalf("sync shows another tenant's organisation material: %s", r.body)
		}
		for _, id := range []string{theirs, stamped} {
			if r := call(t, "GET", r1+"/api/ciphers/"+id, bearer(tok), nil); r.code == 200 {
				t.Fatalf("read item %s through a cross-tenant membership: %s", id, r.body)
			}
		}
	})

	t.Run("1c folders and settings are capped", func(t *testing.T) {
		tok := signedIn(t, e.ssoSignIn(t, r1, carol.claims(), carol.device())).AccessToken
		folder := func(name string) resp {
			body, _ := json.Marshal(map[string]string{"name": name})
			return call(t, "POST", r1+"/api/folders", bearer(tok), body)
		}
		if r := folder(strings.Repeat("a", 4097)); r.code != 400 {
			t.Fatalf("4097-byte folder name: want 400, got %d", r.code)
		}
		if r := folder(strings.Repeat("a", 4096)); r.code != 200 {
			t.Fatalf("4096-byte folder name: %d %s", r.code, r.body)
		}
		e.exec(t, `INSERT INTO folders (uuid, created_at, updated_at, user_uuid, name)
			SELECT gen_random_uuid()::text, now(), now(), $1, '2.f|a|b' FROM generate_series(1, 998)`, carol.uuid)
		defer e.exec(t, "DELETE FROM folders WHERE user_uuid = $1", carol.uuid)
		// A create racing another one at 999 folders waits for it under the user row lock, then
		// recounts: the other create (this transaction) takes folder 1000.
		ctx := context.Background()
		tx, err := e.db.Begin(ctx)
		must(t, err)
		t.Cleanup(func() { _ = tx.Rollback(ctx) })
		_, err = tx.Exec(ctx, "SELECT uuid FROM users WHERE uuid = $1 FOR UPDATE", carol.uuid)
		must(t, err)
		_, err = tx.Exec(ctx, `INSERT INTO folders (uuid, created_at, updated_at, user_uuid, name)
			VALUES (gen_random_uuid()::text, now(), now(), $1, '2.f|a|b')`, carol.uuid)
		must(t, err)
		body, _ := json.Marshal(map[string]string{"name": "2.f|a|b"})
		r := e.commitWhenBlocked(t, tx, func() (resp, error) { return callErr("POST", r1+"/api/folders", bearer(tok), body) })
		if n := e.num(t, "SELECT count(*) FROM folders WHERE user_uuid = $1", carol.uuid); r.code != 400 || n != 1000 {
			t.Fatalf("create racing folder 1000: %d, %d folders", r.code, n)
		}
		imp, _ := json.Marshal(map[string]any{"ciphers": []any{}, "folderRelationships": []any{},
			"folders": []map[string]string{{"name": "2.f|a|b"}}})
		if r := call(t, "POST", r1+"/api/ciphers/import", bearer(tok), imp); r.code != 400 {
			t.Fatalf("import past the folder cap: want 400, got %d %s", r.code, r.body)
		}
		big, _ := json.Marshal(map[string]any{"equivalentDomains": [][]string{{strings.Repeat("a", 65536)}}})
		if r := call(t, "POST", r1+"/api/settings/domains", bearer(tok), big); r.code != 400 {
			t.Fatalf("64 KiB of domain settings: want 400, got %d", r.code)
		}
	})

	t.Run("1d key rotation cannot store an oversized folder name", func(t *testing.T) {
		dave := &member{sub: "sub-dave", email: "dave@e2e.test", org: orgA, password: "dave master password"}
		e.onboard(t, dave)
		tok := signedIn(t, e.ssoSignIn(t, r1, dave.claims(), dave.device())).AccessToken
		fb, _ := json.Marshal(map[string]string{"name": "2.f|a|b"})
		var f struct {
			ID string `json:"id"`
		}
		r := call(t, "POST", r1+"/api/folders", bearer(tok), fb)
		r.json(t, &f)
		mp := masterPasswordHash(masterKey(dave.password, dave.email, kdfIterations), dave.password)
		pub := e.str(t, "SELECT public_key FROM users WHERE uuid = $1", dave.uuid)
		rotation := func(name string) []byte {
			body, _ := json.Marshal(map[string]any{
				"oldMasterKeyAuthenticationHash": mp,
				"accountUnlockData": map[string]any{"emergencyAccessUnlockData": []any{}, "organizationAccountRecoveryUnlockData": []any{},
					"masterPasswordUnlockData": map[string]any{"kdfType": 0, "kdfIterations": kdfIterations, "email": dave.email,
						"masterKeyAuthenticationHash": mp, "masterKeyEncryptedUserKey": "2.a|b|c"}},
				"accountKeys": map[string]string{"userKeyEncryptedAccountPrivateKey": "2.a|b|c", "accountPublicKey": pub},
				"accountData": map[string]any{"ciphers": []any{}, "sends": []any{},
					"folders": []map[string]string{{"id": f.ID, "name": name}}},
			})
			return body
		}
		const path = "/api/accounts/key-management/rotate-user-account-keys"
		akey := e.str(t, "SELECT akey FROM users WHERE uuid = $1", dave.uuid)
		if r := call(t, "POST", r1+path, bearer(tok), rotation(strings.Repeat("a", 4097))); r.code != 400 ||
			!strings.Contains(string(r.body), "folder name is limited") {
			t.Fatalf("key rotation with a 4097-byte folder name: want the folder cap, got %d %s", r.code, r.body)
		}
		if e.str(t, "SELECT name FROM folders WHERE uuid = $1", f.ID) != "2.f|a|b" ||
			e.str(t, "SELECT akey FROM users WHERE uuid = $1", dave.uuid) != akey {
			t.Fatal("a refused key rotation changed the account")
		}
		// The control: the same rotation with an ordinary name goes through.
		if r := call(t, "POST", r1+path, bearer(tok), rotation("2.g|a|b")); r.code != 200 {
			t.Fatalf("key rotation with an ordinary folder name: %d %s", r.code, r.body)
		}
	})

	t.Run("1e a deleted member's address starts a new vault", func(t *testing.T) {
		dana := &member{sub: "sub-dana", email: "dana@e2e.test", org: orgA, password: "dana master password"}
		e.onboard(t, dana)
		tok := signedIn(t, e.ssoSignIn(t, r1, dana.claims(), dana.device()))
		dana.addItem(t, r1, tok.AccessToken, "dana secret")
		ev := map[string]any{"id": dana.sub, "externalId": dana.sub, "userName": "dana", "active": false, "org_id": orgA}
		deleted := func(n int) {
			t.Helper()
			// KyIdentity redelivers under a new event id, so each one reaches the vault.
			if r := e.webhook(t, "user.deleted", fmt.Sprintf("evt-dana-%d-%d", n, time.Now().UnixNano()), ev); r.code != 200 {
				t.Fatalf("user.deleted %d: %d %s", n, r.code, r.body)
			}
		}
		deleted(1)
		deleted(2)
		if n := e.num(t, "SELECT count(*) FROM users WHERE email = $1", dana.email); n != 0 {
			t.Fatal("user.deleted kept the account and its email")
		}
		if n := e.num(t, "SELECT count(*) FROM ciphers WHERE user_uuid = $1", dana.uuid); n != 0 {
			t.Fatal("user.deleted kept the vault items")
		}

		// The address returns as a new KyIdentity user in another org: a new, empty vault.
		again := &member{sub: "sub-dana-2", email: dana.email, org: orgB, password: "a new master password"}
		e.onboard(t, again)
		if again.uuid == dana.uuid {
			t.Fatal("the returning address got the old account")
		}
		tok = signedIn(t, e.ssoSignIn(t, r2, again.claims(), again.device()))
		key := again.unlock(t, tok)
		if got := items(t, call(t, "GET", r2+"/api/sync", bearer(tok.AccessToken), nil), key); len(got) != 0 {
			t.Fatalf("new vault is not empty: %v", got)
		}
		// A late replay of the old subject's deletion leaves the new account alone.
		deleted(3)
		if n := e.num(t, "SELECT count(*) FROM users WHERE uuid = $1 AND enabled", again.uuid); n != 1 {
			t.Fatal("a replayed user.deleted touched the new account")
		}
		if r := call(t, "GET", r1+"/api/sync", bearer(tok.AccessToken), nil); r.code != 200 {
			t.Fatalf("new account after replay: %d %s", r.code, r.body)
		}
	})

	t.Run("2 Personal Recovery Kit recovers the vault key", func(t *testing.T) {
		for _, m := range []*member{alice, bob} {
			tok := signedIn(t, e.ssoSignIn(t, r1, m.claims(), m.device()))
			e.saveKit(t, m, tok.AccessToken)
			key := m.recover(t, r2, tok.AccessToken)
			if got := items(t, call(t, "GET", r1+"/api/sync", bearer(tok.AccessToken), nil), key); got[ids[m.sub]] != m.email+" secret" {
				t.Fatalf("%s: recovered key does not open the vault: %v", m.email, got)
			}
		}
	})

	t.Run("2b a session alone cannot enrol a reset credential", func(t *testing.T) {
		tok := signedIn(t, e.ssoSignIn(t, r1, bob.claims(), bob.device()))
		stored := e.str(t, "SELECT recovery_auth_hash FROM tenant_recovery_bundles WHERE user_uuid = $1", bob.uuid)
		_, forged := newKit(bob.userKey, bob.privateKey, bob.org, bob.uuid)
		wrong := "a guessed master password"
		for _, mp := range []string{"", masterPasswordHash(masterKey(wrong, bob.email, kdfIterations), wrong)} {
			forged.MasterPasswordHash = mp
			body, _ := json.Marshal(forged)
			if r := call(t, "PUT", r1+"/api/tenancy/recovery/personal", bearer(tok.AccessToken), body); r.code != 403 {
				t.Fatalf("kit with a proof but master password hash %q: want 403, got %d %s", mp, r.code, r.body)
			}
		}
		// Nor replace the kit with one that cannot reset, or revoke it (DB-M3).
		forged.RecoveryAuth, forged.MasterPasswordHash = "", ""
		body, _ := json.Marshal(forged)
		if r := call(t, "PUT", r1+"/api/tenancy/recovery/personal", bearer(tok.AccessToken), body); r.code != 403 {
			t.Fatalf("kit without a master password hash: want 403, got %d %s", r.code, r.body)
		}
		for _, mp := range []string{`{}`, `{"masterPasswordHash":""}`,
			`{"masterPasswordHash":"` + masterPasswordHash(masterKey(wrong, bob.email, kdfIterations), wrong) + `"}`} {
			if r := call(t, "DELETE", r1+"/api/tenancy/recovery/personal", bearer(tok.AccessToken), []byte(mp)); r.code == 200 {
				t.Fatalf("revoked the kit with %s", mp)
			}
		}
		if got := e.str(t, "SELECT recovery_auth_hash FROM tenant_recovery_bundles WHERE user_uuid = $1 AND revoked_at IS NULL", bob.uuid); got != stored {
			t.Fatal("a refused kit upload or revoke changed the stored kit")
		}
	})

	t.Run("2b2 a password change revokes every earlier refresh token", func(t *testing.T) {
		here := signedIn(t, e.ssoSignIn(t, r1, bob.claims(), bob.device()))
		other := signedIn(t, e.ssoSignIn(t, r2, bob.claims(), bob.device()+"-phone"))
		live := make([]string, 0, 2)
		for _, a := range []tokenAnswer{here, other} {
			r, err := refresh(r1, *a.RefreshToken)
			if err != nil || r.code != 200 {
				t.Fatalf("refresh before the password change: %v %d %s", err, r.code, r.body)
			}
			var rotated tokenAnswer
			r.json(t, &rotated)
			if rotated.RefreshToken == nil {
				t.Fatalf("refresh returned no refresh_token: %s", r.body)
			}
			live = append(live, *rotated.RefreshToken)
		}
		newPassword := "bob new master password"
		mk := masterKey(newPassword, bob.email, kdfIterations)
		body, _ := json.Marshal(map[string]string{
			"masterPasswordHash":    masterPasswordHash(masterKey(bob.password, bob.email, kdfIterations), bob.password),
			"newMasterPasswordHash": masterPasswordHash(mk, newPassword), "key": encString(stretch(mk), bob.userKey),
		})
		if r := call(t, "POST", r1+"/api/accounts/password", bearer(here.AccessToken), body); r.code != 200 {
			t.Fatalf("change password: %d %s", r.code, r.body)
		}
		bob.password = newPassword
		// A thief's copy of any device's refresh token, this one's included, stops working.
		for _, rt := range live {
			if r, err := refresh(r2, rt); err != nil || r.code == 200 {
				t.Fatalf("a refresh token survived the password change: %v %d", err, r.code)
			}
		}
	})

	t.Run("2b3 hosted session ceilings cap web SSO refresh and refuse expired or unbounded tokens", func(t *testing.T) {
		decodePayload := func(jwt string) map[string]any {
			t.Helper()
			return jwtPayload(t, jwt)
		}
		intClaim := func(m map[string]any, key string) int64 {
			t.Helper()
			v, ok := m[key].(float64)
			if !ok {
				t.Fatalf("missing numeric claim %q in %v", key, m)
			}
			return int64(v)
		}

		before := time.Now().Unix()
		signed := signedIn(t, e.ssoSignIn(t, r1, bob.claims(), bob.device()))
		if signed.RefreshToken == nil {
			t.Fatal("hosted web SSO sign-in returned no refresh_token")
		}
		accClaims := decodePayload(signed.AccessToken)
		refClaims := decodePayload(*signed.RefreshToken)
		after := time.Now().Unix()

		if exp := intClaim(accClaims, "exp"); exp < before+840 || exp > after+900 {
			t.Fatalf("hosted access token exp %d outside 15 min ceiling [%d..%d]", exp, before+840, after+900)
		}
		idleExp := intClaim(refClaims, "exp")
		absExp := intClaim(refClaims, "abs_exp")
		if idleExp < before+28740 || idleExp > after+28800 {
			t.Fatalf("hosted web refresh idle exp %d outside 8 h ceiling [%d..%d]", idleExp, before+28740, after+28800)
		}
		if absExp < before+86340 || absExp > after+86400 {
			t.Fatalf("hosted web refresh abs_exp %d outside 24 h ceiling [%d..%d]", absExp, before+86340, after+86400)
		}

		// Refresh via KyIdentity rotates the refresh token and preserves abs_exp unchanged.
		rr, err := refresh(r2, *signed.RefreshToken)
		if err != nil || rr.code != 200 {
			t.Fatalf("hosted web SSO refresh: %v %d %s", err, rr.code, rr.body)
		}
		var refreshed tokenAnswer
		rr.json(t, &refreshed)
		if refreshed.RefreshToken == nil {
			t.Fatalf("hosted refresh returned no refresh_token: %s", rr.body)
		}
		refClaims2 := decodePayload(*refreshed.RefreshToken)
		if gotAbs := intClaim(refClaims2, "abs_exp"); gotAbs != absExp {
			t.Fatalf("hosted refresh changed abs_exp from %d to %d", absExp, gotAbs)
		}
		if gotIdle := intClaim(refClaims2, "exp"); gotIdle > time.Now().Unix()+28800 || gotIdle > absExp {
			t.Fatalf("hosted refresh idle exp %d exceeded 8 h or abs_exp %d", gotIdle, absExp)
		}

		// An unattested client claiming desktop + allowed localhost callback still gets the web ceiling
		// and no native_session claim.
		deskBefore := time.Now().Unix()
		desk := signedIn(t, e.ssoSignInAs(t, r1, bob.claims(), bob.device()+"-desktop", "desktop", "http://localhost:8065", "8"))
		if desk.RefreshToken == nil {
			t.Fatal("desktop SSO sign-in returned no refresh_token")
		}
		deskRef := decodePayload(*desk.RefreshToken)
		deskAfter := time.Now().Unix()
		if _, hasNative := deskRef["native_session"]; hasNative {
			t.Fatalf("unattested desktop client received native_session claim: %v", deskRef)
		}
		if dIdle := intClaim(deskRef, "exp"); dIdle < deskBefore+28740 || dIdle > deskAfter+28800 {
			t.Fatalf("unattested desktop idle exp %d outside 8 h web ceiling [%d..%d]", dIdle, deskBefore+28740, deskAfter+28800)
		}
		if dAbs := intClaim(deskRef, "abs_exp"); dAbs < deskBefore+86340 || dAbs > deskAfter+86400 {
			t.Fatalf("unattested desktop abs_exp %d outside 24 h web ceiling [%d..%d]", dAbs, deskBefore+86340, deskAfter+86400)
		}

		// A keyring-unlocked web session (POST /identity/connect/authorize/keyring + binding claim)
		// receives the exact same hosted access, idle, and abs_exp ceilings and preserves abs_exp on refresh.
		krBefore := time.Now().Unix()
		kr := signedIn(t, e.ssoSignInKeyring(t, r1, bob.claims(), bob.device()+"-keyring"))
		if kr.RefreshToken == nil {
			t.Fatal("hosted keyring SSO sign-in returned no refresh_token")
		}
		if br := call(t, "POST", r1+"/api/tenancy/keyring/binding", bearer(kr.AccessToken), nil); br.code != 200 || !bytes.Contains(br.body, []byte(`"handoff_expected":true`)) {
			t.Fatalf("claim keyring binding: want 200 handoff_expected=true, got %d %s", br.code, br.body)
		}
		krAcc := decodePayload(kr.AccessToken)
		krRef := decodePayload(*kr.RefreshToken)
		krAfter := time.Now().Unix()
		if exp := intClaim(krAcc, "exp"); exp < krBefore+840 || exp > krAfter+900 {
			t.Fatalf("keyring access token exp %d outside 15 min ceiling [%d..%d]", exp, krBefore+840, krAfter+900)
		}
		krIdle := intClaim(krRef, "exp")
		krAbs := intClaim(krRef, "abs_exp")
		if krIdle < krBefore+28740 || krIdle > krAfter+28800 {
			t.Fatalf("keyring refresh idle exp %d outside 8 h ceiling [%d..%d]", krIdle, krBefore+28740, krAfter+28800)
		}
		if krAbs < krBefore+86340 || krAbs > krAfter+86400 {
			t.Fatalf("keyring refresh abs_exp %d outside 24 h ceiling [%d..%d]", krAbs, krBefore+86340, krAfter+86400)
		}
		krr, err := refresh(r2, *kr.RefreshToken)
		if err != nil || krr.code != 200 {
			t.Fatalf("keyring SSO refresh: %v %d %s", err, krr.code, krr.body)
		}
		var krRefreshed tokenAnswer
		krr.json(t, &krRefreshed)
		if krRefreshed.RefreshToken == nil {
			t.Fatalf("keyring refresh returned no refresh_token: %s", krr.body)
		}
		krRef2 := decodePayload(*krRefreshed.RefreshToken)
		krAcc2 := decodePayload(krRefreshed.AccessToken)
		krSID := jwtSID(t, kr.AccessToken)
		if krRef["sid"] != krSID || krAcc2["sid"] != krSID || krRef2["sid"] != krSID {
			t.Fatalf("keyring session id not preserved across refresh: acc=%v ref=%v acc2=%v ref2=%v",
				krAcc["sid"], krRef["sid"], krAcc2["sid"], krRef2["sid"])
		}
		if gotAbs := intClaim(krRef2, "abs_exp"); gotAbs != krAbs {
			t.Fatalf("keyring refresh changed abs_exp from %d to %d", krAbs, gotAbs)
		}
		if gotIdle := intClaim(krRef2, "exp"); gotIdle > time.Now().Unix()+28800 || gotIdle > krAbs {
			t.Fatalf("keyring refresh idle exp %d exceeded 8 h or abs_exp %d", gotIdle, krAbs)
		}

		// Plant a known device token and verify boundary refusals: idle expired, abs_exp expired, missing abs_exp, missing sid.
		devTok := "rt-ceiling-" + bob.uuid
		e.exec(t, "UPDATE devices SET refresh_token = $3 WHERE uuid = $1 AND user_uuid = $2", bob.device(), bob.uuid, devTok)
		now := time.Now().Unix()
		for _, tc := range []struct {
			name   string
			claims map[string]any
		}{
			{"idle expired at boundary", map[string]any{
				"nbf": now - 10, "exp": now, "abs_exp": now + 3600, "sid": "sid-ceiling-1",
				"iss": domain + "|login", "sub": "sso", "device_token": devTok,
				"token": map[string]any{"Refresh": "unused-1"}, "tid": orgB,
			}},
			{"absolute cap reached at boundary", map[string]any{
				"nbf": now - 10, "exp": now + 3600, "abs_exp": now, "sid": "sid-ceiling-2",
				"iss": domain + "|login", "sub": "sso", "device_token": devTok,
				"token": map[string]any{"Refresh": "unused-2"}, "tid": orgB,
			}},
			{"missing abs_exp fails closed", map[string]any{
				"nbf": now - 10, "exp": now + 3600, "sid": "sid-ceiling-3",
				"iss": domain + "|login", "sub": "sso", "device_token": devTok,
				"token": map[string]any{"Refresh": "unused-3"}, "tid": orgB,
			}},
			{"missing sid fails closed", map[string]any{
				"nbf": now - 10, "exp": now + 3600, "abs_exp": now + 3600,
				"iss": domain + "|login", "sub": "sso", "device_token": devTok,
				"token": map[string]any{"Refresh": "unused-4"}, "tid": orgB,
			}},
		} {
			forged := signRS256(e.vaultKey, map[string]any{"alg": "RS256", "typ": "JWT"}, tc.claims)
			if r, err := refresh(r1, forged); err != nil || r.code != 400 || bytes.Contains(r.body, []byte("access_token")) {
				t.Fatalf("%s: want 400 invalid_grant, got %v %d %s", tc.name, err, r.code, r.body)
			}
		}
	})

	t.Run("2c the kit resets a forgotten master password", func(t *testing.T) {
		tok := signedIn(t, e.ssoSignIn(t, r1, alice.claims(), alice.device()))
		var kit kitPayload
		call(t, "GET", r1+"/api/tenancy/recovery/personal", bearer(tok.AccessToken), nil).json(t, &kit)
		secret, err := kitSecretBytes(alice.kitSecret)
		must(t, err)
		salt, err := std.DecodeString(kit.KdfParams.Salt)
		must(t, err)
		userKey := alice.recover(t, r2, tok.AccessToken)

		newPassword := "alice new master password"
		mk := masterKey(newPassword, alice.email, kdfIterations)
		reset := func(proof string) resp {
			body, _ := json.Marshal(map[string]string{"recoveryAuth": proof,
				"newMasterPasswordHash": masterPasswordHash(mk, newPassword), "key": encString(stretch(mk), userKey)})
			return call(t, "POST", r2+"/api/tenancy/recovery/personal/reset", bearer(tok.AccessToken), body)
		}
		other := make([]byte, 32)
		_, _ = rand.Read(other)
		phone := signedIn(t, e.ssoSignIn(t, r2, alice.claims(), alice.device()+"-phone"))
		live := make([]string, 0, 2)
		for _, rt := range []*string{tok.RefreshToken, phone.RefreshToken} {
			r, err := refresh(r1, *rt)
			if err != nil || r.code != 200 {
				t.Fatalf("refresh before the reset: %v %d %s", err, r.code, r.body)
			}
			var rotated tokenAnswer
			r.json(t, &rotated)
			if rotated.RefreshToken == nil {
				t.Fatalf("refresh before the reset returned no refresh_token: %s", r.body)
			}
			live = append(live, *rotated.RefreshToken)
		}
		if r := reset(kitAuth(other, salt)); r.code != 403 {
			t.Fatalf("reset with another kit's proof: want 403, got %d %s", r.code, r.body)
		}
		if r := reset(kitAuth(secret, salt)); r.code != 200 {
			t.Fatalf("reset with the kit: %d %s", r.code, r.body)
		}
		for _, rt := range live {
			if r, err := refresh(r1, rt); err != nil || r.code == 200 {
				t.Fatalf("a refresh token from before the reset still works: %v %d", err, r.code)
			}
		}

		// A fresh sign-in unlocks with the new password only, and the kit still works.
		fresh := signedIn(t, e.ssoSignIn(t, r1, alice.claims(), alice.device()))
		if _, err := decString(stretch(masterKey(alice.password, alice.email, kdfIterations)), fresh.Key); err == nil {
			t.Fatal("the forgotten password still unlocks the vault")
		}
		alice.password = newPassword
		key := alice.unlock(t, fresh)
		if got := items(t, call(t, "GET", r2+"/api/sync", bearer(fresh.AccessToken), nil), key); got[ids[alice.sub]] != alice.email+" secret" {
			t.Fatalf("vault after the reset: %v", got)
		}
		alice.recover(t, r1, fresh.AccessToken)
	})

	t.Run("3 backup and restore", func(t *testing.T) {
		e.backup(t)
		tok := signedIn(t, e.ssoSignIn(t, r1, alice.claims(), alice.device()))
		ids["after"] = alice.addItem(t, r1, tok.AccessToken, "written after the backup")
		e.restore(t)
		e.waitStatus(t, orgA, "active")
		e.waitStatus(t, orgB, "active")

		for _, m := range []*member{alice, bob} {
			tok := signedIn(t, e.ssoSignIn(t, r2, m.claims(), m.device()))
			key := m.unlock(t, tok)
			got := items(t, call(t, "GET", r1+"/api/sync", bearer(tok.AccessToken), nil), key)
			if got[ids[m.sub]] != m.email+" secret" {
				t.Fatalf("%s: restored vault does not unlock to its item: %v", m.email, got)
			}
			if _, ok := got[ids["after"]]; ok {
				t.Fatal("an item written after the backup survived the restore")
			}
			if !bytes.Equal(m.recover(t, r1, tok.AccessToken), key) {
				t.Fatalf("%s: restored kit recovers another key", m.email)
			}
		}
	})

	t.Run("4 orgs stay isolated after the restore", func(t *testing.T) {
		ta := signedIn(t, e.ssoSignIn(t, r1, alice.claims(), alice.device())).AccessToken
		tb := signedIn(t, e.ssoSignIn(t, r2, bob.claims(), bob.device())).AccessToken
		for _, c := range []struct{ tok, other string }{{ta, ids[bob.sub]}, {tb, ids[alice.sub]}, {tb, orgItem}} {
			if r := call(t, "GET", r1+"/api/ciphers/"+c.other, bearer(c.tok), nil); r.code == 200 {
				t.Fatalf("read another org's item %s: %s", c.other, r.body)
			}
		}
		for id := range items(t, call(t, "GET", r2+"/api/sync", bearer(tb), nil), bob.userKey) {
			if id != ids[bob.sub] {
				t.Fatalf("bob's sync shows item %s", id)
			}
		}
		// L5: another tenant's member answers like a missing user.
		for _, id := range []string{alice.uuid, "a0000000-0000-4000-8000-0000000000ff"} {
			if r := call(t, "GET", r2+"/api/users/"+id+"/public-key", bearer(tb), nil); r.code != 404 {
				t.Fatalf("bob reading public key %s: want 404, got %d %s", id, r.code, r.body)
			}
		}
		// Bob's subject presented with orgA's org_id is refused, and gains no access.
		if r := e.ssoSignIn(t, r1, with(bob.claims(), "org_id", orgA), bob.device()); r.code != 403 {
			t.Fatalf("cross-org sign-in: want 403, got %d %s", r.code, r.body)
		}
		var st struct {
			TenantID string `json:"tenantId"`
		}
		call(t, "GET", r1+"/api/tenancy/status", bearer(ta), nil).json(t, &st)
		if st.TenantID != orgA {
			t.Fatalf("alice's tenant after restore: %q", st.TenantID)
		}
	})

	t.Run("4z permanent delete needs a KyIdentity factor step-up", func(t *testing.T) {
		tok := signedIn(t, e.ssoSignIn(t, r1, alice.claims(), alice.device())).AccessToken
		withGrant := func(c string) map[string]string { return with2(bearer(tok), "X-Ky-Step-Up", c) }
		gone := func(id string) bool { return e.num(t, "SELECT count(*) FROM ciphers WHERE uuid = $1", id) == 0 }
		good := func() map[string]any { return factorClaims(alice.claims(), mfaACR, "pwd", "otp", "mfa") }
		one := alice.addItem(t, r1, tok, "hard delete one")
		two := alice.addItem(t, r1, tok, "hard delete two")

		// Every permanent-delete route refuses without a grant, with a challenge for the client.
		for _, c := range []struct{ m, p string }{{"DELETE", "/api/ciphers/" + one}, {"POST", "/api/ciphers/" + one + "/delete"}} {
			refusedChallenge(t, call(t, c.m, r1+c.p, bearer(tok), nil))
			refusedChallenge(t, call(t, c.m, r1+c.p, bearer(tok), []byte(`{"masterPasswordHash":"x","otp":"123456"}`)))
		}
		ids := fmt.Sprintf(`{"ids":["%s","%s"]}`, one, two)
		for _, c := range []struct{ m, p string }{{"DELETE", "/api/ciphers"}, {"POST", "/api/ciphers/delete"}} {
			refusedChallenge(t, call(t, c.m, r1+c.p, bearer(tok), []byte(ids)))
		}
		// The admin variants stay unmounted in multi-tenant mode.
		for _, c := range []struct{ m, p string }{{"DELETE", "/api/ciphers/" + one + "/admin"}, {"POST", "/api/ciphers/" + one + "/delete-admin"},
			{"DELETE", "/api/ciphers/admin"}, {"POST", "/api/ciphers/delete-admin"}} {
			if r := call(t, c.m, r1+c.p, bearer(tok), []byte(ids)); r.code == 200 {
				t.Fatalf("%s %s is mounted: %d", c.m, c.p, r.code)
			}
		}
		refusedChallenge(t, call(t, "POST", r1+"/api/ciphers/purge", bearer(tok), []byte(`{"masterPasswordHash":"x"}`)))
		// An organization's vault takes the same step-up, not the master password.
		refusedChallenge(t, call(t, "POST", r1+"/api/ciphers/purge?organizationId=0a000000-0000-4000-8000-0000000000a9", bearer(tok), []byte(`{"masterPasswordHash":"x"}`)))
		if e.num(t, "SELECT count(*) FROM ciphers WHERE uuid = $1", orgItem) != 1 {
			t.Fatal("a refused organization purge deleted the organization's items")
		}
		if r := call(t, "DELETE", r1+"/api/ciphers/"+one, withGrant("made-up"), nil); r.code == 200 || gone(one) {
			t.Fatalf("made-up grant: %d %s", r.code, r.body)
		}

		// A password alone, a recovery code, a device assertion, an older session, another
		// account or a callback in another browser never confirms, and a refusal burns the challenge.
		for name, c := range map[string]map[string]any{
			"password only":    factorClaims(alice.claims(), "urn:kysignon:acr:pwd", "pwd"),
			"recovery code":    factorClaims(alice.claims(), mfaACR, "pwd", "otp", "urn:kysignon:amr:recovery", "mfa"),
			"device assertion": factorClaims(alice.claims(), mfaACR, "hwk", "user", "mfa"),
			"older session":    with(good(), "auth_time", time.Now().Unix()-600),
			"another account":  factorClaims(carol.claims(), mfaACR, "pwd", "otp", "mfa"),
		} {
			ch := refusedChallenge(t, call(t, "DELETE", r1+"/api/ciphers/"+one, bearer(tok), nil))
			if got := e.stepUp(t, r2, tok, ch, c, true); got != "refused" {
				t.Fatalf("%s confirmed a step-up", name)
			}
			if r := call(t, "DELETE", r1+"/api/ciphers/"+one, withGrant(ch), nil); r.code == 200 || gone(one) {
				t.Fatalf("%s: delete with the refused challenge: %d %s", name, r.code, r.body)
			}
		}
		ch := refusedChallenge(t, call(t, "DELETE", r1+"/api/ciphers/"+one, bearer(tok), nil))
		if got := e.stepUp(t, r2, tok, ch, good(), false); got != "refused" {
			t.Fatal("a callback without the binding cookie confirmed a step-up")
		}

		// Moving to the trash stays open.
		if r := call(t, "PUT", r1+"/api/ciphers/"+one+"/delete", bearer(tok), nil); r.code != 200 {
			t.Fatalf("soft delete: %d %s", r.code, r.body)
		}
		if r := call(t, "PUT", r1+"/api/ciphers/delete", bearer(tok), []byte(ids)); r.code != 200 {
			t.Fatalf("bulk soft delete: %d %s", r.code, r.body)
		}

		// A fresh factor confirms one action, once, on any replica.
		ch = refusedChallenge(t, call(t, "DELETE", r1+"/api/ciphers/"+one, bearer(tok), nil))
		if got := e.stepUp(t, r2, tok, ch, good(), true); got != "ok" {
			t.Fatal("a fresh OTP sign-in did not confirm the step-up")
		}
		if r := call(t, "DELETE", r2+"/api/ciphers/"+two, withGrant(ch), nil); r.code == 200 || gone(two) {
			t.Fatalf("grant spent on another item: %d %s", r.code, r.body)
		}
		if r := call(t, "POST", r2+"/api/ciphers/"+one+"/delete", withGrant(ch), nil); r.code != 200 || !gone(one) {
			t.Fatalf("delete with the grant: %d %s", r.code, r.body)
		}
		three := alice.addItem(t, r1, tok, "hard delete three")
		if r := call(t, "DELETE", r1+"/api/ciphers/"+three, withGrant(ch), nil); r.code == 200 || gone(three) {
			t.Fatalf("grant spent twice: %d %s", r.code, r.body)
		}

		// A grant is spent once even when its action fails: the replay is refused as used.
		ghost := fmt.Sprintf(`{"ids":["%s"]}`, "0b5e0000-0000-4000-8000-00000000dead")
		ch = refusedChallenge(t, call(t, "DELETE", r1+"/api/ciphers", bearer(tok), []byte(ghost)))
		if e.stepUp(t, r1, tok, ch, good(), true) != "ok" {
			t.Fatal("ghost step-up")
		}
		for i, want := range []string{"doesn't exist", "already used"} {
			if r := call(t, "DELETE", r1+"/api/ciphers", withGrant(ch), []byte(ghost)); r.code == 200 || !strings.Contains(string(r.body), want) {
				t.Fatalf("spend %d: want %q, got %d %s", i+1, want, r.code, r.body)
			}
		}

		// Bulk: the grant names the exact set.
		set := fmt.Sprintf(`{"ids":["%s","%s"]}`, three, two)
		ch = refusedChallenge(t, call(t, "DELETE", r1+"/api/ciphers", bearer(tok), []byte(set)))
		if got := e.stepUp(t, r1, tok, ch, factorClaims(alice.claims(), mfaACR, "urn:kysignon:amr:webauthn", "mfa"), true); got != "ok" {
			t.Fatal("a passkey sign-in did not confirm the step-up")
		}
		if r := call(t, "DELETE", r1+"/api/ciphers", withGrant(ch), []byte(`{"ids":["`+two+`"]}`)); r.code == 200 || gone(two) {
			t.Fatalf("bulk grant spent on a subset: %d %s", r.code, r.body)
		}
		if r := call(t, "POST", r1+"/api/ciphers/delete", withGrant(ch), []byte(fmt.Sprintf(`{"ids":["%s","%s"]}`, two, three))); r.code != 200 || !gone(two) || !gone(three) {
			t.Fatalf("bulk delete with the grant: %d %s", r.code, r.body)
		}

		// Attachments: a record whose upload never landed rolls back freely; stored content needs a grant.
		four := alice.addItem(t, r1, tok, "attachment holder")
		attach := func() string {
			r, err := callErrAttach(r1, tok, four, 64)
			must(t, err)
			var a struct {
				AttachmentID string `json:"attachmentId"`
			}
			r.json(t, &a)
			return a.AttachmentID
		}
		pending := attach()
		if r := call(t, "DELETE", r1+"/api/ciphers/"+four+"/attachment/"+pending, bearer(tok), nil); r.code != 200 {
			t.Fatalf("rollback of an unuploaded attachment: %d %s", r.code, r.body)
		}
		// An attachment with an upload or cleanup lease cannot be deleted without a grant, even if
		// the lease lands after the delete's initial storage probe.
		inFlight := attach()
		inFlightKey := strings.TrimPrefix(attachmentKey(cellA, orgA, four, inFlight), "attachments/")
		leaseID := "e2e-upload-lease-" + inFlight
		tx, err := e.db.Begin(context.Background())
		must(t, err)
		var lockedID string
		must(t, tx.QueryRow(context.Background(), "SELECT id FROM tenants WHERE id = $1 FOR UPDATE", orgA).Scan(&lockedID))
		_, err = tx.Exec(context.Background(), `INSERT INTO tenant_pending_deletions
			(id, tenant_id, user_uuid, storage_kind, object_key, attempts, last_error, reserved_bytes, created_at)
			VALUES ($1, $2, $3, 'attachment', $4, 0, 'upload_in_flight', 0, NOW() AT TIME ZONE 'UTC')`,
			leaseID, orgA, alice.uuid, inFlightKey)
		must(t, err)
		raced := e.commitWhenBlocked(t, tx, func() (resp, error) {
			return callErr("DELETE", r1+"/api/ciphers/"+four+"/attachment/"+inFlight, bearer(tok), nil)
		})
		refusedChallenge(t, raced)
		if e.num(t, "SELECT count(*) FROM attachments WHERE id = $1", inFlight) != 1 {
			t.Fatal("delete without grant removed an attachment with an in-flight upload lease")
		}
		if e.num(t, "SELECT count(*) FROM tenant_pending_deletions WHERE object_key = $1", inFlightKey) != 1 {
			t.Fatal("delete without grant queued cleanup while an upload lease was active")
		}
		// A pending cleanup lease also refuses no-grant delete.
		tx2, err := e.db.Begin(context.Background())
		must(t, err)
		must(t, tx2.QueryRow(context.Background(), "SELECT id FROM tenants WHERE id = $1 FOR UPDATE", orgA).Scan(&lockedID))
		_, err = tx2.Exec(context.Background(), "UPDATE tenant_pending_deletions SET last_error = NULL WHERE id = $1", leaseID)
		must(t, err)
		racedCleanup := e.commitWhenBlocked(t, tx2, func() (resp, error) {
			return callErr("POST", r2+"/api/ciphers/"+four+"/attachment/"+inFlight+"/delete", bearer(tok), nil)
		})
		refusedChallenge(t, racedCleanup)
		if e.num(t, "SELECT count(*) FROM attachments WHERE id = $1", inFlight) != 1 {
			t.Fatal("delete without grant removed an attachment with a pending cleanup lease")
		}
		e.exec(t, "DELETE FROM tenant_pending_deletions WHERE id = $1", leaseID)
		if r := uploadAttachment(t, r1, tok, four, inFlight, 64); r.code != 200 {
			t.Fatalf("upload after refused delete: %d %s", r.code, r.body)
		}
		// Live concurrent HTTP race: upload in flight on r1 vs delete without grant on r2.
		for i := range 3 {
			concurrent := attach()
			cKey := attachmentKey(cellA, orgA, four, concurrent)
			type callRes struct {
				r   resp
				err error
			}
			upCh := make(chan callRes, 1)
			delCh := make(chan callRes, 1)
			go func() {
				r, err := callErrUpload(r1, tok, four, concurrent, 64)
				upCh <- callRes{r, err}
			}()
			go func() {
				r, err := callErr("DELETE", r2+"/api/ciphers/"+four+"/attachment/"+concurrent, bearer(tok), nil)
				delCh <- callRes{r, err}
			}()
			up, del := <-upCh, <-delCh
			must(t, up.err)
			must(t, del.err)
			if del.r.code == 200 {
				if up.r.code == 200 {
					t.Fatalf("race %d: both upload and ungranted delete succeeded", i)
				}
				if obj, err := s3Do(http.MethodGet, cKey, "", nil); err != nil || obj.code != 404 {
					t.Fatalf("race %d: ungranted delete won but object exists: err=%v code=%d", i, err, obj.code)
				}
			} else {
				refusedChallenge(t, del.r)
				if up.r.code != 200 {
					t.Fatalf("race %d: delete refused (%d) yet upload failed (%d %s)", i, del.r.code, up.r.code, up.r.body)
				}
				if e.num(t, "SELECT count(*) FROM attachments WHERE id = $1", concurrent) != 1 {
					t.Fatalf("race %d: attachment row missing after winning upload", i)
				}
				if e.num(t, "SELECT count(*) FROM tenant_pending_deletions WHERE object_key = $1",
					strings.TrimPrefix(cKey, "attachments/")) != 0 {
					t.Fatalf("race %d: cleanup queued for winning upload", i)
				}
			}
		}
		stored := attach()
		if r := uploadAttachment(t, r1, tok, four, stored, 64); r.code != 200 {
			t.Fatalf("upload: %d %s", r.code, r.body)
		}
		// An upload ticket is single-use: a stolen session cannot replace stored content.
		objKey := attachmentKey(cellA, orgA, four, stored)
		before, err := s3Do(http.MethodGet, objKey, "", nil)
		must(t, err)
		if r := uploadAttachment(t, r2, tok, four, stored, 32); r.code != 409 {
			t.Fatalf("overwrite of a stored attachment: want 409, got %d %s", r.code, r.body)
		}
		after, err := s3Do(http.MethodGet, objKey, "", nil)
		must(t, err)
		if len(before.body) != 64 || !bytes.Equal(before.body, after.body) ||
			e.num(t, "SELECT file_size FROM attachments WHERE id = $1", stored) != 64 {
			t.Fatalf("a refused overwrite changed the attachment: %d -> %d bytes", len(before.body), len(after.body))
		}
		// Normal cipher updates cannot change an existing attachment's key or file name;
		// resending identical metadata or omitting attachments2 still succeeds.
		var storedKey, storedName string
		must(t, e.db.QueryRow(context.Background(),
			"SELECT akey, file_name FROM attachments WHERE id = $1", stored).Scan(&storedKey, &storedName))
		putWithAtt := func(method string, name string, notes string, att2 map[string]any) resp {
			payload := map[string]any{
				"type":         2,
				"name":         encString(alice.userKey, []byte(name)),
				"notes":        encString(alice.userKey, []byte(notes)),
				"secureNote":   map[string]int{"type": 0},
				"encryptedFor": alice.uuid,
			}
			if att2 != nil {
				payload["attachments2"] = att2
			}
			body, _ := json.Marshal(payload)
			return call(t, method, r1+"/api/ciphers/"+four, bearer(tok), body)
		}
		checkStoredMeta := func(contextMsg string) {
			var gotKey, gotName string
			must(t, e.db.QueryRow(context.Background(),
				"SELECT akey, file_name FROM attachments WHERE id = $1", stored).Scan(&gotKey, &gotName))
			if gotKey != storedKey || gotName != storedName {
				t.Fatalf("%s: attachment metadata changed: key %q->%q name %q->%q",
					contextMsg, storedKey, gotKey, storedName, gotName)
			}
		}
		if r := putWithAtt("PUT", "poisoned key", "bad", map[string]any{
			stored: map[string]string{"fileName": storedName, "key": "2.bogus|key|mac"},
		}); r.code != 400 {
			t.Fatalf("PUT changing attachment key: want 400, got %d %s", r.code, r.body)
		}
		checkStoredMeta("after refused PUT key overwrite")
		if r := putWithAtt("POST", "poisoned name", "bad", map[string]any{
			stored: map[string]string{"fileName": "2.bogus|name|mac", "key": storedKey},
		}); r.code != 400 {
			t.Fatalf("POST changing attachment fileName: want 400, got %d %s", r.code, r.body)
		}
		checkStoredMeta("after refused POST fileName overwrite")
		// Resending the exact stored metadata succeeds without modifying the attachment row.
		if r := putWithAtt("PUT", "attachment holder", "unchanged metadata edit", map[string]any{
			stored: map[string]string{"fileName": storedName, "key": storedKey},
		}); r.code != 200 {
			t.Fatalf("normal edit resending identical attachment metadata: %d %s", r.code, r.body)
		}
		checkStoredMeta("after identical metadata edit")
		// Normal edit omitting attachments2 (as the web client does) also succeeds.
		if r := putWithAtt("PUT", "attachment holder", "omitted attachments2 edit", nil); r.code != 200 {
			t.Fatalf("normal edit omitting attachments2: %d %s", r.code, r.body)
		}
		checkStoredMeta("after omitted attachments2 edit")
		// Normal updates on a null-key item with attachments cannot introduce an item key.
		{
			body, _ := json.Marshal(map[string]any{
				"type":         2,
				"name":         encString(alice.userKey, []byte("poisoned item key")),
				"notes":        encString(alice.userKey, []byte("bad")),
				"key":          encString(alice.userKey, []byte("injected-item-key")),
				"secureNote":   map[string]int{"type": 0},
				"encryptedFor": alice.uuid,
			})
			if r := call(t, "PUT", r1+"/api/ciphers/"+four, bearer(tok), body); r.code != 400 {
				t.Fatalf("PUT adding item key to null-key item with attachment: want 400, got %d %s", r.code, r.body)
			}
			if e.num(t, "SELECT count(*) FROM ciphers WHERE uuid = $1 AND key IS NULL", four) != 1 {
				t.Fatal("refused PUT changed null item key")
			}
		}
		// A hosted cipher with a non-null item key and an uploaded attachment refuses normal
		// updates that change or omit the item key, whether or not attachments2 is present.
		{
			itemKey := encString(alice.userKey, []byte("cipher-item-key-v1"))
			createBody, _ := json.Marshal(map[string]any{
				"type":         2,
				"name":         encString(alice.userKey, []byte("keyed attachment holder")),
				"key":          itemKey,
				"secureNote":   map[string]int{"type": 0},
				"encryptedFor": alice.uuid,
			})
			cr := call(t, "POST", r1+"/api/ciphers", bearer(tok), createBody)
			if cr.code != 200 {
				t.Fatalf("create keyed cipher: %d %s", cr.code, cr.body)
			}
			var created struct {
				ID string `json:"id"`
			}
			cr.json(t, &created)
			keyed := created.ID

			var kAtt struct {
				AttachmentID string `json:"attachmentId"`
			}
			if r := createAttachment(t, r1, tok, keyed, 64); r.code != 200 {
				t.Fatalf("create keyed attachment: %d %s", r.code, r.body)
			} else {
				r.json(t, &kAtt)
			}
			if r := uploadAttachment(t, r1, tok, keyed, kAtt.AttachmentID, 64); r.code != 200 {
				t.Fatalf("upload keyed attachment: %d %s", r.code, r.body)
			}
			var kAttKey, kAttName string
			must(t, e.db.QueryRow(context.Background(),
				"SELECT akey, file_name FROM attachments WHERE id = $1", kAtt.AttachmentID).Scan(&kAttKey, &kAttName))

			updateKeyed := func(method string, notes string, key *string, att2 map[string]any) resp {
				payload := map[string]any{
					"type":         2,
					"name":         encString(alice.userKey, []byte("keyed attachment holder")),
					"notes":        encString(alice.userKey, []byte(notes)),
					"secureNote":   map[string]int{"type": 0},
					"encryptedFor": alice.uuid,
				}
				if key != nil {
					payload["key"] = *key
				}
				if att2 != nil {
					payload["attachments2"] = att2
				}
				body, _ := json.Marshal(payload)
				return call(t, method, r1+"/api/ciphers/"+keyed, bearer(tok), body)
			}
			assertKeyUnchanged := func(ctx string) {
				if got := e.str(t, "SELECT key FROM ciphers WHERE uuid = $1", keyed); got != itemKey {
					t.Fatalf("%s: cipher key changed: want %q, got %q", ctx, itemKey, got)
				}
			}

			otherKey := encString(alice.userKey, []byte("cipher-item-key-other"))
			// Changing item key while omitting attachments2 is refused.
			if r := updateKeyed("PUT", "changed key", &otherKey, nil); r.code != 400 {
				t.Fatalf("PUT changing item key (no attachments2): want 400, got %d %s", r.code, r.body)
			}
			assertKeyUnchanged("after refused PUT item key change")
			// Changing item key with identical attachments2 is also refused.
			if r := updateKeyed("PUT", "changed key with att2", &otherKey, map[string]any{
				kAtt.AttachmentID: map[string]string{"fileName": kAttName, "key": kAttKey},
			}); r.code != 400 {
				t.Fatalf("PUT changing item key (with attachments2): want 400, got %d %s", r.code, r.body)
			}
			assertKeyUnchanged("after refused PUT item key change with attachments2")
			// Omitting/removing item key while omitting attachments2 is refused.
			if r := updateKeyed("POST", "omitted key", nil, nil); r.code != 400 {
				t.Fatalf("POST omitting item key: want 400, got %d %s", r.code, r.body)
			}
			assertKeyUnchanged("after refused POST item key removal")
			// Preserving the exact item key (omitting attachments2) succeeds.
			if r := updateKeyed("PUT", "same key edit", &itemKey, nil); r.code != 200 {
				t.Fatalf("PUT preserving item key: %d %s", r.code, r.body)
			}
			assertKeyUnchanged("after valid edit preserving item key")

			// Clean up keyed item so subtest 5's export sees the expected personal items.
			kCh := refusedChallenge(t, call(t, "DELETE", r1+"/api/ciphers/"+keyed, bearer(tok), nil))
			if e.stepUp(t, r1, tok, kCh, good(), true) != "ok" {
				t.Fatal("keyed cleanup step-up")
			}
			if r := call(t, "DELETE", r1+"/api/ciphers/"+keyed, withGrant(kCh), nil); r.code != 200 || !gone(keyed) {
				t.Fatalf("keyed cleanup delete: %d %s", r.code, r.body)
			}
		}
		attGone := func() bool { return e.num(t, "SELECT count(*) FROM attachments WHERE id = $1", stored) == 0 }
		refusedChallenge(t, call(t, "DELETE", r1+"/api/ciphers/"+four+"/attachment/"+stored, bearer(tok), nil))
		ch = refusedChallenge(t, call(t, "POST", r1+"/api/ciphers/"+four+"/attachment/"+stored+"/delete", bearer(tok), nil))
		if attGone() || e.stepUp(t, r1, tok, ch, good(), true) != "ok" {
			t.Fatal("attachment step-up")
		}
		if r := call(t, "DELETE", r1+"/api/ciphers/"+four+"/attachment/"+stored, withGrant(ch), nil); r.code != 200 || !attGone() {
			t.Fatalf("attachment delete with the grant: %d %s", r.code, r.body)
		}
		// An overwrite keeps the replaced ciphertext: it can be read and put back, and erasure drops it.
		put := func(name string) resp {
			body, _ := json.Marshal(map[string]any{"type": 2, "name": encString(alice.userKey, []byte(name)),
				"secureNote": map[string]int{"type": 0}, "encryptedFor": alice.uuid})
			return call(t, "PUT", r1+"/api/ciphers/"+four, bearer(tok), body)
		}
		revisions := func(who string, token string) []struct{ ID, Name string } {
			r := call(t, "GET", r1+"/api/ciphers/"+four+"/revisions", bearer(token), nil)
			if r.code != 200 {
				t.Fatalf("%s lists revisions: %d %s", who, r.code, r.body)
			}
			var l struct {
				Data []struct{ ID, Name string } `json:"data"`
			}
			r.json(t, &l)
			return l.Data
		}
		for _, name := range []string{"overwritten once", "overwritten twice"} {
			if r := put(name); r.code != 200 {
				t.Fatalf("overwrite: %d %s", r.code, r.body)
			}
		}
		revs := revisions("alice", tok)
		if len(revs) != 1 {
			t.Fatalf("a burst of edits kept %d revisions, want the one from before it", len(revs))
		}
		if name, err := decString(alice.userKey, revs[0].Name); err != nil || string(name) != "attachment holder" {
			t.Fatalf("revision holds %q, %v", name, err)
		}
		carolTok := signedIn(t, e.ssoSignIn(t, r1, carol.claims(), carol.device())).AccessToken
		if r := call(t, "GET", r1+"/api/ciphers/"+four+"/revisions", bearer(carolTok), nil); r.code == 200 {
			t.Fatalf("another member read the revisions: %s", r.body)
		}
		if r := call(t, "POST", r1+"/api/ciphers/"+four+"/revisions/"+revs[0].ID+"/restore", bearer(carolTok), nil); r.code == 200 {
			t.Fatal("another member restored a revision")
		}
		restorePath := r1 + "/api/ciphers/" + four + "/revisions/" + revs[0].ID + "/restore"
		ch = refusedChallenge(t, call(t, "POST", restorePath, bearer(tok), nil))
		if e.stepUp(t, r1, tok, ch, good(), true) != "ok" {
			t.Fatal("restore step-up")
		}
		if r := call(t, "POST", restorePath, withGrant(ch), nil); r.code != 200 {
			t.Fatalf("restore: %d %s", r.code, r.body)
		}
		if got := items(t, call(t, "GET", r1+"/api/sync", bearer(tok), nil), alice.userKey)[four]; got != "attachment holder" {
			t.Fatalf("restored item reads %q", got)
		}
		// The ciphertext the restore replaced is kept too, so the restore can be undone.
		if e.num(t, "SELECT count(*) FROM cipher_revisions WHERE cipher_uuid = $1", four) != 2 {
			t.Fatal("a restore did not keep what it replaced")
		}
		// Leave alice's vault as the export below expects it.
		ch = refusedChallenge(t, call(t, "DELETE", r1+"/api/ciphers/"+four, bearer(tok), nil))
		if e.stepUp(t, r1, tok, ch, good(), true) != "ok" {
			t.Fatal("cleanup step-up")
		}
		if r := call(t, "DELETE", r1+"/api/ciphers/"+four, withGrant(ch), nil); r.code != 200 || !gone(four) {
			t.Fatalf("cleanup delete: %d %s", r.code, r.body)
		}
		if e.num(t, "SELECT count(*) FROM cipher_revisions WHERE cipher_uuid = $1", four) != 0 {
			t.Fatal("deleting the item left its revisions behind")
		}
	})

	t.Run("5 restricted export", func(t *testing.T) {
		export := func(m *member) map[string]any { return with(m.claims(), "export_only", true) }
		bobTok := signedIn(t, e.ssoSignIn(t, r1, bob.claims(), bob.device())).AccessToken
		if r := call(t, "GET", r1+"/api/tenancy/export", bearer(bobTok), nil); r.code != 403 {
			t.Fatalf("an ordinary session read the restricted export: %d %s", r.code, r.body)
		}
		if r := call(t, "GET", single+"/api/tenancy/export", nil, nil); r.code != 404 {
			t.Fatalf("single-tenant export route: want 404, got %d", r.code)
		}
		aliceOld := signedIn(t, e.ssoSignIn(t, r1, alice.claims(), alice.device())).AccessToken
		// An item in the trash is still the member's, and the purge after the export is final.
		trashed := alice.addItem(t, r1, aliceOld, "trashed secret")
		if r := call(t, "PUT", r1+"/api/ciphers/"+trashed+"/delete", bearer(aliceOld), nil); r.code != 200 {
			t.Fatalf("move to trash: %d %s", r.code, r.body)
		}
		if r := e.ssoSignIn(t, r1, export(alice), alice.device()); r.code != 403 {
			t.Fatalf("export-only sign-in while orgA is active: want 403, got %d %s", r.code, r.body)
		}
		// Attachment bodies are part of the export too (M5).
		var att struct {
			AttachmentID string `json:"attachmentId"`
		}
		createAttachment(t, r1, aliceOld, ids[alice.sub], 64).json(t, &att)
		if r := uploadAttachment(t, r1, aliceOld, ids[alice.sub], att.AttachmentID, 64); r.code != 200 {
			t.Fatalf("upload alice's attachment: %d %s", r.code, r.body)
		}
		attPath := "/api/tenancy/export/attachments/" + ids[alice.sub] + "/" + att.AttachmentID
		if r := call(t, "GET", r1+attPath, bearer(aliceOld), nil); r.code != 403 {
			t.Fatalf("an ordinary session used the export attachment route: %d %s", r.code, r.body)
		}

		e.kyid.setOrg(orgA, "deletion_scheduled", true, cellA)
		e.waitStatus(t, orgA, "deletion_scheduled")
		// L5: before the device check, a member of a closing org looks like nobody.
		authRequest := func(email string) resp {
			body, _ := json.Marshal(map[string]any{"email": email, "deviceIdentifier": "00000000-0000-4000-8000-0000000000ff",
				"accessCode": "x", "publicKey": "x"})
			return call(t, "POST", r1+"/api/auth-requests", map[string]string{"Content-Type": "application/json"}, body)
		}
		if a, n := authRequest(alice.email), authRequest("nobody@e2e.test"); a.code != n.code || !bytes.Equal(a.body, n.body) {
			t.Fatalf("auth request tells a closing org (%d %s) from no account (%d %s)", a.code, a.body, n.code, n.body)
		}
		if c := revisionDate(t, r2, aliceOld); c == 200 {
			t.Fatal("an ordinary session survived the deletion schedule")
		}
		if r := e.ssoSignIn(t, r1, alice.claims(), alice.device()); r.code != 403 {
			t.Fatalf("ordinary sign-in to a deletion-scheduled org: want 403, got %d %s", r.code, r.body)
		}

		// An ordinary token, valid in every other way, still does not open the export.
		now := time.Now().Unix()
		ordinary := signRS256(e.vaultKey, map[string]any{"alg": "RS256", "typ": "JWT"}, map[string]any{
			"nbf": now - 5, "exp": now + 3600, "iss": domain + "|login", "sub": alice.uuid,
			"premium": true, "name": "alice", "email": alice.email, "email_verified": true,
			"sstamp": e.str(t, "SELECT security_stamp FROM users WHERE uuid = $1", alice.uuid),
			"device": alice.device(), "devicetype": "Linux", "client_id": "web",
			"scope": []string{"api", "offline_access"}, "amr": []string{"Application"}, "tid": orgA,
		})
		if r := call(t, "GET", r1+"/api/tenancy/export", bearer(ordinary), nil); r.code != 403 {
			t.Fatalf("an ordinary token read the restricted export: %d %s", r.code, r.body)
		}

		r := e.ssoSignIn(t, r2, export(alice), alice.device())
		tok := signedIn(t, r)
		if tok.RefreshToken != nil || bytes.Contains(r.body, []byte(`"refresh_token"`)) {
			t.Fatalf("export-only sign-in returned a refresh token: %s", r.body)
		}
		key := alice.unlock(t, tok)
		exported := call(t, "GET", r1+"/api/tenancy/export", bearer(tok.AccessToken), nil)
		got := items(t, exported, key)
		if len(got) != 2 || got[ids[alice.sub]] != alice.email+" secret" || got[trashed] != "trashed secret" {
			t.Fatalf("alice's export (owner of an org holding %s, carol's item %s): %v", orgItem, ids[carol.sub], got)
		}
		var dates struct {
			Ciphers []struct {
				ID          string  `json:"id"`
				DeletedDate *string `json:"deletedDate"`
			} `json:"ciphers"`
		}
		exported.json(t, &dates)
		for _, c := range dates.Ciphers {
			if (c.ID == trashed) != (c.DeletedDate != nil) {
				t.Fatalf("export item %s: deletedDate %v", c.ID, c.DeletedDate)
			}
		}
		var link struct {
			URL string `json:"url"`
		}
		ar := call(t, "GET", r2+attPath, bearer(tok.AccessToken), nil)
		if ar.code != 200 {
			t.Fatalf("export attachment link: %d %s", ar.code, ar.body)
		}
		ar.json(t, &link)
		if body := call(t, "GET", link.URL, nil, nil); body.code != 200 || !bytes.Equal(body.body, bytes.Repeat([]byte{0x5a}, 64)) {
			t.Fatalf("export attachment body: %d, %d bytes", body.code, len(body.body))
		}
		carolTok := signedIn(t, e.ssoSignIn(t, r1, export(carol), carol.device())).AccessToken
		if got := items(t, call(t, "GET", r2+"/api/tenancy/export", bearer(carolTok), nil), carol.userKey); len(got) != 1 || got[ids[carol.sub]] != carol.email+" secret" {
			t.Fatalf("carol's export: %v", got)
		}
		// Another member's attachment, or a wrong pairing, is not found.
		for _, path := range []string{attPath, "/api/tenancy/export/attachments/" + ids[carol.sub] + "/" + att.AttachmentID} {
			if r := call(t, "GET", r1+path, bearer(carolTok), nil); r.code != 404 {
				t.Fatalf("carol's export session on %s: want 404, got %d %s", path, r.code, r.body)
			}
		}

		// The export session reaches nothing else.
		item, _ := json.Marshal(map[string]any{"type": 2, "name": "2.a|b|c", "secureNote": map[string]int{"type": 0}, "encryptedFor": alice.uuid})
		for _, c := range []struct{ method, path string }{
			{"GET", "/api/sync"}, {"GET", "/api/accounts/revision-date"}, {"GET", "/api/accounts/profile"},
			{"GET", "/api/ciphers/" + ids[alice.sub]}, {"POST", "/api/ciphers"}, {"GET", "/api/tenancy/status"},
			{"GET", "/api/tenancy/recovery/personal"}, {"DELETE", "/api/tenancy/recovery/personal"},
			{"GET", "/api/organizations/00000000-01DC-01DC-01DC-000000000000/auto-enroll-status"},
			{"GET", "/api/organizations/0a000000-0000-4000-8000-0000000000a9/export"},
		} {
			// Organisation routes are not mounted in multi mode at all (404),
			// except the fake-identifier auto-enroll-status route which refuses export_only with 403.
			if r := call(t, c.method, r1+c.path, bearer(tok.AccessToken), item); r.code != 403 &&
				!(strings.HasPrefix(c.path, "/api/organizations/") &&
					c.path != "/api/organizations/00000000-01DC-01DC-01DC-000000000000/auto-enroll-status" &&
					r.code == 404) {
				t.Fatalf("export session on %s %s: want 403, got %d %s", c.method, c.path, r.code, r.body)
			}
		}
		if n := e.num(t, "SELECT count(*) FROM tenant_recovery_bundles WHERE user_uuid = $1 AND revoked_at IS NULL", alice.uuid); n != 1 {
			t.Fatalf("export session changed the recovery kit: %d active", n)
		}
		if ws, err := callErr("GET", r1+"/notifications/hub?access_token="+tok.AccessToken, map[string]string{
			"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
			"Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
		}, nil); err != nil || ws.code == 101 {
			t.Fatalf("export session opened the notifications hub: %v %d", err, ws.code)
		}
		// The server stores only a hash, so plant a known (legacy plaintext) token for the forged JWT
		devToken := "rt-forged-" + alice.uuid
		e.exec(t, "UPDATE devices SET refresh_token = $3 WHERE uuid = $1 AND user_uuid = $2", alice.device(), alice.uuid, devToken)
		forged := signRS256(e.vaultKey, map[string]any{"alg": "RS256", "typ": "JWT"}, map[string]any{
			"nbf": now - 5, "exp": now + 3600, "iss": domain + "|login", "sub": "sso",
			"device_token": devToken, "tid": orgA, "export_only": true,
		})
		// The token endpoint answers every refused refresh with 400 invalid_grant.
		if r, err := refresh(r1, forged); err != nil || r.code != 400 || bytes.Contains(r.body, []byte("access_token")) {
			t.Fatalf("export-only refresh grant: %v %d %s", err, r.code, r.body)
		}

		// Who may not export.
		if r := e.ssoSignIn(t, r1, with(export(alice), "roles", []string{"staff_admin"}), alice.device()); r.code != 403 {
			t.Fatalf("staff export-only sign-in: want 403, got %d %s", r.code, r.body)
		}
		if r := e.ssoSignIn(t, r1, kyClaims("sub-new", "new@e2e.test", orgA), "e2e-device-new"); r.code != 403 {
			t.Fatalf("ordinary sign-up in a deletion-scheduled org: %d", r.code)
		}
		if r := e.ssoSignIn(t, r1, with(kyClaims("sub-new", "new@e2e.test", orgA), "export_only", true), "e2e-device-new"); r.code != 403 {
			t.Fatalf("export-only sign-up: want 403, got %d %s", r.code, r.body)
		}
		if n := e.num(t, "SELECT count(*) FROM users WHERE email = 'new@e2e.test'"); n != 0 {
			t.Fatal("an export-only sign-in created an account")
		}
		if r := e.ssoSignIn(t, r1, export(bob), bob.device()); r.code != 403 {
			t.Fatalf("export-only sign-in for active orgB: want 403, got %d %s", r.code, r.body)
		}
		if r := call(t, "GET", r1+"/api/sync", bearer(bobTok), nil); r.code != 200 {
			t.Fatalf("orgB lost access when orgA was scheduled for deletion: %d", r.code)
		}

		// KyIdentity resumes the org: the export window closes, and the still-unexpired export
		// token gains no ordinary access (a resume rotates nothing).
		e.kyid.setOrg(orgA, "active", true, cellA)
		e.waitStatus(t, orgA, "active")
		for _, path := range []string{"/api/sync", "/api/tenancy/export"} {
			if r := call(t, "GET", r1+path, bearer(tok.AccessToken), nil); r.code != 403 {
				t.Fatalf("export token after the org resumed, %s: want 403, got %d", path, r.code)
			}
		}
		e.kyid.setOrg(orgA, "deletion_scheduled", true, cellA)
		e.waitStatus(t, orgA, "deletion_scheduled")
		carolTok = signedIn(t, e.ssoSignIn(t, r1, export(carol), carol.device())).AccessToken

		// C5: once orgA is fenced off this deployment's cells, its export session and sign-in fail too.
		e.kyid.setOrg(orgA, "deletion_scheduled", true, foreignCell)
		eventually(t, 15*time.Second, "orgA fenced on C4", func() error {
			if r := e.mustTenant(t, orgA); r.AuthorityAt != nil {
				return fmt.Errorf("%+v", r)
			}
			return nil
		})
		if r := call(t, "GET", r1+"/api/tenancy/export", bearer(carolTok), nil); r.code == 200 {
			t.Fatal("export session survived the C4 fence")
		}
		if r := e.ssoSignIn(t, r1, export(alice), alice.device()); r.code == 200 {
			t.Fatalf("export-only sign-in after the C4 fence: %s", r.body)
		}
	})

	// Last: it spends this address's unauthenticated budget.
	t.Run("6 knowndevice is rate limited", func(t *testing.T) {
		hdr := map[string]string{"X-Request-Email": b64([]byte(bob.email)), "X-Device-Identifier": bob.device()}
		for i := range 60 {
			if r := call(t, "GET", r1+"/api/devices/knowndevice", hdr, nil); r.code == 429 {
				return
			} else if r.code != 200 {
				t.Fatalf("knowndevice %d: %d %s", i, r.code, r.body)
			}
		}
		t.Fatal("60 unauthenticated knowndevice lookups were never limited")
	})
}
