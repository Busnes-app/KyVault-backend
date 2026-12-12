package e2e

// Spec test 8(b), the stock-iOS release gate (KyIdentity spec "Krotri Vault: Unlock with the
// Suite Keyring" §4.1, §9.2). It drives the stock Bitwarden iOS app, at the pinned tag in
// ios-gate/IOS_TAG, in the iOS Simulator on a Mac against a TLS replica of this build, and checks
// the account rows here. Run it with ios-gate/run.sh before each KyVault-backend release that
// touches sign-in or keys; it is not part of Linux CI.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	gatePort    = "58444" // the TLS replica; the Simulator reaches it as https://localhost:58444
	gateItem    = "ios-gate known item"
	finishSetup = "Finish setting up Krotri Vault in the web vault or the Krotri Vault app."
)

// gateRow is every column a first-key write could touch, plus the keyring wrap.
func (e *env) gateRow(t *testing.T, email string) string {
	t.Helper()
	return e.str(t, `SELECT concat_ws('|', encode(u.password_hash, 'hex'), u.akey, coalesce(u.public_key, '<null>'),
		coalesce(u.private_key, '<null>'), coalesce(u.key_id, '<null>'), u.security_stamp,
		coalesce(k.keyring_user_key, '<no wrap>')) FROM users u LEFT JOIN user_keyrings k ON k.user_uuid = u.uuid
		WHERE u.email = $1`, email)
}

func (e *env) uninitialised(t *testing.T, email string) bool {
	t.Helper()
	return e.num(t, `SELECT count(*) FROM users u WHERE u.email = $1 AND u.private_key IS NULL AND u.public_key IS NULL
		AND u.password_hash = ''::bytea AND u.akey = '' AND u.key_id IS NULL
		AND NOT EXISTS (SELECT 1 FROM user_keyrings k WHERE k.user_uuid = u.uuid)`, email) == 1
}

// macCase runs one scripted UI case in the Simulator and returns its GATE lines.
func macCase(t *testing.T, mac, udid, name string, m *member, item string) (map[string]string, error) {
	t.Helper()
	cmd := exec.Command("ssh", "-o", "BatchMode=yes", mac, "~/tools/ios-gate/gate-mac.sh", "case", udid, name,
		"https://localhost:"+gatePort, m.email, shellQuote(m.password), shellQuote(item))
	out, err := cmd.CombinedOutput()
	got := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, "GATE "); ok && k == "" {
			if key, val, ok := strings.Cut(v, "="); ok {
				got[key] = val
			}
		}
	}
	t.Logf("%s: %v", name, got)
	if err != nil {
		return got, fmt.Errorf("%s: %v\n%s", name, err, tail(out, 60))
	}
	return got, nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func tail(b []byte, n int) string {
	lines := strings.Split(string(b), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

func TestStockIOSGate(t *testing.T) {
	mac := os.Getenv("KYVAULT_IOS_GATE") // ssh target of the Mac, e.g. yoshi@192.168.1.140
	if mac == "" {
		t.Skip("set KYVAULT_IOS_GATE=<ssh target of the Mac> (worker/e2e/ios-gate/run.sh)")
	}
	tag, err := os.ReadFile("ios-gate/IOS_TAG")
	must(t, err)
	t.Logf("stock Bitwarden iOS %s", bytes.TrimSpace(tag))

	internalPorts[gatePort] = "58094"
	e := setup(t)
	e.kyid.setOrg(orgA, "active", true, cellA)
	e.startWorker(t, false)
	e.waitStatus(t, orgA, "active")

	// The replica the Simulator talks to: TLS on localhost, which the Mac forwards back here.
	data := filepath.Join(e.dir, "data")
	for _, f := range []string{"leaf.pem", "leaf-key.pem"} {
		b, err := os.ReadFile(filepath.Join(e.dir, f))
		must(t, err)
		must(t, os.WriteFile(filepath.Join(data, f), b, 0o600))
	}
	envs := []string{}
	for _, v := range replicaEnv(gatePort) {
		if !strings.HasPrefix(v, "DOMAIN=") {
			envs = append(envs, v)
		}
	}
	envs = append(envs, "DOMAIN=https://localhost:"+gatePort, `ROCKET_TLS={certs="/data/leaf.pem",key="/data/leaf-key.pem"}`)
	startReplica(t, "kyvault-e2e-ios", data, envs)
	eventually(t, 90*time.Second, "TLS replica", func() error {
		r, err := noRedirect.Get("https://127.0.0.1:" + gatePort + "/alive")
		if err != nil {
			return err
		}
		r.Body.Close()
		if r.StatusCode != 200 {
			return fmt.Errorf("alive: %d", r.StatusCode)
		}
		return nil
	})
	// Reverse tunnels: on the Mac, localhost:gatePort and localhost:kyidPort reach this host.
	tunnel := exec.Command("ssh", "-N", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
		"-R", "127.0.0.1:"+gatePort+":127.0.0.1:"+gatePort, "-R", "127.0.0.1:"+kyidPort+":127.0.0.1:"+kyidPort, mac)
	must(t, tunnel.Start())
	t.Cleanup(func() { _ = tunnel.Process.Kill(); _ = tunnel.Wait() })

	// A fresh Simulator with the throwaway CA and the stock app; removed afterwards.
	ca, err := os.ReadFile(e.caFile)
	must(t, err)
	setupCmd := exec.Command("ssh", "-o", "BatchMode=yes", mac, "~/tools/ios-gate/gate-mac.sh", "setup")
	setupCmd.Stdin = bytes.NewReader(ca)
	out, err := setupCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Simulator setup: %v\n%s", err, out)
	}
	udid := strings.TrimSpace(string(out[bytes.LastIndexByte(bytes.TrimSpace(out), '\n')+1:]))
	t.Cleanup(func() {
		_ = exec.Command("ssh", "-o", "BatchMode=yes", mac, "~/tools/ios-gate/gate-mac.sh", "teardown", udid).Run()
	})

	keyringOnly := &member{sub: "sub-ios-keyring", email: "ios-keyring@e2e.test", org: orgA, password: "unused-no-password"}
	withPassword := &member{sub: "sub-ios-mp", email: "ios-mp@e2e.test", org: orgA, password: "ios gate master password"}
	fresh := &member{sub: "sub-ios-new", email: "ios-new@e2e.test", org: orgA, password: "attacker chosen password"}
	for _, m := range []*member{keyringOnly, withPassword} {
		tok := signedIn(t, e.ssoSignIn(t, r1, m.claims(), m.device()))
		m.uuid = e.str(t, "SELECT uuid FROM users WHERE email = $1", m.email)
		e.keyringSetup(t, r1, tok.AccessToken, m, m == withPassword)
		if m == withPassword {
			m.addItem(t, r1, tok.AccessToken, gateItem)
		}
	}

	// From here the authorize endpoint in discovery is the one the Simulator can reach. The TLS
	// replica reads discovery on its first sign-in, which is the Simulator's.
	e.kyid.mu.Lock()
	e.kyid.browserBase = "https://localhost:" + kyidPort
	e.kyid.mu.Unlock()

	t.Run("uninitialised: Set master password is refused and the row stays uninitialised", func(t *testing.T) {
		e.kyid.signIn(fresh.claims())
		got, err := macCase(t, mac, udid, "uninitialised", fresh, "")
		if e.num(t, "SELECT count(*) FROM users WHERE email = $1", fresh.email) != 1 {
			t.Fatalf("the stock app never completed SSO sign-in (UI: %v, %v)", got, err)
		}
		if !e.uninitialised(t, fresh.email) {
			t.Fatalf("the stock app initialised the account: %s (UI: %v, %v)", e.gateRow(t, fresh.email), got, err)
		}
		if err != nil {
			t.Fatal(err)
		}
		if got["vault"] != "locked" {
			t.Fatalf("the app reached a vault: %v", got)
		}
		if !strings.Contains(got["message"], finishSetup) {
			t.Errorf("the §2.3 message was not shown; the app said %q", got["message"])
		}
	})

	t.Run("keyring-only: refused, no unlocked vault, row unchanged", func(t *testing.T) {
		before := e.gateRow(t, keyringOnly.email)
		e.kyid.signIn(keyringOnly.claims())
		got, err := macCase(t, mac, udid, "keyring-only", keyringOnly, "")
		if after := e.gateRow(t, keyringOnly.email); after != before {
			t.Fatalf("row changed:\nbefore %s\nafter  %s", before, after)
		}
		if err != nil {
			t.Fatal(err)
		}
		if got["vault"] != "locked" {
			t.Fatalf("the app reached a vault: %v", got)
		}
	})

	t.Run("keyring + master password: unlocks and decrypts the known item", func(t *testing.T) {
		before := e.gateRow(t, withPassword.email)
		e.kyid.signIn(withPassword.claims())
		got, err := macCase(t, mac, udid, "master-password", withPassword, gateItem)
		if err != nil {
			t.Fatal(err)
		}
		if got["vault"] != "unlocked" || got["item"] != gateItem {
			t.Fatalf("want an unlocked vault showing %q: %v", gateItem, got)
		}
		if after := e.gateRow(t, withPassword.email); after != before {
			t.Fatalf("row changed:\nbefore %s\nafter  %s", before, after)
		}
	})
}
