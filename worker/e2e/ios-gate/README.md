# Stock-iOS release gate (spec test 8(b))

This gate checks that the stock Bitwarden iOS app, at the pinned tag in `IOS_TAG`, cannot write
the first key of a hosted Krotri Vault account. It also checks that the app still works for an
account that has a master password.

Run it before every KyVault-backend release that touches sign-in or keys. It is not part of
Linux CI, because it needs a Mac.

```
worker/e2e/ios-gate/run.sh [user@mac]      # default yoshi@192.168.1.140 (the Mac Mini)
```

## What it does

- **Builds this branch** (`kye2e`) and pins that binary with `KYVAULT_E2E_BIN`.
- **Starts the live e2e stack:** PostgreSQL 18, RustFS, the worker, a KyIdentity fake, and a TLS
  replica on `https://localhost:58444`.
- **Opens SSH reverse tunnels**, so `localhost:58444` (the vault) and `localhost:58443` (KyIdentity)
  on the Mac reach this host. No firewall change on either machine.
- **Sets up the Mac:**
  - builds the stock app at `IOS_TAG`, unmodified (`mac/build-app.sh`);
  - creates a fresh Simulator that trusts the throwaway CA;
  - installs the app again for each case.
  - The install copy leaves out the embedded Watch app: `simctl install` hangs on it when no Watch
    Simulator is paired. The iOS app itself is unchanged.
- **Runs `mac/GateUITests`**, which drives the real app through SSO for three cases.
  `ios_gate_test.go` checks the database rows on this host.

| Case | Account before | Must happen |
|---|---|---|
| uninitialised | never signed in | SSO works. *Set master password* is refused with the §2.3 `403` message. The row stays uninitialised. No vault. |
| keyring-only | keyring wrap and keypair, no password | Refused. No unlocked vault. Every key column is unchanged. |
| keyring + master password | wrap, keypair, master password and one item | Unlocks with the master password and shows the item. Row unchanged. |

**Revert proof:** build with the §2.3 hosted refusal removed (`refuse_stock_first_key` in
`src/api/core/accounts.rs`) and run the gate again. The uninitialised case must fail, because the
app initialises the account.

## Mac prerequisites

- Xcode 27.1 with the iOS 27.1 runtime. The device type defaults to `iPhone Duo`; override it with
  `GATE_DEVICE`.
- Developer Mode, once: `sudo DevToolsSecurity -enable`. Without it XCUITest waits for a GUI
  authorization that never comes. `gate-mac.sh setup` checks this first.
- Everything else (Mint, XcodeGen, SwiftGen, Sourcery, LicensePlist, the app build, the runner)
  lives under `~/tools/ios-gate`.

## Bumping the tag

Change `IOS_TAG`, run the gate, and record the result in the PR. If the stock UI changed, a failed
`need(...)` prints the whole accessibility tree.
