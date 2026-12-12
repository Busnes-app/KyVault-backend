# Purpose

KyVault-backend is the Busnes-app Vaultwarden fork, with a Go directory-sync worker.

# Ownership

- `src/`, `macros/`, `migrations/` and `Cargo.*` own the Rust server.
- `worker/` owns the Go worker and its live integration harness.
- `.github/workflows/` and `scripts/` own CI and repository checks.

# Local Contracts

- Rust outbound TLS uses `rustls_crypto_provider()` in `src/main.rs` (aws-lc-rs
  with `prefer-post-quantum`). Its loopback test must negotiate TLS 1.3 and
  X25519MLKEM768 using that provider's default groups on both peers.
- Rocket's `ROCKET_TLS` listener still uses ring; the outbound handshake test
  makes no claim about inbound TLS or peers that only support classical exchange.
- Keep the worker's Go key exchange defaults. The override guard rejects
  `CurvePreferences` and `tlsmlkem` in worker Go files, including tests.
- Worker PQ tests use `ky-primitives/pqtls.RequireHybrid` and run in separate
  default and `GODEBUG=fips140=on` processes.

- `TENANCY_MODE=multi` starts only with the `hosted` feature (private hosted binary:
  `scripts/hosted-compile.sh` in the `hosted-deps` stage of `docker/Dockerfile.debian`,
  offline and byte-reproducible; see README) or the test-only `kye2e`
  feature (`.test` issuers only). `hosted` accepts only the `HOSTED_ISSUERS` in
  `src/config.rs`, matching ky-kubernetes `docs/HOSTED-BUILD.md`; the two features never
  compile together. Never push a hosted image to a public registry.
  Public images get features only from Cargo defaults, `Dockerfile`, `docker/` and
  publishing workflows; `scripts/check-public-image-features.sh` refuses either
  feature there and `scripts/test-check-public-image-features.sh` proves it.
- Multi-tenant replicas and the worker require the same `KY_STAFF_ORG_ID`.
  Require exactly one matching `X-Ky-Staff-Org-ID` on every private tenancy call
  except health, including cleanup reads. Reject mismatches with 412 before DB access.
  Drain legacy workers before upgrading replicas, then start the upgraded worker
  (see `MULTI_TENANCY.md`).
  Only active, enabled staff snapshots in the original served cell may apply.
  Keep staff out of tenant fencing, purge, prefix sweeps and purge finalization,
  including cleanup queued before configuration. Exclude staff prefix sweeps before
  pagination and acknowledgement. Individual object cleanup still runs.
- `docker/Dockerfile.debian` pins its Debian images by digest and apt to one
  `debian_snapshot` (`docker/DockerSettings.yaml`); edit `Dockerfile.j2`, then `make` in `docker/`.
  `publish-main.yml` pushes `ghcr.io/busnes-app/kyvault-backend:<full sha>` once for each main
  commit that is still main's head when its Build passes (superseded commits get no image) and
  attests it; ky-kubernetes verifies that signer workflow, so keep its path.
- User-facing product name comes from `config::PRODUCT_NAME`: "Krotri Vault" with
  `hosted`, "KyVault" otherwise (ky-ui `src/static/brand`, drift-tested), with the matching
  `OPERATOR_LINE`. Mail and the 404 page use `{{product_name}}` and `{{operator_line}}`; it also sets
  the `SMTP_FROM_NAME` and `INVITATION_ORG_NAME` defaults. Explicit env values still win.

- Hosted keyring unlock (MULTI_TENANCY.md): the first account key is written only by
  `keyring::initialize_hosted_account`; stock first-key routes call `refuse_stock_first_key`.
  `Headers`, `ExportHeaders` and `BindingHeaders` share `Headers::scoped`. Delete devices only
  with `delete_devices_with_tombstones`; a source test refuses other `devices` deletes.

# Work Guidance

# Verification

- Rust CI's database/feature matrix, Clippy and formatting checks live in
  `.github/workflows/build.yml`. The focused handshake check is
  `cargo test --locked --features sqlite tls_tests::tls13_handshake_negotiates_x25519mlkem768`.
- `worker/e2e/cargo.sh` provides database client libraries and persistent Docker
  caches when the host lacks them. Create the ignored `data/` directory before
  full unit tests: the read-only checkout mount cannot create it for config validation.
  Live integration runs use `worker/e2e/run.sh`.
- DB tests (`db::TestDb`) run on SQLite and, when `KY_TEST_POSTGRES_DSN` / `KY_TEST_MYSQL_DSN` are
  set, PostgreSQL and MySQL. CI provides both services (`KY_TEST_REQUIRE_EXTERNAL_DB=1`) and
  refuses to skip them.
- Run `scripts/check-pqc-tls.sh`; from `worker/`, run `go test -race ./...` and
  `GODEBUG=fips140=on go test -count=1 -v -run PQ ./...`. CI uses `worker/go.mod`'s Go version.

# Child DOX Index

## CI merge gate

- The Rust build/test matrix and Worker tests run on every pull request so their check names can be required for the default branch.
