# KyVault multi-tenancy

`Busnes-app/KyVault-backend` is an AGPL-3.0-only fork of Vaultwarden that serves many
KyIdentity organisations from one shared install. With `TENANCY_MODE=single` (the default)
it is plain Vaultwarden: no tenancy table is consulted and `/internal/tenancy/v1/*` answers
`404`. The `hosted` build refuses to start in single mode, so a missing `TENANCY_MODE` stops
it instead of running plain Vaultwarden on the shared database. Every build refuses single
mode on a database whose `tenants` table has rows.

Two processes share one PostgreSQL database:

- **`vaultwarden` (Rust, `src/`)** runs as one or more replicas. It is the **sole writer of
  every vault table**, including `tenants`, `tenant_erased_subjects`,
  `tenant_pending_deletions` and `tenant_recovery_bundles`.
- **`kyvault-worker` (Go, `worker/`)** talks to KyIdentity. It owns only
  `worker_sync_cursors`, `worker_processed_events` and `worker_known_orgs`, and changes vault
  state only by calling the Rust replicas' private API.

## Isolation in the vault

- Every user, organisation, cipher, attachment, Send and SSO link carries a `tenant_id`
  (a KyIdentity org ID, `tenants.id`). Cross-tenant reads, invites, sharing and WebSocket
  subscriptions are refused server-side. Access tokens carry the tenant in `tid`, and every
  request checks it against the user's binding.
- Sign-in is SSO only. The tenant comes from the ID token's `org_id` claim. Platform staff
  principals and erased `(issuer, subject)` pairs are refused.
- **Restricted export.** While an org is `deletion_scheduled`, KyIdentity signs the people
  it allows to export in with `"export_only": true` (KyIdentity tenancy design, "The
  `export_only` claim"). The vault admits that sign-in only for an existing vault in a served,
  app-enabled, fresh org that is `deletion_scheduled`, returns no refresh token, and the
  session reaches only `GET /api/tenancy/export`: the caller's own personal items and folders
  as stored ciphertext, with the wrapped user key and KDF settings the client unlocks them
  with. No organisation items and nothing in plaintext, so neither staff nor an organisation
  admin can export a member's vault. Every other route, the WebSocket hub and the refresh
  grant refuse export sessions, the export route refuses every other session, and an
  `export_only` sign-in never creates an account. Attachment bodies come from
  `GET /api/tenancy/export/attachments/<cipher_id>/<attachment_id>`, which gives a fresh
  1-minute download link for the caller's own personal items only (`404` otherwise).
- **Deletion is final.** KyIdentity's `user.deleted` erases the member (as `user.erased`
  does): personal items, keys, devices and the email, which is then free. A returning person
  signs in under a new subject and gets a new, empty vault. An account's email is its
  master-password salt, so the vault never rewrites it. A replayed `user.deleted` finds the
  tombstone and changes nothing.
- **Cells (C1–C5):** The shared install scales by cells (`<geography>-<n>` slugs, e.g.
  `eu-west-1`, read from KyIdentity's `/api/suite/orgs` `home_region`, never from a token).
  One deployment serves 1–32 cells configured in `KY_CELLS` (shared tables keyed by
  `tenant_id`, never a database or schema per org).
  - **Staff organisation:** Set the same `KY_STAFF_ORG_ID` on every replica and the worker
    before upgrading. Only active, enabled staff snapshots in the original served cell apply.
    The worker skips other staff snapshots and the vault checks again before C4 fencing.
    The vault refuses staff purge requests and never finalises a prior staff purge.
    The vault withholds queued staff prefix sweeps from workers and ignores completion
    acknowledgements for them. These rows stay pending for operator review. Individual
    attachment and Send cleanup continues. Single-tenant installations need no staff ID.
  - **C4 (immutable placement):** Once an org's `home_region` is stored in `tenants`, it
    never changes. If a customer snapshot disagrees with stored `home_region`, the vault
    refuses the move, fences the tenant (clears `authority_refreshed_at`, bumps
    `access_epoch`, zeroes the storage grant, rotates stamps/refresh tokens, kicks sockets),
    and reports it in `region_mismatch_tenant_ids` while the worker logs `CELL MISMATCH (C4)`.
  - **C5 (fail-closed cell boundary):** A request is served only when the tenant is `active`,
    `app_enabled`, its `home_region` is in this deployment's `KY_CELLS`, and its KyIdentity
    authority was refreshed within `TENANCY_AUTHORITY_MAX_AGE_SECS` (at most 900 s). Every
    other org is refused on every way in with `403` (or `503` when authority is stale).
- Object storage keys are cell-scoped: `cells/<cell>/tenants/<tenant_id>/attachments/<cipher>/<id>`
  and `cells/<cell>/tenants/<tenant_id>/sends/<send>/<id>`.
- **Mounted routes.** Multi-tenant mode mounts only the `/api` and `/identity` routes listed in
  `src/api/multi_tenant_routes.txt`; everything else answers `404`. Left out at launch (owner
  decision D17): every organisation, collection, sharing, admin-cipher and public-API route —
  except the three single-IdP fake-identifier SSO enrollment routes (`POST /api/organizations/domain/sso/verified`,
  `GET /api/organizations/00000000-01DC-01DC-01DC-000000000000/auto-enroll-status` returning fixed
  `resetPasswordEnabled: false`, and `GET /api/organizations/00000000-01DC-01DC-01DC-000000000000/policies/master-password`,
  none of which read organisation rows) —
  email change (KyIdentity owns identity), the registration routes, self-service account
  deletion (KyIdentity erasure is the only way) and custom Duo. A test fails when a
  route is added or removed without updating the list, so upstream merges add no hosted
  surface until it is reviewed.
- **Destructive actions take a KyIdentity factor step-up** (`src/api/core/step_up.rs`, the
  reference is KyPost `FactorProof`). Permanent delete, bulk permanent delete, attachment delete,
  personal purge and organization purge answer `400 kyStepUp.challenge` until the client calls
  `POST /api/accounts/step-up/start` (binding cookie, KyIdentity authorize URL with
  `prompt=login`, `max_age=0`, `acr_values=urn:kysignon:acr:mfa`), the user signs in again and
  the `oidc-signin` callback sees `acr=mfa`, `mfa` plus `otp`, push or WebAuthn in `amr`, no
  recovery code, `auth_time` after the start and the user's own KyIdentity subject. The request
  is then replayed with `X-Ky-Step-Up`: the grant holds for that action and device only, for
  two minutes, once. The master password and emailed code are not accepted here. An attachment
  whose upload never landed rolls back without a grant. Stock clients get the message telling
  them to use the web app; moving items to the trash stays open, and the trash empties itself
  after `TRASH_AUTO_DELETE_DAYS` (30 unless set). Overwriting an item (`PUT /api/ciphers/<id>`)
  is not gated; it keeps history instead (next bullet).
- **Item history and one-use upload tickets.** An overwrite that changes an item's ciphertext keeps
  the old ciphertext, as stored and never decrypted, as a revision (`cipher_revisions`): the last 5
  per item, none older than 30 days, and at most one per 24 hours, so a burst of edits cannot push
  every good copy out. It is written in the same transaction as the overwrite and counts against the
  org's storage; an overwrite that cannot fit its revision is refused, net of what pruning frees, so
  a full pool never costs the only copy. `GET /api/ciphers/<id>/revisions` lists them and `POST
  /api/ciphers/<id>/revisions/<rev>/restore` puts one back after a KyIdentity factor step-up (owner or
  writer of the item). The restore keeps what it replaces as a revision, so it can be undone, and the
  step-up is what stops a stolen session using restores to push the good copies out. Permanent delete, erasure and purge drop them, and a key
  rotation or an org share does too, in the same transaction as the write, since older copies would
  no longer open. An attachment upload
  ticket (`POST /api/ciphers/<id>/attachment/<attachment>`) works once: a populated attachment
  answers `409`. Replacing one is a new attachment plus a step-up-gated delete of the old one.
  Normal cipher updates cannot change an existing attachment's key or file name, nor change or
  remove the cipher's item key while it has attachments (resending unchanged values still
  succeeds; only authenticated key rotation or ownership rewrap updates them).
- Sends and emergency access are always off in multi-tenant mode (D17): startup refuses
  `TENANCY_ALLOW_EMERGENCY_ACCESS=true`. Reinvite and accept also check that grantor and
  grantee share a tenant.
- **Reads are tenant-scoped.** In multi mode a cipher is visible only when its `tenant_id` is
  the user's, and an organisation membership, collection or policy counts only when the
  organisation is in the user's tenant. A cross-tenant row left by a misconfigured replica is
  never returned by `/sync` or the cipher routes.
- **Recovery Kit** (`/api/tenancy/recovery/personal`) stores only a client-wrapped user key.
  The user holds the recovery secret offline, so the server never sees plaintext. There is
  no server escrow and no organisation-admin escrow: an administrator cannot recover a
  member's vault.
  - Saving (`PUT`) or revoking (`DELETE`) a kit needs the current `masterPasswordHash` in
    the body (`403` without it), so a stolen session cannot replace, revoke or enrol a kit.
  - **Forgotten master password.** When it saves a kit, the client also sends `recoveryAuth`:
    32 bytes from HKDF-SHA256 over the kit secret and salt, info
    `KyVault personal recovery auth v1`. The server keeps only the proof's SHA-256.
  - A signed-in user who opened the kit calls `POST /api/tenancy/recovery/personal/reset`
    with `recoveryAuth`, `newMasterPasswordHash` and `key`: the unchanged user key, wrapped
    with the new master key. It sets the new password, clears the hint, rotates the security
    stamp, which rotates every device's refresh token.
  - A wrong proof gets `403`. A kit saved without a proof gets `409` until a new kit is saved.
    The user key does not change, so the kit keeps working.
- **Credential changes revoke sessions.** Every password change (including KDF and key
  rotation, emergency takeover, organisation recovery and the kit reset) resets the security
  stamp, and `User::reset_security_stamp` rotates every device's refresh token, the acting
  device's too. An earlier refresh token then gets `400 invalid_grant`.
- **Hosted session ceilings.** In multi-tenant mode `DISABLE_2FA_REMEMBER=true` is forced
  unconditionally, `SSO_AUTH_ONLY_NOT_SESSION=true` is refused at startup, access tokens are
  capped at 15 min, KyIdentity-backed SSO refresh sessions are capped at 8 h sliding idle /
  24 h absolute for all unattested clients (web, extension, CLI, desktop, and mobile —
  strictly ≤ 14 d idle / 30 d absolute; self-declared client/device metadata never grants a
  longer lifetime), and `export_only` sessions stay capped at ≤ 15 min with no refresh token.
  Single-tenant mode keeps upstream Vaultwarden lifetimes unchanged.

### Required upgrade order for staff protection (multi-tenant only)

1. Stop **every** legacy worker and prevent restarts. Confirm all worker processes have
   exited and no storage deletes are in flight. A worker may already hold a cleanup page
   containing the staff `tenant_prefix`. Refusing its later acknowledgement cannot undo
   a deletion. Inspect pending staff sweeps before proceeding.
2. With workers stopped, upgrade **all** vault replicas, including failover targets.
   Check each private `GET health` directly and verify its `staff_org_id` against the
   deployment's `KY_STAFF_ORG_ID`. Keep old replicas out of rotation.
3. Start the upgraded worker with that same ID and verify `/readyz`. Do not restart a
   legacy worker. The `ky-kubernetes` worker Deployment uses `Recreate`, which orders
   worker replacement only. It does not enforce this sequence across Deployments.

### Startup refuses to run multi-tenant without

A build compiled with the private `hosted` Cargo feature, whose `SSO_AUTHORITY` must be exactly
`https://id.krotri.app` or `https://id.staging.krotri.app` (compiled in), or the test-only `kye2e`
feature, which needs an `SSO_AUTHORITY` host ending with `.test`. The two features do not compile
together. Public builds enable neither
and refuse `TENANCY_MODE=multi` outright. Also an `https://` `SSO_AUTHORITY`, `KY_CELLS` (1–32 unique valid cell slugs `^[a-z][a-z0-9-]{1,31}$`, the grammar KyIdentity uses), `SSO_ENABLED=true`,
`SSO_ONLY=true`, and `SSO_AUTH_ONLY_NOT_SESSION=false`, `SIGNUPS_ALLOWED=false`, an unset `ADMIN_TOKEN`, a PostgreSQL
`DATABASE_URL`, an `s3://` `ATTACHMENTS_FOLDER`, `TENANCY_INTERNAL_API_SECRET` of at least
64 characters with at least 10 distinct ones (`openssl rand -hex 32`), a private
`TENANCY_INTERNAL_LISTEN`, `TENANCY_AUTHORITY_MAX_AGE_SECS` between 60 and 900, a
`TENANCY_PG_NOTIFY_CHANNEL` of `[a-z0-9_]{1,63}`, an `https://` `DOMAIN`,
`EMAIL_CHANGE_ALLOWED=false`, `SSO_DEBUG_TOKENS=false`, `PUSH_ENABLED=false`,
`TENANCY_ALLOW_EMERGENCY_ACCESS=false`,
`HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS=true`, an unset `SIGNUPS_DOMAINS_WHITELIST`,
`IP_HEADER_TRUSTED_PROXIES` other than `all` or a `/0` range, an external `ICON_SERVICE` (the
built-in fetcher is unauthenticated and caches on local disk), an `ALLOWED_CONNECT_SRC` that
lists the bucket's `endpoint=` origin (any value when it has none) while the web vault is on,
and a pre-provisioned `rsa_key.pem`.
Replicas must share that key. A replica never generates its own.

The bucket's CORS must also allow `GET` from `DOMAIN`, or the web vault cannot download
attachments. Startup cannot check that; set it when the bucket is created.

### Cross-replica disconnects

Fences and logouts happen inside a transaction. After it commits, the replica disconnects
its own WebSockets and publishes `user_logout` / `tenant_kick` on PostgreSQL
`NOTIFY TENANCY_PG_NOTIFY_CHANNEL`. Every other replica `LISTEN`s and disconnects the same
users. No Redis is involved. The rotated security stamps are the real revocation; the
NOTIFY only makes it immediate for open sockets.

- Every envelope carries a timestamp and an HMAC-SHA256 under a key derived from the shared
  `rsa_key.pem`. Replicas drop unsigned, forged or over-60-second-old envelopes, so a
  database role that can `NOTIFY`, such as the worker's, cannot send frames or kicks.
- A NOTIFY can still be lost (full queue, listener reconnecting). So each socket is checked
  again on every 15-second ping: unexpired token, same security stamp, user enabled, tenant
  served. And when a replica's `LISTEN` reconnects, it drops every local socket; clients
  reconnect and pass the upgrade checks again.

### Stock Bitwarden clients

- Sign-in works only through "Enterprise SSO", then the master password. Prelogin answers
  unknown emails with stable fake KDF settings, as upstream does.
- An `export_only` session gets `403` on `/sync`, so stock clients just log out. The
  restricted export works only in the KyVault web vault: KyIdentity's deletion notice must
  send members there.
- The Sends tab still shows, but every Send call fails with `403`.
- Mobile push needs Bitwarden's relay. Startup refuses `PUSH_ENABLED=true` until the relay
  and its terms for a commercial multi-tenant service are reviewed.

### Suite keyring unlock (KyIdentity-server #420)

The hosted web vault and the Krotri Vault app can unlock with the suite keyring instead of the
master password. Every route below answers `404` in single-tenant mode.

- `POST /identity/connect/authorize/keyring` starts web-client SSO with an X-Wing `keyring_pk`
  (S256 PKCE only). `GET /identity/connect/authorize` refuses `keyring_pk` with `400`. The SSO
  redirect always carries an explicit empty fragment, so a stale `#kh=` cannot survive it.
- After sign-in, `POST /api/tenancy/keyring/binding` returns the pending binding once, to the
  same device and login session (`sid` claim on access and refresh tokens), within 60 seconds.
  A delivered handoff on an uninitialised account also grants the one first-key allowance for
  that session; step-ups are bound to the initiating session the same way.
- `POST /api/tenancy/keyring/initialize` is the only path that writes the first account key
  (allowance or step-up). On an uninitialised account, stock clients get `403` with "Finish
  setting up Krotri Vault in the web vault or the Krotri Vault app." on set-password, keys and
  user-key-id (spec §2.3), and the row is unchanged.
- `GET /api/tenancy/keyring`, `PUT`/`DELETE /api/tenancy/keyring/wrap` and
  `POST /api/tenancy/keyring/master-password` manage the wrap (table `user_keyrings`).
  Adding a master password, or initialising without the allowance, needs a fresh Krotri Account
  step-up. Without one they answer `400` with "Confirm it's you with Krotri Account to continue";
  the web vault keys on that status and text. That refusal is `400`, not `403`: Bitwarden clients
  sign the user out on any authenticated `401`/`403`, and the web vault must stay signed in to
  open the step-up. Session and tenant refusals stay `403`.
  The wrap cannot be removed unless a master password exists. Key rotation answers `409`
  while a wrap exists.
- `POST /api/tenancy/keyring/step-up/start` opens a `prompt=login` popup. Its callback page
  loads `/identity/connect/keyring-step-up.js`, which posts
  `{type: "ky-keyring-step-up", ok}` to the opener on the same origin.
- `GET /api/tenancy/export` adds `keyringUserKey` and `keyringKeyVersion` when a wrap exists.
- Device deletion (account erasure, tenant purge, deauthorise) goes through
  `delete_devices_with_tombstones`. In the same commit it writes a `device_revocations`
  tombstone (SHA-256 of the refresh token, 100 days), so a deleted device learns it was
  revoked. A job purges expired tombstones, bindings and step-ups. A refresh JWT that verifies
  but whose device is gone answers `400 {"error": "invalid_grant", "ky_error": "device_revoked"}`
  when its tombstone is live; every other refresh failure is unchanged.
- Web-vault HTML is served with `Integrity-Policy: blocked-destinations=(script)`. The web
  vault's script SRI must be deployed before this server.

## Private management API: `/internal/tenancy/v1/*`

In multi mode it is served only on its own listener, `TENANCY_INTERNAL_LISTEN`: a loopback
or private IP literal and port (`10.0.0.5:8081`, `[fd00::5]:8081`; never `0.0.0.0`, `::` or a
public address), on a port other than `ROCKET_PORT`. It speaks plain HTTP, whatever
`ROCKET_TLS` says for the public listener. The public listener answers `404` for the
path. Point the worker's `VAULT_INTERNAL_API_URL` at it, and let only the worker reach it.

Mounted at a fixed path (not under `DOMAIN`'s base path). Each call needs
`Authorization: Bearer $TENANCY_INTERNAL_API_SECRET`: a missing or wrong secret gets `401`,
and an unset or weak one gets `503`. After 10 failed checks in a minute a peer address gets
`429` before its secret is compared, until the minute is over. Calls naming an org outside
`KY_CELLS` get `403` (C5).

Every call except `GET health` also requires exactly one
`X-Ky-Staff-Org-ID: $KY_STAFF_ORG_ID` header, including `GET cleanup/pending` and
operator calls to `storage/repair-seq`. After bearer authentication the receiving
replica compares the value with its configured ID, case-sensitively. A missing, repeated
or different value returns `412` before any operation runs or cleanup page is issued.
Check the worker and each replica's configuration before retrying.

| Route | Does |
| --- | --- |
| `GET health` | `{status, multi_tenant, cells, staff_org_id}` |
| `POST orgs/reconcile` | Applies KyIdentity org snapshots for served cells (`KY_CELLS`). Refuses unserved-cell orgs with `403` (C5). Staff snapshots follow the exception above. A customer region mismatch fences the tenant without changing its stored region and returns its ID in `region_mismatch_tenant_ids` (C4). Fencing a newly inactive customer increments `access_epoch`, zeroes the grant, rotates user stamps and refresh tokens, and disconnects sockets. `deleted` becomes `purge_pending`. Tombstoned tenants are never resurrected. |
| `POST users/logout` | Rotates stamp and refresh tokens of the exact `{issuer}/{subject}` SSO link (optionally within one tenant); refuses unserved-cell tenants with `403`. |
| `POST users/sync` | `user.created/updated/deleted`: disable/re-enable, rename. Erased subjects answer `erased_tombstone`. Refuses unserved-cell tenants with `403`. |
| `POST users/erase` | Records the permanent tombstone, queues the user's cell-scoped objects, deletes personal data. Organisation ciphers, collections and other members stay. Refuses unserved-cell tenants with `403`. |
| `POST tenants/<id>/purge/begin` | Refuses the staff org with `403`. Queues every customer tenant object plus a `cells/<cell>/tenants/<id>/` sweep, tombstones all subjects, deletes all tenant rows. Status `purge_pending`. Refuses unserved-cell tenants with `403`. |
| `GET cleanup/pending`, `POST cleanup/complete` | The durable `tenant_pending_deletions` queue. Rows go only when the worker reports a verified deletion. Failures bump `attempts`. When a `purge_pending` customer tenant's queue is empty it is finalised to `deleted` with `erased_at`. |
| `POST storage/prepare`, `POST storage/apply` | The storage-grant exchange (below) |
| `POST storage/repair-seq` | Operator recovery for a `stale` sequence: sets the next report seq, which must exceed the current one. Refuses unserved-cell tenants with `403`. |

## Storage grants

Growth needs a grant from KyIdentity's pool (`POST /api/suite/storage`).

1. `storage/prepare` fixes each live tenant's report: committed bytes plus reservations,
   and the next `storage_report_seq`. Committed bytes are attachments, file Sends,
   `OCTET_LENGTH(ciphers.data)` and active Recovery Kit envelopes. The report is stored as
   pending, so a failed exchange is resent with the **same seq and bytes**, which KyIdentity
   treats as a replay. Non-active tenants report `want_bytes: 0`.
2. The worker sends the batch, noting `sent_at` before the request leaves.
3. `storage/apply` installs `ok` grants. Expiry is `min(sent_at, now) + ttl`, with ttl capped
   at 900 s. Out-of-order seqs are ignored. An answer for a tenant fenced in the meantime
   records the seq but installs no grant.
4. Uploads take the grant under `SELECT … FOR UPDATE` on the tenant row:
   `committed + reserved + new <= ceiling`, an unexpired grant, and not over the pool. The
   attachment row is saved and its reservation released in one transaction, so concurrent
   uploads on any replica never over- or double-count. An upload finishes only if the
   tenant's `access_epoch` is unchanged.

`stale` (KyIdentity holds a newer seq, as after a database restore) sets
`storage_seq_stale`. The tenant keeps its existing grant until expiry, stops reporting, and
its seq is **never reset automatically**. The worker logs `STORAGE SEQUENCE STALE`. An
operator calls `storage/repair-seq` with a `next_seq` above KyIdentity's.

## The worker

Built on `github.com/Busnes-app/ky-primitives`: `suitedir` (KyIdentity
`/api/suite/{orgs,erased,storage}` with `client_secret_basic`), `syncauth` (signed webhooks)
and `oidcverify` (RS256 back-channel logout).

- **Startup** checks the vault's `/internal/tenancy/v1/health` response for matching
  `cells` and `staff_org_id`, then reconciles orgs and erased subjects before `/readyz` turns ready and
  webhooks are accepted.
- **Orgs** are polled from the saved cursor. Orgs outside `KY_CELLS` are skipped (C5),
  except previously-served customer orgs whose `home_region` changed (forwarded so the vault executes
  C4 fencing and logs `CELL MISMATCH (C4)`). Each served org's initial cell is recorded
  immutably in `worker_known_orgs`. `purge_required` tenants go to `purge/begin`. The cursor
  is saved only after the vault accepted the page.
- **Erased subjects** are polled, filtered by `worker_known_orgs` (refreshing orgs once if
  an org is unseen) so foreign-cell erasures do not stall the cursor, and sent to
  `users/erase` using the same cursor rule.
- **Storage**: every interval it runs prepare → KyIdentity → apply, never with two reports
  in flight for one org.
- **Cleanup** drains `cleanup/pending` against the same storage roots the vault uses, then
  reports to `cleanup/complete`. Local roots go through `os.Root`. S3 roots delete every
  object version and abort multipart uploads. A missing root or S3 error leaves the item
  pending. Keys outside `cells/<served_cell>/tenants/<id>/` are refused.
- **`POST /api/sync/events`** verifies `X-KySignOn-*` (`syncauth`), then forwards
  `user.created/updated/deleted/erased`. **`POST /api/oidc/backchannel-logout`** verifies the
  `logout+jwt` against the issuer's JWKS and calls `users/logout`. Both claim the event in
  `worker_processed_events`, and mark it completed **only after the vault applied it**. An
  unserved-cell refusal propagates `403` (C5); a transient failure answers `502` and stays
  retryable; a completed one answers `200 {"status":"duplicate"}`.
- **Restore**: after restoring the vault database from backup, start one worker with
  `TENANCY_RECONCILE_FROM_ZERO=true`. It replays orgs and erasures from revision 0 before it
  becomes ready. Storage seqs are untouched: a `stale` answer then goes through
  `repair-seq`.

## Configuration

### Rust replicas (multi-tenant)

| Variable | Default | |
| --- | --- | --- |
| `TENANCY_MODE` | `single` | `multi` enables everything above. The `hosted` build refuses anything else |
| `EMAIL_CHANGE_ALLOWED` | `true` | Must be `false` in multi mode |
| `KY_STAFF_ORG_ID` | required | Platform staff organisation ID matching `^[A-Za-z0-9_-]{1,128}$` |
| `KY_CELLS` | — | Comma-separated list of 1–32 cell slugs this deployment serves (e.g. `eu-west-1,eu-west-2`); orgs homed elsewhere are refused with `403` (C5) |
| `TENANCY_INTERNAL_API_SECRET` | — | ≥ 64 chars, at least 10 distinct (`openssl rand -hex 32`), shared with the worker |
| `TENANCY_INTERNAL_LISTEN` | — | Private `ip:port` for `/internal/tenancy/v1/*`, not `ROCKET_PORT` |
| `TENANCY_AUTHORITY_MAX_AGE_SECS` | `900` | 60–900 |
| `TRASH_AUTO_DELETE_DAYS` | `30` in multi mode | Days before trashed items are deleted for good; `0` keeps them forever (not recommended) |
| `TENANCY_PG_NOTIFY_ENABLED` | `true` | Cross-replica disconnects |
| `TENANCY_PG_NOTIFY_CHANNEL` | `kyvault_notify` | `[a-z0-9_]{1,63}` |
| `TENANCY_MAX_IMPORT_CIPHERS` / `TENANCY_MAX_IMPORT_FOLDERS` | `5000` / `500` | Per import request |
| `TENANCY_ALLOW_EMERGENCY_ACCESS` | `false` | Must stay `false` (D17). |
| `TENANCY_MAX_CIPHERS_PER_TENANT` | `50000` | Default when the org's quotas set no `max_ciphers` |
| `ATTACHMENTS_FOLDER` | — | An S3 root (below); credentials from the AWS chain |

Plus the Vaultwarden SSO settings (`SSO_ENABLED`, `SSO_ONLY`, `SSO_AUTHORITY`,
`SSO_CLIENT_ID`, `SSO_CLIENT_SECRET`), `DATABASE_URL` and `DOMAIN`, which all replicas share.

### Worker (`kyvault-worker`)

| Variable | Default | |
| --- | --- | --- |
| `DATABASE_URL` | required | The vault's PostgreSQL (worker tables only) |
| `KY_STAFF_ORG_ID` | required | Same staff organisation ID as the vault replicas |
| `KY_CELLS` | required | Comma-separated list of 1–32 cell slugs; must match the vault replicas' `KY_CELLS` |
| `VAULT_INTERNAL_API_URL` | required | A replica's `TENANCY_INTERNAL_LISTEN` base URL. `https` anywhere, plain `http` only to loopback, private or single-label hosts. |
| `TENANCY_INTERNAL_API_SECRET` | required | Same as the replicas |
| `SSO_AUTHORITY` | required | OIDC issuer; also the KyIdentity base URL |
| `KYIDENTITY_BASE_URL` | `SSO_AUTHORITY` | Override for `/api/suite/*` |
| `SSO_CLIENT_ID` / `SSO_CLIENT_SECRET` | required | Suite directory credentials and logout audience |
| `OIDC_JWKS_URL` | `$SSO_AUTHORITY/.well-known/jwks.json` | |
| `SYNC_WEBHOOK_SECRET` | required | ≥ 32 chars |
| `WORKER_LISTEN_ADDR` | `127.0.0.1:8085` | |
| `ORG_POLL_INTERVAL` / `ERASED_POLL_INTERVAL` / `STORAGE_REPORT_INTERVAL` | `30s` | Clamped to ≤ 60 s |
| `CLEANUP_INTERVAL` | `60s` | Clamped to ≤ 60 s |
| `PRUNE_INTERVAL` | `1h` | Expired `worker_processed_events` |
| `STORAGE_WANT_BYTES` | `268435456` | Growth requested per active tenant |
| `STORAGE_RENEW_BEFORE` | `180s` | < 900 s. Sent to the vault: a live tenant reports when its grant is within this of expiry, or has changed. |
| `TENANCY_RECONCILE_FROM_ZERO` | `false` | Restore reconciliation (above) |
| `ATTACHMENTS_FOLDER` / `SENDS_FOLDER` | `$DATA_FOLDER/attachments` / `…/sends` | The vault's roots, set to the replicas' values: a local dir or an S3 root (below) |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_REGION` | — / — / `us-east-1` | For S3 roots; static keys only. `S3_ACCESS_KEY_ID` / `S3_SECRET_ACCESS_KEY` / `S3_REGION` win when set |
| `S3_ENDPOINT` / `S3_FORCE_PATH_STYLE` | — / `true` | Legacy, for roots without options. Setting any of these or `S3_REGION` refuses roots with options |

### S3 roots

The replicas and the worker read the same root, so give both the same `ATTACHMENTS_FOLDER`
(and `SENDS_FOLDER`, `DATA_FOLDER`) and the same `AWS_*` credentials:

```
s3://<bucket>/<prefix>?endpoint=https://fsn1.your-objectstorage.com&region=fsn1&enable_virtual_host_style=false&default_storage_class=STANDARD
```

| Option | Default | |
| --- | --- | --- |
| `endpoint` | AWS for `region` | `http(s)://host[:port]` |
| `region` | `AWS_REGION` | |
| `enable_virtual_host_style` | `true` | `false` for path-style providers (MinIO, RustFS, Hetzner) |
| `default_storage_class` | `INTELLIGENT_TIERING` | Writes only; most non-AWS providers need `STANDARD` |

The replicas take any OpenDAL S3 option; the worker refuses every option not listed here,
credential options included. `worker/internal/s3clean/testdata/backend-s3-root.txt` is
parsed by both test suites. An old worker config with `S3_ENDPOINT` and a root without
options keeps working unchanged; a worker with no `S3_*` set now defaults to virtual-host
style, as the replicas do.

## Tests

```bash
cargo test --features sqlite,s3            # tenancy ops run against SQLite
# DB tests also run against PostgreSQL when KY_TEST_POSTGRES_DSN is set (CI sets it and
# fails without it): KY_TEST_POSTGRES_DSN=postgresql://postgres:postgres@localhost/postgres
cd worker && GOWORK=off go test -race ./...

# Live: Rust built with PostgreSQL and `kye2e` in Docker, two multi-tenant replicas and one
# single-tenant SQLite replica, PostgreSQL 18, RustFS, the worker binary and a TLS
# KyIdentity fake on the SUITE-DIRECTORY.md wire format that is also the OIDC provider.
# TestLiveHostedJourney signs in through SSO, unlocks with the master password, recovers
# with a Personal Recovery Kit, restores the database from pg_dump, checks isolation and
# runs the restricted export.
worker/e2e/run.sh            # --clean also drops the cargo cache volumes
worker/e2e/cargo.sh test --features postgresql,s3
```
