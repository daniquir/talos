# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [1.3.0] - 2026-12-14

Minor: trusted devices and manual sealing in strict custody, optional bunker unlock TTL, per-value reveal in the web viewer and smarter extension capture. Deploy **`kandacloud/talos:1.3.0-{web,storage,bunker}`** and bump `TALOS_VERSION=1.3.0`. New optional env vars have safe defaults in `docker-compose.prod.yaml`: `TALOS_TRUSTED_DEVICE_MAX_DAYS` (30; 0 disables) and `TALOS_UNLOCK_TTL_SECS` (0 = no expiry). Reload the web UI and update the extension.

### Added
- Web strict custody: optionally trust a browser for 1–365 days (`TALOS_TRUSTED_DEVICE_MAX_DAYS`, default 30; 0 disables). A valid Keycloak session and that browser's HttpOnly device key unlock the vault without re-entering the passphrase. Devices can be listed and revoked individually or all at once.
- Web: **Seal now** removes the current user's vault key from bunker RAM and locks the web session.
- Bunker: optional per-user unlock TTL (`TALOS_UNLOCK_TTL_SECS`, default 0 = no expiry); expired keys are zeroized and the vault is sealed again.
- Extension capture classifies user/password, password-only and token/API-key forms. OTP, contact/search and CSRF-like forms are excluded; on sign-up and change-password forms the new password is the one captured, never the old one. Password-only and token records use a stable per-host identity so existing entries update only when their contents differ. Classifier tests run in CI (`node --test talos-extension/tests/`).

### Fixed
- Storage: a wrong vault passphrase no longer stays in bunker RAM. The bunker stored it before the canary check, so the vault looked `UNSEALED` with a useless key (and an already-open vault lost its good key). Storage now seals the vault again when the check fails.
- Web multi-value credentials stay expanded after decrypting. Every value starts masked and has independent reveal and copy buttons; the 1.5s timer hides only that value. Only multi-value lists stay decrypted in page memory; a single value is decrypted again on every reveal. Per-value buttons have their own labels. Covered by `node --test talos-web/tests/` in CI.
- Extension: focusing a login field no longer opens the unlock dialog while the vault is sealed. That dialog appears only after clicking the Talos field icon; unlocked suggestions still open on focus. A late answer to an earlier focus no longer closes the box the icon just opened. Covered by `node --test talos-extension/tests/` in CI.

## [1.2.7] - 2026-12-11

Patch: `talos-bunker` reports **healthy** in Docker. Deploy **`kandacloud/talos:1.2.7-{web,storage,bunker}`**, bump `TALOS_VERSION=1.2.7` and point the bunker healthcheck at `http://localhost:5000/health` (see `docker-compose.prod.yaml`).

### Fixed
- Bunker: new anonymous `GET /health` (200, `{"status":"ok"}`, no seal state or user data). Docker healthchecks in `docker-compose.yaml` and `docker-compose.prod.yaml` now probe `/health` instead of `/process` (POST-only, so the probe always got 405 and `talos-bunker` was reported **unhealthy** even when working).

## [1.2.6] - 2026-10-01

Patch: Base64-looking passwords no longer corrupt on save; multi-value secrets (space-separated shares) reveal with per-value copy. Deploy **`kandacloud/talos:1.2.6-{web,storage,bunker}`** and bump `TALOS_VERSION=1.2.6`. Reload web UI (and extension package if you use the zip). Critical for Vault unseal keys stored in TALOS.

### Fixed
- Bunker encrypt no longer base64-decodes plaintext. Passwords that are valid Base64 (Vault unseal keys, JWTs, etc.) were stored as binary and shown as UTF-8 replacement characters after decrypt. Decrypt still accepts base64-encoded `.gpg` bytes from storage.
- Web secret viewer: multi-value passwords space-separated (e.g. several Vault unseal shares on one line) are listed with per-value copy again; quoted CSV still works. Passphrases with spaces are not split.
- Web secret editor: secret field is a textarea; one token per line collapses to a single pass-file line on save.

## [1.2.5] - 2026-10-01

Patch: extension OIDC unlock without Keycloak CORS / `Invalid origin`. Deploy **`kandacloud/talos:1.2.5-{web,storage,bunker}`** and bump `TALOS_VERSION=1.2.5`. Load the matching **talos-vault** package (or unpacked `talos-extension/`). Keycloak client `talos-extension`: keep **Web Origins empty** (do not use `*`).

### Fixed
- Extension OIDC unlock: authorization code is exchanged by **talos-web** (not the browser), so Keycloak Web Origins stay closed — no `*` and no per-profile `moz-extension://` allowlist
- Extension OIDC: clearer error if an old build still hits Keycloak with `Invalid origin`

## [1.2.4] - 2026-09-30

Patch: timed password peek and fixed secret-field action layout.

### Fixed
- Web secret viewer: eye shows a spinner while decrypting — click (or release during load) reveals for 1.5s then auto-hides; long-press peeks until release
- Web secret viewer: copy/reveal actions sit in a fixed strip before the value so long passwords no longer shove the buttons

## [1.2.3] - 2026-09-30

Patch: password reveal toggle in the web secret viewer.

### Fixed
- Web secret viewer: eye button toggles password visibility (press-and-hold raced with async decrypt and looked broken)

## [1.2.2] - 2026-09-30

Patch release: auth hardening from 1.2.1 plus extension/web UX fixes (OIDC Firefox unlock, capture nag, vault search, KEEP corruption recovery, stuck save button). Deploy **`kandacloud/talos:1.2.2-{web,storage,bunker}`** and bump `TALOS_VERSION=1.2.2`. Firefox extension: register Keycloak redirect `http://127.0.0.1/mozoauth2/<hash>/` (see [docs/PRODUCTION.md](docs/PRODUCTION.md)).

### Security
- `/api/auth/backup-key` now requires full vault auth (`require_auth`); anonymous GPG private-key export closed
- `/api/initialize` and `/api/initialize/import` require OIDC identity when multi-user is on (`require_setup_identity`)
- Storage never trusts JSON `user_sub` — only HMAC-signed `X-Talos-User-*` headers (initialize / import / unlock / backup-key)
- `TALOS_CUSTODY_MODE=strict`: do not auto-unlock the web session just because the bunker still holds the key in RAM; passphrase required every session
- CSRF validation fixed (`Ok(false)` was treated as success); tokens are cryptographically random
- Rate limits honor `X-Forwarded-For` (leftmost) behind Apache
- Constant-time compares for HMAC / shared-secret checks (web/storage/bunker)

### Fixed
- Extension inline icon: skip OTP/PIN digit boxes and other tiny inputs so the affordance does not cover typed characters
- Extension unlock: clearer error when OIDC redirect fails (`not_found` is Keycloak/identity redirect, not a bad vault passphrase); options show the exact redirect URI to register
- Extension OIDC on Firefox: use `http://127.0.0.1/mozoauth2/<hash>/` instead of `*.extensions.allizom.org` (avoids identity `not_found` after Keycloak login)
- Host match: also compare path segments so Firefox-import layout `web/<host>/<account>` matches (e.g. namecheap.com)
- Extension capture: only offer Save/Update when the stored record differs (or is new); skip the doorhanger on unchanged logins
- Web vault search: empty/no-match queries no longer redisplay the whole tree; active filter is re-applied after create/save/delete refreshes the tree
- Web secret editor: save button no longer stays stuck on “Saving…” after a successful save (blocked later edits)
- KEEP-secret save: refuse to re-preserve a stored password that is already the KEEP/HIDDEN marker (forces an explicit new password for entries corrupted before 1.2.1)
- Web secret editor: typing in the password field clears KEEP mode so an empty re-save cannot rewrite a corrupted secret
- Web secret viewer: field actions (copy / reveal) stay next to the value and remain visible without hover — no more chasing icons across wide screens
- API client: surface real HTTP/auth errors when the response body is empty (was a useless `JSON.parse` message)
- `require_auth`: return JSON `{ error }` on 401 instead of an empty body

## [1.2.1] - 2026-09-25

Patch release after **talos-vault** landed on Firefox AMO: OIDC audience fix for the extension, production Keycloak redirect docs, vault UX, and storage reliability. Deploy **`kandacloud/talos:1.2.1-{web,storage,bunker}`** and bump `TALOS_VERSION=1.2.1`. Keycloak client **`talos-extension`** must allow Firefox AMO redirect URIs (see [docs/PRODUCTION.md](docs/PRODUCTION.md)).

### Added
- `POST /api/rename_category` — rename/move folders; URL index prefix rewrite
- Web UI: styled confirm/prompt dialogs (replace browser `confirm`/`prompt`)
- Web UI: rename category from tree context menu; clear-password control when editing secrets
- Web UI: save button busy/disabled state while encrypting
- Optional `OIDC_AUDIENCES` (defaults to `OIDC_CLIENT_ID` + `talos-extension`)

### Fixed
- Extension OIDC unlock: `InvalidAudience` — id_tokens from client `talos-extension` are accepted (`aud`), not only `talos-web`
- Extension popup: passphrase input no longer disappears when switching Site ↔ Vault while locked
- `__TALOS_KEEP_SECRET__` save path: read binary `.gpg` as base64 (was corrupting migrated secrets); replace leading marker only
- Skip full URL-index rebuild on unlock when an index already exists (faster unlock on large vaults)
- Parallel URL-index rebuild (bounded concurrency) when a rebuild is required
- Web session: if bunker still holds the user’s key after OIDC, skip re-entering the vault passphrase

### Changed
- Production docs: Firefox AMO redirect (`*.extensions.allizom.org`) for Keycloak client `talos-extension`
- AMO listing noted as approved; extension package version aligned to **1.2.1** with the server tag
- Keycloak theme asset refresh (favicon/logo/CSS)

## [1.2.0] - 2026-09-22

Production cut for kanda-server: Keycloak multi-user + browser extension (**talos-vault**). Official Docker image: **`kandacloud/talos`** (`{ver}-web|storage|bunker`). Lab remains `docker-compose.dev.yaml`; production is `docker-compose.prod.yaml` (no bundled `start-dev` Keycloak). See [docs/PRODUCTION.md](docs/PRODUCTION.md) and [docs/RELEASE.md](docs/RELEASE.md).

### Added
- Auth status reports per-user vault initialization (OIDC `sub`), not the legacy shared keyring
- `dev-up.sh` creates/chowns `bunker-gnupg-users` + `bunker-wrapped` as uid 1000 (required for MULTIUSER)
- `dev-seed.sh` supports Keycloak multi-user (password grant + `/api/auth/token/oidc`, auto-init vault)
- Storage vault routes require signed `X-Talos-User-Sub` when `MULTIUSER=true`
- Keycloak login theme `talos` (retro CRT / Fira Code, aligned with vault-os UI)
- **Keycloak multi-user**: OIDC identity (`talos` realm), per-user vaults under `users/{sub}/`, per-user GPG homes in bunker
- Dual-door multi-user auth: Keycloak for identity/`sub` isolation; vault passphrase for GPG decrypt (`strict` default — passphrase is never stored in Keycloak)
- `TALOS_CUSTODY_MODE=strict|convenience` with optional operator KEK unseal + wrapped vault passphrases
- Web: Sign in with Keycloak + vault passphrase unlock; extension OIDC PKCE (`identity`) + `/api/auth/token/oidc`
- HMAC-signed `X-Talos-User-Sub` between web → storage → bunker
- Docs: [docs/MULTIUSER.md](docs/MULTIUSER.md)
- Browser extension MVP (`talos-extension/`): unlock with master key, match by host, one-click autofill (Chrome/Firefox MV3)
- Authenticated `GET /api/match?host=` via plaintext URL index (no passwords; Bearer/session required)
- URL index maintained on save/delete and rebuilt on bunker unlock (`POST /api/match/reindex`)
- Extension toolbar badge with match count while unlocked
- Optional browser-session unlock: Bearer mirrored to `chrome.storage.session` when enabled in extension settings (master key never stored)
- Extension Save/Update capture (Firefox-style submit/navigation) with tree picker for new secrets
- Extension popup Vault tab: browse the full vault tree (search, expand folders, click to autofill)
- Extension v1.0: copy user/password, view/edit secrets (notes), password generator, idle auto-lock (5/15/30m), context menu fill, all-frames + open shadow DOM, keyboard shortcuts, open vault web from popup, packaging script for CWS/AMO
- Extension performance: coalesce/cache MATCH, skip vault origin, debounce badge + MutationObserver, storage-only i18n in content frames
- UI internationalization (English / Spanish) for vault web UI and browser extension
- Shared UI language preference via `GET/PUT /api/settings` (SQLite; web + extension stay in sync)
- `POST /api/auth/token` — issue Bearer API tokens for extension clients (15m TTL, in-memory)
- Dual auth on vault APIs: session cookie **or** `Authorization: Bearer`

### Changed
- Autofill: match/suggest only while unlocked; unlock only in the extension popup (never on web pages)
- Web unlock button shows busy/disabled state while authenticating (parity with extension)
- Web UI uses the extension icon as favicon and header/login logo
- Host matching: only exact host or query-as-subdomain of stored URL (no reverse match)
- Extension Bearer token TTL reduced to **15 minutes**; default idle auto-lock **15 minutes**
- Extension host permissions: removed broad `http://*/*` (HTTPS + loopback HTTP only)
- Session cookies use SameSite=Lax when OIDC redirect is enabled

### Security
- Removed wildcard CORS (extension uses host permissions)
- `GET /api/match` requires authentication (no anonymous vault metadata probing); rate-limited for DoS resistance
- `PUT /api/settings` requires auth; login-screen language stays local until unlock
- Capture no longer writes passwords to page `sessionStorage` (extension session stash only)
- `.talos-url-index.json` gitignored and excluded from git commits/pushes
- Extension refuses non-HTTPS server URLs except localhost / 127.0.0.1 / ::1
- Master key unlock rejected from content scripts; popup-only unlock with pending fill handoff
- Extension page CSP tightened; clipboard clear scheduled after password copy (best-effort)
- Keycloak manages users; vault crypto remains bunker-side (OIDC is not a substitute for GPG custody in `strict` mode)
## [1.1.1] - 2026-08-06

### Added
- Shared secret authentication (`X-Talos-Auth`) on bunker initialize and status checks from Storage
- Local development stack (`docker-compose.dev.yaml`, `dev/scripts`, sample fixtures) for faster UI/API validation

### Changed
- GPG passphrase handling: passphrases are written to a temporary file, zeroized in memory, and removed immediately after use
- GPG trust model set to `always` within the isolated Bunker environment
- UI sizing via root `font-size` (`--ui-scale`) instead of CSS `zoom`/`transform`, so layout, scroll, and overlays stay correct while the interface stays larger
- Session cookies allow non-Secure over HTTP when `DEBUG=true` (local development only)
- Release workflow: pushing a `v*` tag now creates the GitHub Release and then builds/pushes Docker Hub images

### Fixed
- Sidebar vault tree scroll when many categories are expanded and the folder list exceeds the panel height
- Context menu positioning and layout: removed body `scale`/`zoom` that shifted the whole UI and misplaced overlays; aligned menu icons inside each option
- Tree expand arrows and folder/file icons after rem-based UI scaling (replaced broken jsTree sprite with SVG icons)

## [1.1.0] - 2025-04-22
### Security Hardening Release
This release implements comprehensive security improvements following a full security audit.

### Added
- **Rate Limiting**: In-memory rate limiter for authentication endpoints (5 attempts per 60 seconds per IP)
- **CSRF Protection**: Token-based CSRF protection for state-changing operations (save, delete, restore, create, initialize)
- **Mutual Authentication**: HMAC-SHA256 signature verification for inter-service communication (Storage <-> Bunker)
- **Audit Logging**: Comprehensive audit logging across all services (Web, Storage, Bunker) with timestamps and user tracking
- **Integrity Verification**: SHA256 checksum verification for backup/restore operations
- **Memory Security**: Memory zeroization for sensitive data (VAULT_KEY, login credentials) using zeroize crate
- **Session Security**: Enhanced session configuration (HttpOnly, Secure, SameSite=Strict cookies, 2-hour timeout)
- **Request Limits**: 10MB request body size limit to prevent DoS attacks
- **Path Validation**: Comprehensive input validation and sanitization for file paths
- **Shared Secret**: Required SHARED_SECRET environment variable for service authentication
- **Docker Security**: 
  - Non-root user (UID/GID 1000) in all containers
  - Resource limits (CPU, memory) in docker-compose
  - Security hardening (no-new-privileges, read-only root filesystem)
  - Health checks for all services
  - Pinned Alpine versions
- **GPG Security**: Removed --always-trust flag, mandatory GPG_ID variable
- **Input Validation**: Double base64 decode vulnerability fix, proper error handling

### Changed
- **Architecture**: Enhanced 3-layer isolation with mutual authentication and audit trails
- **Dependencies**: Updated to use rustls-tls instead of native TLS
- **Session Management**: Increased session timeout to 2 hours for operational flexibility
- **Error Handling**: Improved error messages without information leakage

### Fixed
- Fixed passphrase file cleanup race condition
- Fixed read-only filesystem blocking database writes
- Fixed non-root user permission issues with mounted volumes
- Fixed certs directory permission issue
- Fixed double base64 decode vulnerability in gpg.rs
- Fixed missing tower-http dependency

## [1.0.0] - 2024-05-22
### Added
- **Tree View**: Hierarchical navigation for secrets with support for categories (folders).
- **Search**: Real-time filtering of the secret tree.
- **Lazy Loading**: Secrets are masked by default ("••••••••••••") and only retrieved from the Bunker when explicitly requested.
- **Clipboard Integration**: One-click copy for passwords, usernames, and URLs.
- **Backup & Restore**: Full system backup to encrypted ZIP and restoration capability.
- **Digital Freeze**: "Winter Mode" that locks the UI if connection to Storage or Bunker is lost.
- **Context Menus**: Custom right-click menus for managing secrets and categories.
- **Git Integration**: Optional backend configuration to sync secrets with a remote Git repository.
- **CI/CD**: Automated Docker image build and push to Docker Hub via GitHub Actions.

### Changed
- **Architecture**: Refined 3-layer isolation (Web -> Storage -> Bunker).
- **UI/UX**: Complete redesign with "Retro Hacking" aesthetic (Tailwind CSS, scanlines, glow effects).
- **Security**: Removed passphrase requirement for viewing (relying on Bunker isolation) and implemented "Pre-flight" checks for operations.

### Fixed
- Fixed issue where creating a secret without a name caused a ghost file.
- Fixed issue where deleting a non-empty category caused a generic error.