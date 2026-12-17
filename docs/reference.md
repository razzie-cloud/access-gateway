# Access Gateway reference

See the [README](../README.md) for the local quickstart and administrator setup,
and [AGENTS.md](../AGENTS.md) for architecture and development checks.

- [Run without Compose](#run-without-compose)
- [Device enrollment](#add-a-device), [users](#add-a-user), and [sessions](#manage-devices-and-sessions)
- [Operations and Redis](#operational-notes)
- [Private eligibility checks](#private-eligibility-checks)
- [Caddy integration](#protect-apps-with-caddy)
- [Image publishing](#publish-an-image), [health probes](#health-probes), and [logging](#logging)

## Run without Compose

Use Go 1.27 and supply your own reachable PostgreSQL and Redis backends. The
Compose Redis port is internal; the example below requires a separately
reachable Redis listener.

To run the Go service directly:

```sh
export POSTGRES_URI='postgres://app:app@localhost:5432/app?sslmode=disable'
export REDIS_URI='redis://localhost:6379/0'
go run ./cmd/access-gateway
```

For a public installation, put the gateway behind HTTPS and set `ORIGIN` to its
full public origin (for example, `https://auth.example.com`) and `RP_ID` to its
hostname (`auth.example.com`). Use the same origin when opening registration links.
`SERVICE_PORT` defaults to `8080`; `RP_NAME` sets the passkey display name.

## Add a device

Sign in on an existing device. Under **Device registration links**, choose an
expiration from **1 minute to 30 days** (default: 60 minutes), then select
**Generate link and QR code**. Open the link on the new device or scan the QR
code, name the device and create its passkey. The QR image can also be downloaded.

Each link can register one passkey for its designated account and expires at the
displayed time, even if registration is already in progress. A canceled prompt
can be retried while the link remains valid. After registration, sign-in starts
automatically with the new passkey, without asking for a username. Complete the
sign-in prompt to open your account. This also applies to first-administrator
setup. A canceled or failed sign-in leaves the passkey registered; use
**Sign in with your new passkey** to retry, or open the account page to sign in.
Registration itself does not issue an authenticated session: a separate signed
WebAuthn assertion must succeed through the normal login endpoints.
Multiple devices can have separate passkeys.

New passkeys prefer ML-DSA-44, ML-DSA-65 and ML-DSA-87, in that order, with
EdDSA, ES256 and RS256 as fallbacks for browsers and authenticators without
ML-DSA support. This applies to first-administrator setup, invitations and
additional devices. The authenticator chooses a supported algorithm from the
offered preference list; ML-DSA is preferred, not required. Existing passkeys
keep their algorithm and remain usable; register a new passkey to use ML-DSA.
The Devices list labels each passkey with its stored key algorithm. Keys without
readable algorithm information show **Unknown key type**.

### Sign in once with a registration link

For an existing account, the dropdown attached to **Create passkey on this
device** also offers **Sign in once**. Selecting it shows an explanation and
removes the device-name field. Select **Sign in once** to consume the link and
sign in on this browser without creating a passkey. Choosing the option alone
does not consume the link; the dropdown can return to enrollment.

Enrollment remains the default. Either successful action consumes the same
single-use link, including when requests race across replicas. New-user
invitations require a username and first passkey and cannot log in this way.
Existing valid links work without regeneration or a database migration.

The browser POSTs JSON `{"linkToken":"…"}` to `/api/login/link`; the account
comes exclusively from the link. The endpoint rejects username/bootstrap
overrides, expired/used links and new-user invitations. It shares the login
request budget and requires the normal Origin and JSON content-type checks.
Links use `/register?token=…`. The token stays in the address bar until successful
consumption so reloading or opening the page in an external browser retains it.
Older `/register#…` links are upgraded by the bridge. APIs receive the token in
JSON POST bodies; HTMX mode requests omit the token and `HX-Current-URL`.

PostgreSQL locks the same link row as enrollment, rechecks unused state and
expiry, and marks it used. Redis creates a fresh session while the lock is held;
the cookie is sent only after the consumption commits. A failed Redis write
rolls back consumption. A failed/ambiguous database commit sends no cookie and
attempts to remove the undisclosed Redis session using an independent context.
If a commit reply or successful HTTP response is lost after consumption, the
link may already be used; ask for a new link. It is never reused to recover a
session token.

Link-login sessions follow the normal seven-day gateway lifetime, persistence,
SSO and revocation policy. They appear as **One-time link login** in activity;
derived app sessions inherit that label and do not claim a registered device.
These sessions do not prevent removing unused devices. Older **Unknown device**
sessions retain their conservative device-removal protection. Signing out or
revoking the gateway session invalidates its app sessions as usual; returning
afterward requires a passkey or another unused link.

Usernames contain 1–64 ASCII characters: `A–Z`, `a–z`, `0–9`, `_`, `-` and `.`.
Leading and trailing whitespace is trimmed on submission. Matching and uniqueness
are case-insensitive: `Alice`, `alice` and `ALICE` identify the same account.
The chosen capitalization is preserved for display and signed identity headers.
Go validates submissions; PostgreSQL enforces the character rules and a unique
index on `lower(username COLLATE "C")`, without a `citext` extension.
The migration refuses incompatible existing names or case-only duplicates and
rolls back without renaming or merging accounts; resolve conflicts explicitly
before retrying the upgrade.

Login asks for a username and filters the browser's passkey choices to credentials
registered to that account. The ceremony binds the username, account UUID and
credential IDs; a different account's passkey cannot complete it. Named login
also accepts existing non-discoverable credentials and responses without a user
handle; a supplied handle must match the account.

Unknown usernames and accounts without credentials receive plausible dummy
options. Every account's list is padded to the same credential-count/ID-length
profile across the installation, without per-device transport metadata. Dummy
IDs are derived from a random secret persisted in PostgreSQL `app_states`, scoped
to `ORIGIN`, so they stay stable across restarts and replicas without extra
configuration. Do not delete or disclose that secret. This mitigates username
enumeration, but exposing real credential IDs still has privacy limits: known
IDs, authenticator-specific ID formats, changes over time and timing differences
can provide clues. See the [WebAuthn privacy considerations](https://www.w3.org/TR/webauthn-3/#sctn-username-enumeration).

Each valid username submission logs `login.attempted` with the client IP and a
bounded, quoted `claimed_username`, even if the browser prompt is canceled or
the account does not exist. New login ceremonies and their deterministic decoys
use lowercase usernames for both real and dummy accounts. Failed verification
emits `login.rejected` with the ceremony's claimed name (lowercase for new
ceremonies) and a reason, while clients always receive the same 401 message. A claimed username
is unverified input. Cookies, assertions and registration links are never logged.
The one-time `bootstrap.token_created` event is the only credential-bearing log.

New registrations still request `residentKey=required`; pre-FIDO2 security keys
and authenticators without available discoverable storage cannot enroll.
Existing links remain valid until their original expiry; live gateway and app
sessions are preserved. In-progress ceremonies from older login flows must be
restarted. Legacy credentials with unknown discoverability are omitted from
enrollment exclusions so the same authenticator can be upgraded.

Treat links and QR codes like credentials: anyone holding an existing-account
link can register a device or sign in once to that account. Share them privately
and use a separate link per enrollment or sign-in.
The complete link is shown only when generated; create another if you lose it.

## Add a user

As administrator, select **<new> — recipient chooses username** in the Account
list under **Device registration links**. Generate and privately send its link
or QR code. The recipient chooses a unique username using the ASCII rules above,
names their device and creates their first passkey. New accounts are regular users, without
admin permissions. The account, passkey and invitation consumption commit
atomically; canceled or failed enrollment creates no account and leaves the
invitation usable until its expiry. If a name is taken, choose another and retry.

You can still use **Create a user** to pick a username yourself, then select that
account when generating a device link. Existing-account links never allow the
recipient to change the target username. After registering, users can sign in
and onboard their own devices.

For HTTP clients, admin `POST /ui/links` with an explicitly empty `username`
creates a new-user invitation. Omitting `username` targets the caller, as before;
regular users can only issue links for themselves. `POST /api/register/link`
accepts JSON `linkToken` and returns only `newUser` for a valid, unused link.
`POST /api/register/begin` accepts `username` with `linkToken` only for a new-user
invitation. Username availability is checked before the passkey prompt and again
at commit. Opening the registration page or inspecting a link does not consume it.
After successful enrollment the bridge removes the token from the address bar,
even if the separate sign-in step is canceled.

## Manage devices and sessions

The desktop interface places activity beside device enrollment and user creation.
Use the sidebar to jump to devices, sessions, users (administrators only), or
registration links. On small screens the navigation wraps and panels stack.
Devices, sessions and administrator-only users each have a Refresh control.
Refreshing replaces only that panel, preserving edits in other panels and any
generated registration link. Refresh failures appear inside the panel without
removing its controls. Device/session mutations refresh the whole activity group
so related state stays consistent.
The interface follows the browser's light/dark preference without storing a
theme setting. The header uses the same centered width limit as the main layout.
Following an anchor to an account panel briefly highlights its outline, including
repeated activations and panels loaded through HTMX. Ordinary page loads and
unanchored HTMX updates do not highlight a default panel. Reduced-motion users get
a temporary static outline. The workspace fills the available frame with equal
left/right padding. PicoCSS and HTMX are embedded locally; no frontend build is needed.

Every signed-in user can view their own devices and active gateway/application
sessions. Administrators have a user dropdown beside Devices and Active sessions;
each defaults to the signed-in administrator. Select one account or **All users**
independently for each list. Heading counters reflect the displayed records.
Refresh retains the selected account and preserves the other panel's drafts and
app selections. Device/session changes and user creation retain both selections;
a fresh account-page load without filter parameters defaults to the current user.
The Users table lists all accounts in separate **Name**, **UUID**, **Role**, and
**Enabled** columns. Its description reads “The people who can sign in to your
cloud.” UUIDs wrap within their column on small screens.

Filtering runs on the server. Admin activity requests accept `devices_user` and
`sessions_user` as account UUIDs or the literal `all`; omitted values mean the
current administrator. Invalid admin selections return 400 without replacing
the existing panel. Regular users never receive filter controls and supplied
scope parameters cannot expand their own-account visibility. The filter is
view state, not action authority: all mutations still check the current role,
ownership and current-browser/device protection separately. Device names
identify registered passkeys; passkey sessions record the device used to sign
in, and application sessions inherit that association. Link-login sessions are
explicitly labeled without a device association.

The sessions table shows one row per gateway login, with its application sessions
in the **Apps** column. Separate logins using the same passkey remain separate
rows. Apps show their hostname (including its port when present); the tooltip gives
the exact origin and expiry. Multiple sessions for the same origin receive
separate numbered chips so each can be selected independently. The session count
counts gateway logins only.

Use the pencil beside a device's name to rename it at any time, including the
current device. The name becomes a text field with attached × cancel and ✓ save
buttons. Enter saves; Escape or × cancels. Failed requests retain the draft and
show an error inside the Devices panel. Other activity mutations preserve open
rename drafts for devices that remain in the refreshed list. The device's trash
button confirms removal of an unused passkey; devices with live sessions keep
their removal action disabled. Cancel or Escape dismisses the confirmation.

Select app-session checkboxes
and choose **Delete selected apps** to revoke only those app sessions. The gateway
login stays active and may automatically sign the browser back into those apps.
The row's trash button opens a confirmation dialog; **Delete gateway session**
revokes the gateway login and all its application sessions. Cancel or Escape
preserves them. This browser's session and its application sessions are protected;
use **Sign out** to end them. A device can be removed once all its sessions have
ended, preventing future logins with that passkey. Login completion and device
removal lock the credential row so a concurrent login cannot bypass this check.

App selections post to `/ui/sessions/apps/remove` with a hashed `gateway_id` and
one or more hashed `session_id` values. The server validates the full selection's
ownership, parent binding and current-browser protection before deleting the
selected app records together in a single Redis operation. A missing, foreign or
invalid selection deletes nothing. Errors stay in the Sessions panel, retaining
the table and selected checkboxes. Gateway deletion retains `/ui/sessions/remove`
with `kind=Gateway` and a hashed `session_id`; its existing single-app operation
remains available for compatibility. Session references never expose bearer tokens.

Existing passkeys start as **Unnamed device** and can be renamed. Older sessions
show **Unknown device** until the user signs in again. While those sessions are
live, their account's devices remain protected from removal. End the older
sessions from a new sign-in to identify and manage individual devices.

### Disable or re-enable a user

Administrators can turn off another user's **Enabled** switch. **Disable user?**
names the account and warns that every gateway/app session will be revoked and
further login attempts blocked until re-enabled. Cancel or Escape leaves access
unchanged; confirmation saves the change. You cannot disable your own account.

Disabled users cannot use existing gateway or app sessions, complete passkey or
one-time-link login, enroll a device, or receive a new registration link. Their
account, passkeys and unused links are retained. Switching **Enabled** back on
allows a fresh login; it does not restore revoked sessions. Disabled accounts
remain visible in administrator activity filters and the Users table.

`POST /ui/users/access` accepts a `user_id` UUID and exactly one `enabled` value,
`true` or `false`. The route requires a live administrator session and the usual
Origin check. User-row locks coordinate login/enrollment and access changes,
including requests on other replicas. Actor/target locks use UUID order and
recheck the actor's live admin status; concurrent administrators cannot disable
each other and leave no active administrator.

PostgreSQL stores disabled state. Redis cleanup removes gateway sessions first,
then their app sessions and pending grants. If cleanup fails, the user remains
disabled and the UI reports incomplete cleanup. Re-enabling must finish cleanup
before access is restored. An interrupted cleanup can leave unusable child
records until their TTL expires; they cannot authorize access without a live
gateway parent. A request/commit failure asks you to refresh Users and check the
authoritative state before retrying. Existing account and forward-auth requests
always check PostgreSQL, so remaining Redis records cannot bypass disabling.

The initial login response for a disabled username uses the same padded decoy
shape as an unknown account. Authentication errors do not disclose disabled
status; existing-account link actions use the usual unavailable-link response.

## Operational notes

Anonymous requests are limited to **60 per minute per IP**. Login begin and
finish requests share a separate **10 per minute per IP** budget, including
requests from signed-in users. Excess requests receive **429** and a
`Retry-After` header before allocating ceremonies or SSO flows. Live gateway
and origin-bound app sessions bypass the anonymous budget. Counters use bounded
process-local memory (at most 16,384 entries), expire automatically, and reset
on restart; replicas have independent budgets. A distributed attacker can still
consume the global SSO capacity, so these limits do not replace ingress controls.

By default the socket peer is the client IP; supplied IP headers are ignored.
Behind a reverse proxy, set `TRUSTED_PROXIES` (`--trusted-proxies`) to a
comma-separated list of its IP addresses or CIDRs. Only trusted socket peers
may supply `X-Forwarded-For`; the chain is read from right to left, stopping at
the first untrusted hop. For example, a loopback proxy can use
`TRUSTED_PROXIES=127.0.0.1,::1`. Restrict backend access and keep these ranges as
narrow as possible. Otherwise clients share the proxy's rate-limit budget.
The parent Compose/Swarm configurations trust private Docker network ranges
because the gateway backend has no published port. Do not use that broader
setting for a directly exposed gateway.

PostgreSQL stores users, passkeys, and registration links; migrations run at
startup under a PostgreSQL session advisory lock. Bootstrap token initialization
and enrollment share a transaction advisory lock, and only the replica that
commits a new token logs it. Replicas can start together against an empty database.
When upgrading from images without these locks, avoid overlapping initialization
with old replicas; schema changes still need compatibility with running code.
Redis stores gateway and app sessions, passkey ceremonies, pending SSO
flows, and one-time authorization grants. Gateway restarts preserve these records.
Replicas must use the same Redis backend/database and public `ORIGIN` to share
sessions. Keys are namespaced by a hash of `ORIGIN`, and bearer tokens are stored
only as SHA-256 hashes in Redis key names and references. There is currently no UI
for revoking unused registration links.

Configure Redis using `REDIS_URI` (`--redis-uri`), or discover its URI with
`REDIS_URI_FROM` (`--redis-uri-from`). `REDIS_PASSWORD_FILE`
(`--redis-password-file`) supplies a password without putting it in the URI
configuration; trailing line endings are removed. `redis://` and `rediss://`
connections are supported. Redis is required; startup checks connectivity and
does not fall back to process-local sessions. The local Compose Redis service
is internal; publish a loopback port separately when running the Go binary on
the host.

Each replica caches up to **4096 immutable session payloads** for **30 seconds**
(or until Redis expiry, whichever is earlier). Authorization still checks the
Redis key's remaining TTL on every lookup, including cache hits. Caching avoids
re-fetching and decoding payloads; it does not eliminate the Redis round trip.
Logout, eviction, and expiry invalidate authorization across replicas even with
warm caches. Redis failures return a storage error rather than accepting cached
sessions. Callback redemption and login completion use atomic Redis scripts so
only one replica can consume a code or login ceremony.

Redis TTLs are **30 minutes** for ceremonies, **7 days** for gateway sessions,
**10 minutes** for pending SSO flows, and **1 minute** for grants. App sessions
and grants cannot outlive their parent gateway session. Session survival across
Redis restarts depends on the backend's own persistence configuration; losing or
evicting Redis session keys signs users out.

Run the full integration suite with disposable local backends:

```sh
TEST_DATABASE_URL='postgres://user@127.0.0.1:5432/testdb?sslmode=disable' \
TEST_REDIS_URL='redis://127.0.0.1:6379/0' go test -race ./...
```

Redis tests clean up only their random key namespaces. PostgreSQL tests create
and drop random schemas. Without these variables the corresponding integration
tests skip; ordinary unit tests still run.

## Error responses

Browser errors share a centered Razzie Cloud page with the logo, HTTP status,
an explanation, guidance and absolute cloud-home/account links. This covers
authorization and sign-in/callback failures, API validation failures, request
protection, rate limits, unsupported methods and missing/invalid static assets.
Status codes remain unchanged; 429 retains `Retry-After`, and 405 includes `Allow`.

Errors negotiate between HTML and `application/json` using `Accept` quality
values and media-range specificity. HTML is the default and wins equal explicit
preferences. An explicit JSON preference returns the existing `{"error":"…"}`
shape and original message. With no `Accept` preference (absent or `*/*`), a
JSON request `Content-Type` also selects JSON for compatibility. Explicit HTML
preferences take precedence over the request body format. The passkey bridge
explicitly requests JSON. Successful API responses remain JSON.

HTMX requests to `/ui/*` retain inline HTML error fragments in the existing form
target, preserving drafts and the application shell. Direct navigation gets the
complete shared page; an explicit JSON preference takes precedence over HTMX.
Error responses vary on `Accept`, `Content-Type` and `HX-Request` and remain
`no-store`. HEAD errors include the same status/headers without a response body.
Health probes keep their plain-text operational contract.

Error pages use absolute configured `ORIGIN` asset/account URLs and
`LANDING_ORIGIN` home links, including when shown on a protected app hostname.
Their CSP permits only gateway styles/images, disabling scripts, connections,
forms and framing. Inline HTMX errors retain the normal gateway CSP.
Neither rendering nor format negotiation reads backend state or echoes request
URLs, callback codes or credentials. If the error template itself fails, the
last-resort response is a generic plain-text 500 to avoid recursive rendering.

## Protect apps with Caddy

Set `ORIGIN` to the gateway's public URL and `FORWARD_AUTH_ORIGINS` (or
`--forward-auth-origins`) to a comma-separated list of app origins or subdomain
wildcard patterns:

```sh
ORIGIN=https://auth.example.com
RP_ID=auth.example.com
FORWARD_AUTH_ORIGINS=https://app.example.com,https://other.example.net
```

Origins include a scheme and optional port, without a path or query.
An optional leading `*.` matches one or more complete subdomain labels:
`FORWARD_AUTH_ORIGINS=https://*.razzie.cloud` allows `https://files.razzie.cloud`
and `https://nested.files.razzie.cloud`, but excludes `https://razzie.cloud`.
Scheme and port must match exactly; `https://*.razzie.cloud:8443` only allows
that explicit port. Other wildcard positions and wildcard IP addresses are
rejected. Only include domains whose subdomains you trust to use gateway SSO.
HTTPS is required, except for loopback HTTP origins used in local development
(loopback IPs, `localhost`, and names ending in `.localhost`, such as
`http://files.localhost:8082` or the pattern `http://*.localhost:8082`).
An empty allowlist disables forward authentication (503). The gateway's own
origin must not be an exact entry; it is always excluded even when covered by a
wildcard. Callbacks, app sessions and signed identity audiences remain bound to
each concrete app origin; matching subdomains do not share sessions or cookies.

Configure Caddy to expose the gateway and check requests before proxying each app:

```caddyfile
auth.example.com {
    reverse_proxy access-gateway:8080
}

(access_gateway) {
    request_header -X-Auth-Request-User
    request_header -X-Auth-Request-Name
    request_header -X-Auth-Request-Token
    forward_auth access-gateway:8080 {
        uri /forward_auth
        copy_headers X-Auth-Request-User X-Auth-Request-Name X-Auth-Request-Token
    }
}

app.example.com {
    route {
        import access_gateway
        reverse_proxy app:8080
    }
}

other.example.net {
    route {
        import access_gateway
        reverse_proxy other:8080
    }
}
```

For an admin-only app, select `uri /forward_auth/admin` in its `forward_auth`
block. Both endpoints use the same `FORWARD_AUTH_ORIGINS` allowlist and SSO
sessions. The admin endpoint reads the user's current `is_admin` value from
PostgreSQL on every authenticated request: admins receive 204 with the usual
identity headers; regular users receive **403 Administrator access required**
without identity headers or a sign-in redirect. Role changes apply on the next
request, including for existing app sessions. Missing or expired sessions follow
the normal sign-in flow; deleted users receive 401 and dependency failures 503.
The role denial uses the shared [error response layout and negotiation](#error-responses),
with automatic light/dark styling and the reviewed administrator-access message.
`LANDING_ORIGIN` defaults to `https://razzie.cloud`.

Keep `/_auth/callback` behind forward auth. For a whole admin-only app it can use
`/forward_auth/admin`; for mixed regular/admin paths on one hostname, route the
callback through `/forward_auth` and every admin path through
`/forward_auth/admin`. Either endpoint completes the callback with a 303 redirect,
then the original request enforces the selected policy. A regular user can
complete sign-in but cannot pass an admin check. Reserve the callback path for
this exchange and never proxy it directly to the app.

The same `forward_auth` options work as Caddy Docker Proxy labels. The infra
snippet includes the header copying; the stack still needs a gateway service
with its public route and the configuration above before it can be deployed.

`GET /forward_auth` and `GET /forward_auth/admin` read `X-Forwarded-Proto`,
`X-Forwarded-Host`, `X-Forwarded-Uri`, and `X-Forwarded-Method`.
Caddy sets these from the original request. Only trusted reverse proxies should
reach these endpoints;
other proxies must overwrite client-supplied forwarded headers. Protect app
backends from direct access, and use `copy_headers` so Caddy replaces supplied
identity headers with the gateway's response values. Strip incoming
`X-Auth-Request-User`, `X-Auth-Request-Name` and `X-Auth-Request-Token` before forward auth, as the local
and production configurations do.

The sign-in flow works across unrelated app domains:

1. Missing, unknown, or expired app sessions receive a 303 redirect to
   `${ORIGIN}/auth/authorize?flow=...`, with a temporary state cookie set by the
   response on the app's hostname.
2. The gateway reuses its existing `auth` cookie. If absent or expired, it shows
   the normal passkey login page and resumes the flow after sign-in.
3. It redirects to the app's reserved `/_auth/callback` path with a one-time
   code. Caddy runs this request through `/forward_auth` too; no separate
   callback route or app changes are required. Do not exempt this path from
   forward auth. The callback checks the state cookie, app origin, code expiry,
   and gateway session before exchanging the code for a separate app session.
4. The callback sets an app cookie and redirects to the original path and query.
   Subsequent checks return **204** with `X-Auth-Request-User` (the user's UUID)
   and `X-Auth-Request-Name` (username), allowing Caddy to pass the request through.

App cookies are host-only, HttpOnly, SameSite=Lax, and Secure on HTTPS, with
`__Host-razcloud_app` as the HTTPS cookie name (`razcloud_app` on loopback HTTP).
The gateway's `auth` cookie is also Lax to permit top-level cross-site sign-in;
ceremony cookies remain Strict and all POSTs still require the configured Origin.
Gateway and app login cookies persist across browser restarts. Gateway sessions
expire seven days after sign-in; app cookies use the parent gateway session's
remaining lifetime. Activity does not extend that deadline, and Redis enforces
expiry on every authorization check. Existing browser-session cookies become
persistent after the next sign-in and app callback following an upgrade.
The central cookie is never copied to an app, and app tokens cannot sign in to
the gateway or another app origin. Signing out at the gateway invalidates all
app sessions derived from that gateway session. Deleting a user denies their
app requests (401); database failures deny access (503).

Pending flows expire after ten minutes; codes expire after one minute and are
consumed atomically once. Codes are bound to the initiating browser's state cookie
and original app origin. Keep callback query strings out of proxy access logs;
session tokens themselves never appear in URLs. All auth responses use no-store.
Authentication protocol responses, including
JSON, callbacks, redirects and standalone errors, use no-referrer. Rendered UI
pages and fragments use `Referrer-Policy: same-origin` so native forms retain the
browser-generated Origin while cross-origin requests disclose no Referer.
Registration pages use `no-referrer` to keep query tokens out of resource and
navigation referrers. Keep registration and callback query strings out of proxy
access logs; Gateway request logs already omit URLs and queries.
Same-origin requests from other UI pages may include their source URL.
Simultaneous app sign-ins use separate state cookies.

Redirects resume with GET; an unauthenticated POST body is not replayed. API and
background requests should establish the app session through top-level browser
navigation first. App session lifetimes are bounded by the gateway's seven-day
session. Sessions, codes, and flows are shared through Redis, so a handoff may
start on one gateway replica and finish on another.

## Private eligibility checks

Background workers can check whether an account is enabled for an allowed app
origin. With no entries configured, Gateway opens no eligibility listeners.
Set `ELIGIBILITY_APPS` or `--eligibility-apps` to a JSON array, for example

```json
[
  {
    "name": "reports",
    "origin": "https://reports.example.com",
    "subnet": "10.20.0.0/28",
    "token_file": "/run/secrets/reports_eligibility",
    "port": 8081
  }
]
```

Give each app a dedicated private network and a distinct file containing
32 random bytes encoded as hex. Keep the port private and out of public proxy
routes. Each subnet must select exactly one private or loopback address on
Gateway. The port defaults to 8081. Names must match `[a-z][a-z0-9_-]{0,62}`
and be unique. Invalid entries or binding conflicts fail startup.

Send `POST /internal/reports/eligible` on that listener with
`Authorization: Bearer <file contents>` and JSON `{"owner":"<user UUID>"}`.
The route uses the configured name. Gateway checks the configured exact origin
against `FORWARD_AUTH_ORIGINS` and reads the current account state. Only 204
permits work. A 403 denies it. Other responses and transport errors must also
prevent work. The check issues no session or signed identity.

Existing `WATCHTOWER_ORIGIN`, `WATCHTOWER_ELIGIBILITY_SUBNET` and
`WATCHTOWER_ELIGIBILITY_TOKEN_FILE` settings still register the `watchtower`
entry alongside any new apps. Remove all three when moving that entry into
`ELIGIBILITY_APPS` to avoid a duplicate name.

## Publish an image

The `Publish image` workflow builds the tagged commit's Dockerfile for
`linux/amd64` and pushes `ghcr.io/razzie-cloud/access-gateway:<git-tag>` when a
new tag is pushed to this service repository. Set `RELEASE_TAG` to your chosen
release tag, then run from this directory:

```sh
git tag "${RELEASE_TAG:?Set RELEASE_TAG}"
git push origin "$RELEASE_TAG"
```

The tagged commit must include `.github/workflows/publish-image.yml`. Creating
a new tag through GitHub's release UI also triggers the workflow. Tags in the
parent Razzie Cloud repository do not trigger service builds.

The image tag exactly matches the Git tag, including any `v` prefix; no `latest`
alias is added. Use Docker-compatible tags: 1–128 ASCII letters, digits,
underscores, dots, or hyphens, starting with a letter, digit, or underscore.
Incompatible tags fail before publication.

Authentication uses the built-in `GITHUB_TOKEN` with `packages: write`; no custom
registry secret is needed. Organization policy must allow package creation;
existing packages must grant this repository Actions write access. Set package
visibility to public for unauthenticated pulls, or authenticate deployment hosts.

## Health probes

Internal `GET /healthz` reports process liveness; `GET /readyz` reports readiness
of PostgreSQL and Redis.
Both support HEAD and return plain text: 200 on success, 503 when not ready,
and 405 for other methods. Responses use `Cache-Control: no-store` and never
include backend addresses, credentials, or error details.

Readiness checks run immediately in a background worker and repeat ten seconds
after each cycle, with a two-second deadline per dependency. Until the first
successful cycle, after a failed cycle, or once the last result is thirty seconds
old, readiness returns 503. Probes only read cached state; they never query a
backend, provision an instance, or generate request logs. Failed background
checks log dependency failure and recovery transitions without raw backend errors.

Use these endpoints directly on the private backend port. Keep public ingress
and authentication rules in place. Container health checks use `/readyz` on
`SERVICE_PORT` (default 8080).

## Logging

Logs are JSON records written to stderr using Go's `log/slog`. Each record has
`time`, `level`, `msg`, `service`, and a stable `event` name. `LOG_LEVEL` controls
verbosity independently of service configuration: `DEBUG`, `INFO` (default),
`WARN`, or `ERROR`, case-insensitive. Invalid values fail startup.

Operational failures include a generated `request_id` (also returned as
`X-Request-ID`), method, static route template, status, duration in milliseconds,
operation, and a safe `error_kind`. Known database errors include their SQLSTATE;
raw backend error messages and SQL are excluded. Request URLs, query strings,
cookies, bodies, credentials, and panic values are not logged. Panic diagnostics
include code locations only.

Routine requests are quiet at INFO. DEBUG enables request summaries; static
assets and health probes remain quiet. Dependency outages emit one
`dependency.unavailable` WARN and a `dependency.recovered` INFO with outage
duration, rather than repeating a warning every probe cycle. Normal canceled
requests and interrupted client downloads are DEBUG events.

Authentication and administrative changes produce INFO events, including
successful sign-in, user creation, enrollment, registration-link issuance,
logout, and session/device revocation. Login rejections are WARN; device renames
are DEBUG. Account claims are bounded to 64 bytes and JSON-escaped. These logs do
not identify whether a rejected claimed account exists. The existing one-time
bootstrap credential is retained in `bootstrap.token_created` at WARN even with
`LOG_LEVEL=ERROR`, so first-user setup remains possible. Retain access controls
on service logs.

## Signed proxy identity

Successful forward authentication also returns `X-Auth-Request-Token`, a PASETO
`v4.public` assertion signed using go-paseto. Strip this header before forward
auth and include it in Caddy's `copy_headers`. The assertion binds:

| Claim | Meaning |
| --- | --- |
| `iss` | Gateway's configured public `ORIGIN` |
| `aud` | Exact allowed public app origin |
| `sub`, `name` | Canonical UUID and username; must match the two identity headers |
| `method`, `uri` | Original HTTP method and request URI including query string |
| `admin` | The user's current PostgreSQL admin role, on both forward-auth policies |
| `iat`, `nbf`, `exp` | Issue time, not-before time and expiration, at most one minute later |

The authenticated footer is the lowercase hex encoding of the first 16 bytes of
SHA-256 of the raw Ed25519 public key. It selects a key only; never trust claims
or the footer before signature verification. Tokens use no implicit assertion.
They authenticate headers and the request target, not the body, and are replayable
for the same request target within their short lifetime. Keep clocks synchronized.
They supplement the existing live session and current-role checks, which still
run on every forward-auth request. `/forward_auth/admin` additionally denies
non-admin users before issuing an assertion. Ordinary `/forward_auth` includes
the live role so apps can show and enforce administrator-only controls without
requiring an admin policy for the entire app. Do not log or echo assertions to
public clients.

Unauthenticated `GET`/`HEAD /.well-known/paseto-keys` exposes only public material.
GET returns JSON with `issuer`, `expires_at` (five-minute cache deadline), and
`keys`: entries with `kid`, `public_key` (hex Ed25519 public key), `not_before`
and `expires_at` (RFC3339 timestamps). HEAD has no body. Normal anonymous request
limits apply. Errors return 503 rather than incomplete key sets.

Keys live in the gateway's existing origin-scoped Redis/Valkey namespace under
`paseto:<UTC-day-start-unix-seconds>`. Replicas atomically reserve one immutable
secret per daily epoch. Startup and discovery provision the current and next
keys; signing automatically selects the current UTC day's key. The next public
key is published before activation. Each secret expires two minutes after its
signing day ends; the preceding public key remains discoverable during that
overlap. There is no process-local signing-key fallback. Redis failures prevent
signed identity issuance. Preserve Redis AOF/backups as secret material.

Files and Notes enable verification with `ACCESS_GATEWAY_URL` /
`--access-gateway-url`, an exact operator-configured gateway origin. They fetch
this endpoint at startup and refresh on use after the document expires, or for an
unknown key, with serialized requests and a five-second retry cooldown. They
never use expired cached keys after a discovery failure. Signature, issuer,
audience, time, key lifetime, request binding and identity-header equality must
all pass. Notes admin routes additionally require signed `admin=true` and their
existing trusted proxy marker. Missing/malformed assertions return 401.

The configured discovery URL is the trust anchor. Use HTTPS across untrusted
networks; private container-network HTTP may use `http://access-gateway:8080`.
Discovery's issuer is the public gateway origin and is pinned for the process
lifetime after startup. Redirects are rejected, responses are bounded, and cache
lifetimes are capped at five minutes. An empty URL retains the legacy trusted
proxy mode; a configured but unavailable gateway fails startup. Public Files
capabilities and private health probes do not require identity assertions.

Upgrade the gateway before enabling verification in consuming apps. Publish all
updated service images before selecting their tags for Compose/Swarm rollout;
source commits and parent pins alone do not update running containers.

Administrators can rename users (including themselves or disabled accounts) with
the pencil beside their name in Users. `POST /ui/users/rename` takes `user_id`
(UUID) and `username`, using the same trimmed, case-insensitive uniqueness and
1–64 ASCII username rules as account creation. Exact no-ops keep sessions;
changes in capitalization count as renames. UUIDs, roles, access state, passkeys,
app data and unused registration links are preserved. No schema migration is
needed.

A rename revokes the user's Gateway and connected app sessions before committing
the new name, because sessions currently identify users by username. Failed
cleanup aborts the rename; some sessions may already have been revoked. Name
conflicts leave sessions intact. Login and enrollment completion check the current
name under a shared user-row lock, so stale ceremonies must restart. An unused
registration link can be reopened after a rename. Users sign in with the new name
and their existing passkeys; the passkey provider may still display the old name.
Self-renames return the signed-out account view. This requires all Gateway
replicas to run the updated completion checks before renaming users.
