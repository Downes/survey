# survey (/srv/apps/survey)

## Overview
Flask app for creating and running simple surveys. Any kvstore user can create
a survey; anyone with the link can respond anonymously (no account needed).
Built-in HTML dashboard for creating surveys and viewing results; a plain
server-rendered HTML form is what respondents fill out.

## Container
- Name: `survey`  Port: 8085 (internal only)
- Domain: survey.mooc.ca — not yet wired into Caddy (see BUILDPLAN below)

## Database
- SQLite at `/data/survey.db` (Docker volume `survey_data`)
- Tables: `surveys (id, owner, title, description, is_open, created, updated)`,
  `questions (id, survey_id, position, type, prompt, options)`,
  `responses (id, survey_id, submitted)`, `answers (id, response_id, question_id, value)`
- `options` is a JSON array of strings, null for text questions.
- `value` on `answers` is JSON: an int index for `single`, a list of int indices
  for `multiple`, a string for `text`.
- Initialised automatically on startup via `init_db()` in `db.py`.

## Auth
- Survey management (create/list/update/delete/results/export) requires
  `Authorization: Bearer <token>`.
- Token verification is local JWT/JWKS ("Pattern B") via the shared
  `clist-kvstore-auth` package (`clist_kvstore_auth.sync`), pinned by commit
  SHA in `requirements.txt` (github.com/Downes/clist-kvstore-auth). A JWT's
  `iss` claim names the kvstore instance that signed it; we fetch *that*
  instance's own `/.well-known/jwks.json` and verify the signature — open to
  any issuer, no allowlist (anyone can run their own kvstore and
  interoperate). Opaque (pre-migration) tokens still fall back to the old
  `GET {KVSTORE_URL}/auth/verify` callback, since kvstore holds the hash and
  it can't be verified locally.
- Owner enforcement: `surveys.owner` stores the qualified identity
  (`did:web:<kvstore-host>:users:<username>`), not a bare username — a bare
  username is not a complete identity once any kvstore instance can mint
  one. Ownership checks (`_require_owner`, `list_surveys`) compare via
  `auth.owns()`/`auth.my_owner_values()`, which also accept a legacy
  bare-username match for pre-migration rows, as long as the token's issuer
  is this app's own `KVSTORE_URL`.
- The CSV export endpoint also accepts the token as `?token=` (query param),
  since a plain `<a href>` download link can't set an Authorization header.
- Taking a survey (`GET`/`POST /s/{id}`) requires no auth — anonymous by design.

## Question types (v1)
`single` (radio), `multiple` (checkboxes), `text` (free text). See `QUESTION_TYPES`
in `app.py`.

## HTML in question prompts/options
Question prompts and single/multiple option text may contain a limited,
sanitized set of HTML tags (bold, italic, links, lists, headings, etc.) — the
same allowlist CList's own editing screens use for rich content
(`_rssSanitizeHtml` in `clist.mooc.ca/js/rss.js`), reimplemented server-side
in `sanitize.py` since it has to run before storage (the public `/s/{id}`
form is rendered anonymously — sanitizing only in the browser wouldn't help).
`_replace_questions()` in `app.py` sanitizes on every create/update, so the
DB always holds already-safe HTML; `survey_form.html` renders it with
`|safe`, and the dashboard's results view intentionally uses `innerHTML` for
the same reason. Free-text (`type: "text"`) answers are respondent-submitted
and are **not** sanitized or rendered as HTML anywhere — they stay
plain/escaped text. Survey title/description are also unaffected — still
plain escaped text.
Allowed tags/attributes are hardcoded in `sanitize.py` to match `rss.js`
exactly; if that allowlist changes in CList, update both.

## One response per person
`submit_response()` hashes the submitter's IP (salted with `IP_HASH_SALT` from
`.env`) together with the survey id, and stores it on `responses.ip_hash`. A
partial unique index (`idx_responses_survey_iphash`, `WHERE ip_hash IS NOT
NULL`) rejects a second insert for the same survey+IP; on that IntegrityError
the app silently renders the normal "Thank you" page without recording
anything, so a repeat submitter can't tell they were blocked. No cookies,
accounts, or client-side state involved — this is an unobtrusive, best-effort
limit (shared IPs/VPNs can still submit more than once), not a security
boundary. Client IP is read from Caddy's `X-Forwarded-For` (trusted since
Caddy is the only reverse proxy in front of this app). `db.py`'s `init_db()`
migrates older `responses` rows (adds `ip_hash` if missing) on every startup.

## Endpoints
| Method | Path                              | Auth        | Description                          |
|--------|-----------------------------------|-------------|---------------------------------------|
| POST   | /api/surveys                      | Bearer      | Create survey                        |
| GET    | /api/surveys                      | Bearer      | List my surveys                      |
| GET    | /api/surveys/{id}                 | Bearer      | Get survey definition (owner)        |
| PUT    | /api/surveys/{id}                 | Bearer      | Update title/description/is_open/questions |
| DELETE | /api/surveys/{id}                 | Bearer      | Delete survey (cascades)             |
| GET    | /api/surveys/{id}/results          | Bearer      | Aggregated counts + text answers     |
| GET    | /api/surveys/{id}/export.csv       | Bearer or ?token= | Raw responses as CSV            |
| GET    | /s/{id}                           | none        | Render the survey-taking form        |
| GET    | /s/{id}.json                      | none        | Public survey definition (no owner; includes is_open) |
| POST   | /s/{id}                           | none        | Submit a response (HTML or JSON reply — see below) |
| GET    | /service                          | none        | Service description (capabilities)   |
| GET    | /                                 | none        | Dashboard (log in, then manage)      |
| GET    | /admin/settings                   | Bearer, admin | `{schema, values}` — see below      |
| PUT    | /admin/settings                   | Bearer, admin | Partial key→value map               |

### Remote forms: GET /s/{id}.json + POST /s/{id}
Lets a survey be rendered anywhere (e.g. a page posted from CList) and
submitted back here; Caddy already sends `Access-Control-Allow-Origin: *`.
- `GET /s/{id}.json` returns the `_survey_dict` shape without `owner`, or 404
  `{"error":"Not found"}`. Question ids are the field names to submit (`q{id}`).
- `POST /s/{id}` takes form fields `q{id}` (the original form) or a JSON body
  `{"answers": {"q{id}": value}}`: an int option index for single, a list of indices
  for multiple, a string for text. It replies in JSON when the body is JSON,
  `?format=json` is set, or `Accept` prefers `application/json`:
  `{"ok":true,"message":...}`, 404 not found, 409 closed, 400 invalid answer
  (`{"ok":false,"error":...,"message":...}`). The HTML reply is unchanged, except
  that a closed survey still returns 200 and an invalid answer now returns a 400
  page (it was a 500).
- All answers are validated before anything is written, and option indices must
  be in range. A duplicate from the same IP still returns a silent `ok:true`.

### GET /service (service description)
Modelled on the Portable Web Spaces `/service` document (pws.mooc.ca/service).
It isn't a general web standard: the `service` link relation comes from RFC 5023,
and the JSON shape is copied from PWS. The document lists specs keyed by URI;
ours is the self-defined `https://survey.mooc.ca/spec/survey`, which doesn't resolve.
Each spec entry has its version, optional `features`, `questionTypes` and endpoint
templates, plus `instance` {name, version}. Every response carries
`Link: <BASE_URL/service>; rel="service"`.
**Keep `SERVICE_FEATURES` / `SERVICE_INSTANCE` in app.py current when endpoints
change.** Clients such as CList are meant to check features there instead of
assuming every survey instance runs the same code.
Caddy doesn't list `Link` in `Access-Control-Expose-Headers`, so cross-origin JS
can't read that header; fetch `/service` directly instead.

### POST /api/surveys body
```json
{
  "title": "...",
  "description": "...",
  "questions": [
    { "type": "single", "prompt": "...", "options": ["a", "b"] },
    { "type": "multiple", "prompt": "...", "options": ["a", "b", "c"] },
    { "type": "text", "prompt": "..." }
  ]
}
```
`PUT` accepts any subset of `title`, `description`, `is_open`, `questions`.
Updating `questions` replaces the full set (no partial edits/diffing) and is
**rejected with 409** once the survey has at least one response — editing
questions after that would cascade-delete existing answers (FK ON DELETE
CASCADE from `answers.question_id`). Delete the survey and start a new one instead.

## Admin settings
Generic admin-editable runtime settings — imported from the shared
`clist-server-admin` package (`clist_server_admin.sqlite`), pinned by commit
SHA in `requirements.txt` (github.com/Downes/clist-server-admin). No local
`admin_settings.py` copy anymore. `ADMIN_USERNAMES` (`.env`, comma-separated)
gates `/admin/settings` (Bearer token + username in that set, else 403).
Three fields:
- `ENABLED` (boolean, default `true`) — kill switch. When set to `false`, a
  `before_request` hook returns `503 {"error": "Service temporarily disabled
  by administrator"}` for every route (including the public `/s/{id}` form
  and the dashboard) except `/admin/settings`, so it can always be turned
  back on without SSH/restart.
- `IP_HASH_SALT` (sensitive — masked in `GET` responses as `••••••••` + last 4
  chars). Read fresh per-request by `_response_ip_hash()` in `app.py`.
- `ALLOWED_KVSTORE_URLS` (non-sensitive, comma-separated). Read fresh
  per-request by `_allowed_kvstore_urls()` in `auth.py`.

Either, once saved via `PUT /admin/settings`, lives in the `app_settings` DB
table and overrides the `.env` value immediately — no restart. The `.env`
value stays the fallback until an admin explicitly saves an override.

`SETTINGS_DEFAULTS` (in `app.py`) holds the same `.env`-sourced fallback each
field's point-of-use call (`_response_ip_hash()`, `auth._allowed_kvstore_urls()`)
uses, and is passed to `register_admin_settings_routes(...)` so
`GET /admin/settings` shows the actual effective value instead of a blank
field when no override has been saved yet. `ALLOWED_KVSTORE_URLS_DEFAULT` is
defined once in `auth.py` and imported into `app.py` rather than duplicating
the literal. Each `SettingField` also carries a `help` string, surfaced by
CList's "Help" link/modal in the App Settings panel.

## Dashboard styling
`static/dashboard.html` links CList's `https://clist.mooc.ca/css/interface.css`
directly rather than redefining its design tokens/button styles locally —
every button in the dashboard uses `.btn`/`.btn-small`/`.btn-secondary` from
that file (same classes CList itself uses), so there's one source of truth
for the green accent color, button padding, etc. A small local override
resets `body, html` back to normal document flow (interface.css assumes
CList's fixed-height, flex-centered single-page app shell, which would
otherwise hide/clip survey's normal scrolling page). Anything not covered by
interface.css (page layout, the `.authbox` login-panel box, `.question`/
`.survey-row` cards, results bars) is still local to dashboard.html.

## Dashboard auth model
The dashboard has its own username/password login
form, styled to match CList's `#authModal` (same box layout, "Account server:
<host> Change" line, password show/hide toggle). It computes `auth_hash =
PBKDF2(password, username + "_auth", 100000, SHA-256)` client-side via Web
Crypto (`crypto.subtle`), exactly mirroring CList's `deriveAuthHash()` in
`clist.mooc.ca/js/crypto_utils.js`, and POSTs it directly to the selected
kvstore instance's `/auth/login`. The resulting Bearer token is stored in
`localStorage` scoped to `survey.mooc.ca`. This is a standalone login — it
does **not** share cookies/localStorage with CList or kvstore across
subdomains, and kvstore has no hosted login page of its own to redirect to
(it's a pure JSON API — "no HTML, no sessions"). Because this is a
cross-origin browser request, `survey.mooc.ca` must be (and is) allowlisted in
each kvstore instance's Caddyfile CORS block (`@options_survey`/`@cors_survey`
in both the `kvstore.mooc.ca` and `kvstore.downes.ca` blocks of
`/srv/proxy/Caddyfile`) — any future app doing browser-side kvstore login
needs the same addition.

**Account server switcher.** Like CList, the dashboard lets the user pick
which kvstore instance to log into (`kvstore.mooc.ca` or `kvstore.downes.ca`),
persisted in `localStorage` under `survey_kvstore_url`. Because each kvstore
instance signs tokens with its own key, `clist_kvstore_auth.sync.verify_token()`
reads the JWT's `iss` claim and fetches *that* instance's own JWKS to verify
the signature — open to any issuer, no allowlist, so this works for any
kvstore instance the switcher points at (or a third one added later) without
needing `ALLOWED_KVSTORE_URLS` touched. `ALLOWED_KVSTORE_URLS` now only
controls which issuer(s) are trusted to vouch for an `ADMIN_USERNAMES` admin
via `/admin/settings` — it no longer gates ordinary login/verification.

Planned future integration: "survey" becomes a loadable option in CList's own
edit window, at which point this standalone login may become redundant for
CList users specifically, but should remain for standalone use.

## Rebuild
```bash
cd /srv/apps/survey
docker compose build && docker compose up -d
docker compose logs -f survey
```
Never rebuild without stating the exact command, confirming no data loss,
and receiving explicit user confirmation.

## Environment variables (.env)
- `BASE_URL`             — Public base URL (default: https://survey.mooc.ca)
- `KVSTORE_URL`          — this app's own default kvstore instance — used for the
  opaque-token fallback and as the trusted admin issuer when `ALLOWED_KVSTORE_URLS`
  is unset (default: https://kvstore.mooc.ca)
- `ALLOWED_KVSTORE_URLS` — Comma-separated kvstore instances trusted to vouch for an
  `ADMIN_USERNAMES` admin via `/admin/settings` (default: https://kvstore.mooc.ca,
  https://kvstore.downes.ca) — fallback; overridden by `app_settings.ALLOWED_KVSTORE_URLS`
  once an admin saves one. Does NOT gate ordinary token verification, which is open
  to any issuer.
- `DATA_DIR`             — Path to SQLite DB directory (default: /data)
- `ADMIN_USERNAMES`      — Comma-separated kvstore usernames allowed to use `/admin/settings`

## Status
Live as of 2026-09-11. Container `survey` running, `survey.mooc.ca` wired into
`/srv/proxy/Caddyfile` with ACME challenge handler + `reverse_proxy survey:8085`,
CORS allowlisted on both `kvstore.mooc.ca` and `kvstore.downes.ca`.
