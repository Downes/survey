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
  `questions (id, survey_id, position, type, prompt, options, required, codes, other)`,
  `responses (id, survey_id, submitted, ip_hash)`, `answers (id, response_id, question_id, value, other)`
- `options` is a JSON array of strings, null for text questions.
- `codes` is a JSON array parallel to `options` (one stable, space-free code per
  option), null for text questions. Rows from before codes existed also hold null;
  `_question_dict()` derives their codes from the option text on read.
- `required` and `questions.other` are 0/1. `answers.other` is the text typed for Other,
  "" if Other was chosen without text, null if it wasn't chosen. `init_db()` adds these
  columns and `codes` to older databases on startup.
- `value` on `answers` is JSON: an int index for `single` (null if Other was chosen), a list of int indices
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
- Since clist-kvstore-auth 444bdd3 (2026-12-30), key fetches use the library's
  safe fetcher: https only, public addresses only, no redirects, with size and
  time limits. A JWT whose `iss` isn't a canonical public https origin is
  refused. Service tokens are not accepted yet: the `?token=` CSV export has to
  change first (spec §6.6).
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

## Choice codes and required questions
- Every question returned by the API has `codes` (null for text) and `required`.
  Codes exist for exchange with other formats (FHIR, XLSForm, SurveyJS); stored
  answers are still option indices.
- Codes are automatic from the option text ("Strongly agree" → `strongly_agree`;
  repeats get `_2`, `_3`). Callers may supply `codes`: one entry per option, unique,
  no whitespace, with null or "" meaning "make one for me".
- Automatic codes are never all digits (option "5" → `option_5`): forms published
  before codes existed submit the option index, and a code wins over an index, so
  a numeric automatic code would silently record the wrong option. A caller who
  supplies numeric codes takes on that ambiguity.
- A blank answer to a required question is refused with a 400. Radio and text
  inputs also get the HTML `required` attribute; checkbox groups have no native
  equivalent, so only the server checks them.
- A PUT that sends `questions` without `required`/`codes`/`other` resets them (the
  whole set is replaced), so every client must carry all three fields.

## "Other: please specify"
- `other: true` on a single or multiple question adds an Other choice with a text box
  (ignored on text questions). It isn't in `options`; its code is `_other`, which is
  reserved, so a question with `other` can't use it in `codes`.
- Submit `_other` as the choice and the text in `q{id}_other` (form field or JSON
  answer key). Other without text is accepted. Text alone counts as choosing Other,
  except on a single question where a listed option was picked: the option wins.
- Results add `"other": {"count", "answers"}` to the question; the CSV shows
  `Other: <text>`. The text is respondent-submitted: escape it, never render as HTML.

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
`submit_response()` hashes the submitter's IP (salted with `IP_HASH_SALT`) together with
the survey id, and stores it on `responses.ip_hash`. A partial unique index
(`idx_responses_survey_iphash`, `WHERE ip_hash IS NOT NULL`) rejects a second insert for
the same survey+IP, and the reply says so: 409 `Already answered` (JSON) or an "Already
answered" page. (Until 2026-12-21 this was a silent "Thank you", which hid dropped
responses from people on shared networks.) No cookies, accounts, or client-side state —
a best-effort limit (VPNs/mobile networks can still submit more than once), not a
security boundary.

A per-survey "Require sign-in" (one response per account) option was built and removed
on 2026-12-21: CList would have had to send the respondent's kvstore token to whatever
server a survey link named, which CList's local-consent rule forbids. The live DB still
holds the unused `surveys.require_signin` column (all 0) and an empty `respondents`
table from that brief deployment; nothing reads them. Don't reinstate the feature
without a scoped token that isn't an account credential.

Client IP is read from Caddy's `X-Forwarded-For` (trusted since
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
| GET    | /spec/survey                      | none        | Spec page: survey JSON and API       |
| GET    | /                                 | none        | Dashboard (log in, then manage)      |
| GET    | /admin/settings                   | Bearer, admin | `{schema, values}` — see below      |
| PUT    | /admin/settings                   | Bearer, admin | Partial key→value map               |

### Remote forms: GET /s/{id}.json + POST /s/{id}
Lets a survey be rendered anywhere (e.g. a page posted from CList) and
submitted back here; Caddy already sends `Access-Control-Allow-Origin: *`.
- `GET /s/{id}.json` returns the `_survey_dict` shape without `owner`, or 404
  `{"error":"Not found"}`. Question ids are the field names to submit (`q{id}`).
- `POST /s/{id}` takes form fields `q{id}` (the original form) or a JSON body
  `{"answers": {"q{id}": value}}`: an option code (or its int index) for single, a
  list of those for multiple, a string for text (for Other, see above). It replies in JSON when the body is JSON,
  `?format=json` is set, or `Accept` prefers `application/json`:
  `{"ok":true,"message":...}`, 404 not found, 409 closed, 400 invalid answer
  or unanswered required question
  (`{"ok":false,"error":...,"message":...}`). The HTML reply is unchanged, except
  that a closed survey still returns 200 and an invalid answer now returns a 400
  page (it was a 500).
- All answers are validated before anything is written, and option indices must
  be in range. A duplicate gets 409 `Already answered`.

### GET /service (service description)
Modelled on the Portable Web Spaces `/service` document (pws.mooc.ca/service).
It isn't a general web standard: the `service` link relation comes from RFC 5023,
and the JSON shape is copied from PWS. The document lists specs keyed by URI;
ours is the self-defined `https://survey.mooc.ca/spec/survey`, which leads to a page
describing the survey JSON and API (`templates/spec.html`). The entry's `documentation`
field repeats that address, and the dashboard links to the page at the bottom.
Each spec entry has its version, optional `features`, `formats`, `questionTypes` and endpoint
templates, plus `instance` {name, version}. Every response carries
`Link: <BASE_URL/service>; rel="service"`.
`formats` lists only what this server itself reads or writes (survey JSON, results CSV),
not CList's LimeSurvey/SurveyJS/FHIR/Qualtrics conversions.
**Keep `SERVICE_FEATURES` / `SERVICE_FORMATS` / `SERVICE_INSTANCE` in app.py and
`templates/spec.html` current when endpoints or the survey JSON change.** Clients such as CList are meant to check features there instead of
assuming every survey instance runs the same code.
Caddy doesn't list `Link` in `Access-Control-Expose-Headers`, so cross-origin JS
can't read that header; fetch `/service` directly instead.

### POST /api/surveys body
```json
{
  "title": "...",
  "description": "...",
  "questions": [
    { "type": "single", "prompt": "...", "options": ["a", "b"], "codes": ["x", "y"], "required": true, "other": true },
    { "type": "multiple", "prompt": "...", "options": ["a", "b", "c"] },
    { "type": "text", "prompt": "..." }
  ]
}
```
`codes`, `required` and `other` are optional (see "Choice codes and required questions"
and "Other: please specify").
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
`static/dashboard.html` links CList's `interface.css` (from `CLIST_URL`, filled in
by the `/` route — see "Dashboard auth model")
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
which kvstore instance to log into, persisted in `localStorage` under
`survey_kvstore_url`. The `/` route reads `dashboard.html` and fills in
`<!--KVSTORE_OPTIONS-->` from `ALLOWED_KVSTORE_URLS` (admin setting, else env), in
order, via `auth.allowed_kvstore_urls_ordered()`; the first entry is the default,
and a saved choice no longer listed falls back to it. It also replaces
`__CLIST_URL__` (the stylesheet address). Values are HTML-escaped. The raw
`/static/dashboard.html` still has the markers and isn't meant to be used. Because each kvstore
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
- `IP_HASH_SALT`         — salt for the one-response-per-person IP hash. Optional since
  2026-12-22: if unset, one is created once in `$DATA_DIR/ip_hash_salt` (mode 600) and
  reused (for self-hosted installs with no .env). A value saved in Admin overrides both.
- `ADMIN_USERNAMES`      — Comma-separated kvstore usernames allowed to use `/admin/settings`
- `CLIST_URL`            — this install's CList, source of the dashboard's
  `interface.css` (default: https://clist.mooc.ca)

## Status
Live as of 2026-09-11. Container `survey` running, `survey.mooc.ca` wired into
`/srv/proxy/Caddyfile` with ACME challenge handler + `reverse_proxy survey:8085`,
CORS allowlisted on both `kvstore.mooc.ca` and `kvstore.downes.ca`.
