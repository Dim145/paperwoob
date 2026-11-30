# HTTP API

paperwoob has a small API to start synchronisations from other tools (spec
5.9). Typical use: an n8n or Home Assistant automation notices the e-mail
"your invoice is available" and asks paperwoob to fetch it at once.

## Tokens

Create a token on the **Security** page (your password is asked again). It
is shown once: copy it into the tool that will call the API. paperwoob only
keeps its SHA-256 fingerprint; the list shows its prefix (`pwb_1a2b3c4d`),
when it was created and last used, and lets you revoke it.

A token has the `sync` scope: it can start synchronisations and read their
state, nothing else. Send it in the `Authorization` header:

```
Authorization: Bearer pwb_1a2b3c4d_…
```

Requests come from scripts or servers, not from a browser: a request sent by
a web page (`Sec-Fetch-Site: cross-site` or `same-site`) is refused, and the
API ignores the interface's session cookie.

## Endpoints

### `POST /api/v1/accounts/{id}/sync`

Synchronises one account (its id is in the address of its page,
`/accounts/{id}`). Answers at once, before the run starts:

```json
HTTP/1.1 202 Accepted
{"run_id": 42, "status": "queued"}
```

### `POST /api/v1/sync`

Synchronises every account a schedule would start: enabled, not waiting for
you (login required, credentials refused, configuration to review…), not
asking for a secret at each connection, not already running. Answers with
the id of a global run grouping them:

```json
HTTP/1.1 202 Accepted
{"run_id": 43, "status": "running", "accounts": 3}
```

### `GET /api/v1/runs/{id}`

The state of a run. It contains no personal data: ids, statuses, dates and
counters.

```json
{
  "id": 42,
  "account_id": 7,
  "parent_id": null,
  "trigger": "api",
  "mode": "normal",
  "status": "succeeded",
  "created_at": "2026-12-01T08:00:02+00:00",
  "started_at": "2026-12-01T08:00:02+00:00",
  "finished_at": "2026-12-01T08:01:15+00:00",
  "counters": {"subscriptions": 1, "discovered": 2, "known": 1, "skipped": 0, "unavailable": 0,
               "uploaded": 1, "imported": 1, "duplicates": 0, "pending": 0, "failed": 0}
}
```

`status` is one of `queued`, `running`, `waiting_interaction` (the website
asked a question: answer it in the interface), `succeeded`, `partial` (some
documents failed), `failed` or `cancelled`. A global run adds the list of its
account runs:

```json
"runs": [{"id": 44, "account_id": 7, "status": "succeeded"}, {"id": 45, "account_id": 9, "status": "failed"}]
```

## Errors

Errors are JSON objects with an `error` field:

| Status | `error` | Meaning |
|---|---|---|
| 401 | `unauthorized` | Missing, unknown, revoked or malformed token (always the same answer). |
| 403 | `forbidden` | Request sent by a web page. |
| 404 | `not_found` | Unknown account or run. |
| 409 | `account_disabled`, `secrets_required`, `already_running` | The account cannot be synchronised now. |
| 429 | `rate_limited` | Too many requests; wait for the `Retry-After` header (seconds). |
| 503 | `paperless_not_configured`, `paperless_suspended` | Paperless is not configured, or refused its token. |
| 503 | `unavailable` | The service is starting or stopping. |

## Limits

- A token can read the state of any run (they carry no personal data), not
  only of the runs it started.
- Refused tokens are counted per client address: after five, the address
  is blocked for 1 s, then 2 s, 4 s… up to 15 minutes.
- Each token may start 10 synchronisations and read 120 times per minute.
- Every synchronisation started is recorded in the audit log with the
  token's prefix; reads are recorded once per token and per hour.

## Examples

```bash
TOKEN=pwb_…   # from a secret store, not typed on the command line
run=$(curl -fsS -X POST -H "Authorization: Bearer $TOKEN" \
  https://paperwoob.home.lan/api/v1/accounts/7/sync | jq .run_id)
curl -fsS -H "Authorization: Bearer $TOKEN" https://paperwoob.home.lan/api/v1/runs/$run
```

In n8n, use an *HTTP Request* node with the method `POST`, the address of
the account, and a *Header Auth* credential named `Authorization` whose value
is `Bearer pwb_…`.
