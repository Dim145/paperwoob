# Paperless-ngx API — verified facts

Checked in the sources of **Paperless-ngx 3.5.1** (latest stable on
2026-11-29) and exercised by `scripts/e2e-paperless.sh` against the real
image. Update this file when the supported version changes.

## Versioning

`Accept: application/json; version=10` (allowed: 9, 10). An older Paperless
answers 406, which paperwoob reports as "Paperless-ngx 3.x is required".
List endpoints are paginated (`count`, `next`, `results`); paperwoob pages with
`page`/`page_size` itself and never follows `next` URLs.

## Upload (EF-40)

`POST /api/documents/post_document/` (multipart, needs `add_document`):
`document`, `title`, `created` (ISO date), `correspondent`, `document_type`,
`storage_path`, repeated `tags`, and `custom_fields` as a JSON object
`{"<id>": value}`. The answer is the task id (JSON string). Unsupported MIME
types are refused with HTTP 400 ("File type … not supported") → EF-43.

Custom field values: monetary `EUR42.50` (or a plain two-decimal number),
date `YYYY-MM-DD`, string ≤ 128 characters.

## Tasks

`GET /api/tasks/?task_id=<id>`: `status` is `pending`, `started`, `success`,
`failure` or `revoked`; `result_data` holds `document_id` on success,
`duplicate_of` when Paperless rejected a duplicate, or `error_message`.
Non-staff users only see their own tasks.

## Duplicates (EF-36)

Paperless rejects duplicates **only when `PAPERLESS_CONSUMER_DELETE_DUPLICATES`
is enabled**; otherwise it logs a warning and creates a second document.
Document checksums are SHA-256, like paperwoob's, so paperwoob looks them up
first (`/api/documents/?checksum__iexact=`) when the token has the optional
`view_document` permission.

## Permissions (ES-31)

`/api/ui_settings/` lists the user's permissions but itself requires
`view_uisettings`. Without it, paperwoob probes each permission without side
effects: reads with `page_size=1`, and deliberately invalid writes (403 =
denied, 400 = allowed). Admin rights are detected with `/api/users/`.
`/api/profile/` is not used: it returns the API token itself.

## Ownership

Documents and objects created through the API belong to the user of the
token. With a dedicated paperwoob user, non-superuser humans do not see the
imported documents unless a Paperless workflow (trigger "Consumption started",
source "API upload") assigns them an owner or view permissions — see
`docs/hardening.md`.

Objects created by paperwoob (correspondents, tags) use
`matching_algorithm = 0` (none), so they never auto-assign themselves to other
documents.
