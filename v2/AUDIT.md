# Authentication audit trail

GLAuth records every LDAP bind attempt in a durable JSON Lines audit log. Each
record contains the event time, source IP and port, requested account/bind DN,
backend, success flag, LDAP result code, and a stable failure category. The log
never contains the supplied password or raw backend error text.

## Configuration

```toml
[audit]
  enabled = true
  path = "/var/lib/glauth/auth-audit.jsonl"
  maxrecords = 100000
  queuesize = 10000

[api]
  enabled = true
  listen = "127.0.0.1:5555"
  secretToken = "change-me-to-a-long-random-token"
```

If `[audit]` is omitted, the server uses `glauth-auth-audit.jsonl` in the
process working directory, keeps 100,000 records, and uses a queue of 10,000
events. Set `enabled = false` to disable auditing.

The authentication goroutine only performs a bounded in-memory enqueue. A
single background worker appends JSONL records and performs retention
compaction, so disk latency and oldest-record cleanup do not run on the LDAP
bind path. The queue provides backpressure if the disk is unavailable.

## Query from the command line

```sh
glauth audit-query \
  --file /var/lib/glauth/auth-audit.jsonl \
  --account alice \
  --start 2026-12-10 \
  --end 2026-12-11 \
  --format table

glauth audit-query \
  --file /var/lib/glauth/auth-audit.jsonl \
  --reason invalid_password \
  --success false \
  --order asc \
  --format json
```

Time values accept RFC3339 timestamps or `YYYY-MM-DD`. A date-only `--end`
includes the whole day.

## Query over HTTP

Enable `[api]` and configure `secretToken`. The endpoint is:

```text
GET /api/audit/events?account=alice&start=2026-12-10T00:00:00%2B08:00&end=2026-12-11T00:00:00%2B08:00
```

Authenticate with either:

```sh
curl -H "Authorization: Bearer $AUDIT_TOKEN" \
  'http://127.0.0.1:5555/api/audit/events?account=alice'
```

or:

```sh
curl -H "X-Audit-Token: $AUDIT_TOKEN" \
  'http://127.0.0.1:5555/api/audit/events?reason=account_disabled'
```

Supported filters are `account`, `account_contains`, `source`, `start`,
`end`, `success`, `reason`, `backend`, `limit`, and `order`. Responses default
to newest-first and at most 100 rows; `limit` may be raised to 1000.

## Failure categories

Common categories include `invalid_password`, `invalid_credentials`,
`account_not_found`, `account_disabled`, `invalid_bind_dn`,
`unauthenticated_bind`, `second_factor_failed`, `source_rate_limited`,
`group_membership_mismatch`, `credential_not_configured`,
`credential_verifier_error`, `app_authentication_failed`, `backend_error`, and
`session_error`.

## Retention and recovery

The store keeps the newest `maxrecords` events. Once the ring is full, older
events are evicted and the JSONL file is compacted in batches; graceful
shutdown performs a final compaction and sync. On restart, GLAuth restores the
newest retained events from the JSONL file. Audit files are created with mode
`0600`.
