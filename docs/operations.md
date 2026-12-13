# Operations

## TLS and the public URL

The gateway speaks plain HTTP on port 8080; terminate TLS in a reverse proxy and set
`DRAWBRIDGE_PUBLIC_URL` to the `https://` address users see. Security keys (FIDO2) and
`Secure` cookies are only enabled when the public URL is HTTPS with a host name. Keep
`/mcp` responses unbuffered in the proxy (they can be Server-Sent Events).

## Backups and the encryption key

Back up two things, separately:

1. **The PostgreSQL database**, e.g. `docker compose exec postgres pg_dump -U drawbridge drawbridge > drawbridge.sql`.
2. **`DRAWBRIDGE_ENCRYPTION_KEY`**. Upstream secrets, users' upstream credentials and
   identity-provider secrets in the database are encrypted with it. Without the key a
   restored database still works for sign-in and access rules, but every encrypted
   secret has to be entered again and every user has to reconnect their accounts.
   Keep the key in your secret manager, not next to the database backup.

To restore, start PostgreSQL, load the dump, and start the gateway with the same key.

## Audit log

Events stay in the `audit_log` table for `DRAWBRIDGE_AUDIT_RETENTION_DAYS` (365) and are
browsable under **Audit log** in the console (`admin:ViewAuditLog`). Once a day older
events are moved to `audit-<first id>-<last id>.jsonl.gz` files in the audit volume, one
JSON object per line. Copy these files to long-term storage; Drawbridge never deletes
them. If the database is unreachable, events that cannot be stored are written to the
gateway's log (`"audit event not stored in the database"`), so collect container logs too.

## Upgrades

Database migrations run automatically when the gateway starts, under a lock, so
replicas can be upgraded one at a time. Use a release tag (`DRAWBRIDGE_VERSION=1.0`) in
production; `edge` follows the main branch.

## Health

- `GET /healthz`: the process is up.
- `GET /readyz`: the database and Valkey are reachable.

The image's health check calls `/drawbridge healthcheck`.

## Recovering root

If root's password or second factors are lost, from the server shell:

```sh
docker compose -f deploy/compose.yml exec -e NEW_PASSWORD drawbridge \
  /drawbridge root reset -password-env NEW_PASSWORD -remove-factors
```

This sets a new password, clears lockouts, signs root out everywhere and (with
`-remove-factors`) makes root register a new second factor. Changes from the shell are
written to the audit log as `cli.*` events.

Other password users reset their password from the sign-in page (**Forgot your
password?**), or an administrator sends them a reset link from **Users**. A reset keeps
their second factors. For a user who lost every second factor, an administrator uses
**Reset second factors** in **Users** after confirming who is asking; the user's next
password sign-in asks for a new one. Only root may do either for someone with
administrative rights. Both sign the user out of browsers and MCP clients and revoke
their personal access tokens, so a client that used a token needs a new one.

## Upstream outages

A server that cannot be reached keeps its last known tool list; calls fail with a short
message after the server's timeout (60 seconds by default). Tool lists are refreshed in
the background, every 5 minutes by default.
