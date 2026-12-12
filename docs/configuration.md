# Configuration

## Environment variables

| Variable | Default | Meaning |
| - | - | - |
| `DRAWBRIDGE_PUBLIC_URL` | (required) | How users and clients reach the gateway; the OAuth issuer and base of every redirect. |
| `DRAWBRIDGE_ENCRYPTION_KEY` | (required) | 32 random bytes in base64. Encrypts secrets in the database. |
| `DRAWBRIDGE_DATABASE_URL` | (required) | PostgreSQL URL. In Compose the password comes from `PGPASSWORD`. |
| `DRAWBRIDGE_CACHE_URL` | (required) | Valkey/Redis URL (`redis://` or `rediss://`), for change notifications between replicas. |
| `DRAWBRIDGE_SMTP_URL` | — | `smtps://` (implicit TLS) or `smtp://` (STARTTLS required unless the host is local). Add `?insecure=true` only for a local test mail catcher. |
| `DRAWBRIDGE_SMTP_FROM` | — | Sender address; required with `SMTP_URL`. |
| `DRAWBRIDGE_UPSTREAMS_FILE` | — | JSON file of read-only upstream servers (below). |
| `DRAWBRIDGE_SKILLS_DIR` | — | Directory of Agent Skills (below). |
| `DRAWBRIDGE_UPSTREAM_REFRESH_INTERVAL` | `5m` | How often tool lists are refetched. |
| `DRAWBRIDGE_AUDIT_RETENTION_DAYS` | `365` | Days audit events stay in the database before they are archived. |
| `DRAWBRIDGE_AUDIT_DIR` | `/var/lib/drawbridge/audit` | Where archives are written (a volume in Compose). |
| `DRAWBRIDGE_PERSONAL_TOKEN_MAX_DAYS` | `90` | Longest lifetime of a personal access token, which administrators issue for clients that connect with a URL and a token instead of OAuth sign-in. `0` turns personal tokens off, including existing ones; lowering it also shortens existing tokens. At most 3650. |
| `DRAWBRIDGE_LISTEN_ADDR` | `:8080` | Listen address. |
| `DRAWBRIDGE_SHUTDOWN_TIMEOUT` | `15s` | Grace period for in-flight requests. |
| `DRAWBRIDGE_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. Logs are JSON on stdout. |
| `HTTPS_PROXY`, `NO_PROXY` | — | Outbound proxy for identity providers, client metadata and upstream servers. |

## Upstream servers file

Servers can be registered in the admin console (stored encrypted in the database) or
listed in a file, which suits configuration management. File servers are read-only in
the console; secrets in the file are given as names of environment variables.

```json
{
  "servers": [
    {
      "name": "wiki",
      "url": "https://wiki.internal.example/mcp",
      "timeout": "60s",
      "headers": { "X-Team": "platform" },
      "secretHeaders": { "Authorization": "WIKI_TOKEN" }
    },
    {
      "name": "ads",
      "url": "https://ads.example.com/mcp",
      "auth": { "type": "oauth_client", "clientId": "drawbridge", "clientSecretEnv": "ADS_SECRET", "scopes": ["read"] }
    },
    {
      "name": "notion",
      "url": "https://mcp.notion.com/mcp",
      "auth": { "type": "oauth_user" }
    },
    {
      "name": "tracker",
      "url": "https://tracker.example.com/mcp",
      "auth": {
        "type": "user_headers",
        "fields": [{ "header": "X-Api-Key", "label": "Personal API key", "secret": true }]
      }
    }
  ]
}
```

- `name`: lowercase letters, digits and `-`, up to 32 characters. Tools are exposed as
  `name__tool`.
- `timeout`: per tool call, default 60s. A server that is down keeps its tools listed;
  calls return an error.
- `auth.type`:
  - omitted: only `headers` and `secretHeaders`, shared by everyone;
  - `oauth_client`: one client-credentials token for everyone;
  - `oauth_user`: each user connects their own account. `clientId`/`clientSecretEnv` are
    optional (without them the gateway registers dynamically); `authorizationServer`
    overrides discovery;
  - `user_headers`: each user enters the listed headers on `/connections`, as a form or
    as JSON.

Mount the file into the container, for example with a `compose.override.yml`:

```yaml
services:
  drawbridge:
    environment:
      DRAWBRIDGE_UPSTREAMS_FILE: /etc/drawbridge/upstreams.json
      WIKI_TOKEN: ${WIKI_TOKEN}
    volumes:
      - ./upstreams.json:/etc/drawbridge/upstreams.json:ro
```

Editing a server's URL, sign-in type, authorization server or client ID in the console
drops its stored secrets and every user's connection to it, so credentials are never
sent to a new destination. Users connect again on their next call.

## Agent Skills

Point `DRAWBRIDGE_SKILLS_DIR` at a directory with one folder per skill:

```
skills/
  code-review/
    SKILL.md            # starts with YAML frontmatter: name (= folder name), description
    references/checklist.md
```

Skills are served with the MCP Skills extension (`skills/list`, `skills/get`, and
`skill://name/path` resources). Changes are picked up within 30 seconds. Invalid skills
are skipped and logged; symbolic links and hidden files are never served. A skill may
have up to 512 files and 16 MiB.

Grant skills like tools: put `mgw:skill/code-review` in a tool set, or allow
`skill:Use` on it in a policy.
