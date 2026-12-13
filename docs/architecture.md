# Architecture

Drawbridge is a single Go binary. PostgreSQL holds all state; Valkey only carries change
notifications between replicas, so it can be restarted at any time.

```
            ┌───────────────────────────── drawbridge ─────────────────────────────┐
 browser ──▶│ webauth      setup, password + second factor, SSO (OIDC), invites    │
            │ oauthserver  OAuth 2.1 authorization server for MCP clients          │
 MCP     ──▶│ mcpproxy     /mcp: one MCP server per user, holding only their tools │──▶ upstream
 client     │ access       policy engine (in-memory snapshot)                      │    MCP servers
            │ upstream     connection pool, tool lists, per-user credentials       │
            │ connections  /connections: users' own upstream accounts and keys     │
            │ tokens       personal access tokens, issued by administrators        │
            │ admin        /api/admin + the React console at /admin/               │
            │ skills       Agent Skills over the MCP Skills extension              │
            │ audit        batched audit log, archives, change digests             │
            └───────────┬──────────────────────────────────────┬───────────────────┘
                        ▼                                      ▼
                  PostgreSQL 18                          Valkey 9 (pub/sub)
```

## Connecting a client

1. The client calls `/mcp` without a token and gets `401` with a pointer to the
   protected-resource metadata (RFC 9728).
2. It reads the authorization-server metadata (RFC 8414) and registers itself, by
   dynamic registration (RFC 7591) or a client ID metadata document.
3. It opens the browser at `/oauth/authorize` with PKCE (S256, required) and the
   resource indicator (RFC 8707). The user signs in (SSO, or password and second
   factor) and consents once.
4. The client receives an opaque access token (1 hour) and a rotating refresh token.
   Tokens are stored only as hashes; a reused refresh token revokes its whole family.
5. Every MCP request is verified against the database, so disabling a user or revoking
   a token takes effect on the next request.

Clients that cannot do OAuth send a personal access token instead (`dbp_` followed by 256
random bits), which an administrator issued for the user (or for themselves) in the
admin console. The client never signs in: it is configured with the MCP URL and the
token. The prefix routes it to its own table; like OAuth tokens it is stored only as a
hash, checked on every request, bound to an active non-root user and always expires.
Its last use is recorded at most every five minutes.

## Serving tools

The gateway keeps one MCP server per signed-in user. Each holds exactly the tools that
user may call: shared tools from the common catalog plus that user's own tool lists from
per-user servers. When policies, servers or tool lists change, the affected servers are
updated and the SDK sends `notifications/tools/list_changed`. Every call is checked again
when it arrives and forwarded with the right credential:

| Server sign-in | Credential sent upstream |
| - | - |
| none / fixed headers | The configured headers. |
| OAuth client credentials | A shared token, refreshed automatically. |
| per-user OAuth | The user's own token, refreshed under a row lock; a rejected token is removed and the user is asked to connect again. |
| per-user headers | The values the user entered. |

Per-user credentials are encrypted with AES-GCM, bound to the user and server. A
server's generation advances when its destination changes; credentials from before the
change are deleted and cannot be saved afterwards. OAuth traffic never follows
redirects, and per-user tool lists are only ever shown to their owner.

## Access decisions

Policies, groups, tool sets and attachments are compiled into an in-memory snapshot.
A change bumps a version in the database and is announced over Valkey; every replica
reloads (and also polls every 30 seconds). Decisions are wildcard matches in linear
time: default deny, any Deny wins.

## Sign-in

- **SSO**: OpenID Connect with Google, Microsoft Entra ID or any provider. Accounts are
  bound to the provider's immutable issuer and subject; Entra guests are refused.
- **Password**: root, and users an administrator invited, sign in with a password
  (Argon2id) plus a required second factor (e-mail code, TOTP or security key), with
  separate lockouts for passwords and codes. Root also gets an e-mail notice on every
  sign-in.
- **Invitations and resets**: nobody signs up. An administrator registers a user and
  sends an invitation; its one-time link (72 hours) lets the user choose a password,
  after which they must register a second factor. A user with a password can ask for a
  reset link (1 hour) from the sign-in page; the answer is the same for every address,
  and the link never replaces the second factor. Choosing a new password, or an
  administrator resetting the second factors, signs the user out of browsers and MCP
  clients and revokes their personal access tokens. Links go only to the user's mailbox and
  are never shown to administrators. Root's password is reset from the shell only.
- Browser sessions are server-side, rotated on sign-in, and cross-origin requests are
  refused.

## Audit log

Events are queued and written in batches. While the database is unavailable they are
held and retried; anything that cannot be stored is written to the process log in full.
Notable changes are mailed to the root mailbox as a digest. Once a day, events older
than the retention period are written to compressed JSON-lines files and only then
deleted; one replica archives at a time.

## Scaling

The gateway is stateless apart from open MCP sessions, which are held in memory. Run
several replicas behind a load balancer with sticky sessions (by `Mcp-Session-Id`), or a
single replica: in our load test one replica served 1,000 sessions at 1,000 calls per
second, auditing every call, adding 0.7 ms at the median and 1.6 ms at p99, in about
130 MB of memory. Run flat out it handled about 4,800 calls per second.
