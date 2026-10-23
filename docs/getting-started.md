# Getting started

This guide takes a new installation from nothing to users calling tools.

## 1. Run the stack

Drawbridge runs as three containers: the gateway, PostgreSQL 18 and Valkey 9.

```sh
cp deploy/.env.example deploy/.env
```

Set at least:

| Variable | Value |
| - | - |
| `DRAWBRIDGE_PUBLIC_URL` | How users reach the gateway, e.g. `https://mcp.example.com`. It is also the OAuth issuer. |
| `DRAWBRIDGE_ENCRYPTION_KEY` | `openssl rand -base64 32`. **Back it up** (see [Operations](operations.md)). |
| `POSTGRES_PASSWORD` | A long random value. |
| `DRAWBRIDGE_SMTP_URL`, `DRAWBRIDGE_SMTP_FROM` | Mail for root's e-mail codes, security notices and change digests. |

```sh
docker compose -f deploy/compose.yml up -d
```

Put a TLS-terminating reverse proxy in front of port 8080 (security keys and
secure cookies need HTTPS).

## 2. Create the root account

Root is a break-glass account: it signs in with a password and a second factor, can do
everything in the admin console, and **cannot use MCP**. Give it a shared mailbox such as
a mailing list, so it does not depend on one person.

```sh
docker compose -f deploy/compose.yml logs drawbridge | grep "setup required"
```

Open `/setup`, enter the token from the log, and choose the e-mail address and password.
You are then asked to register a second factor: an e-mail code, an authenticator app
(TOTP) or a security key (FIDO2). You can add or change factors later on `/account`.

For automated installs, `drawbridge root create -email ADDRESS -password-env VAR` does
the same from the shell.

## 3. Add single sign-on

In the admin console (`/admin/`), open **Single sign-on** and add a provider:

- **Microsoft** (Entra ID): the tenant ID, plus the client ID and secret of an app
  registration. Guests and other external accounts of the tenant are refused.
- **Google**: the client ID and secret of an OAuth client.
- **Generic OIDC**: the issuer URL.

Register the redirect URI the console shows (`https://<gateway>/login/sso/callback`)
with the provider. Only root can add providers or change whom they trust.

## 4. Invite users

Drawbridge is invite-only: a person can sign in only if their e-mail address was added.
Add users in **Users**, or from the shell:

```sh
docker compose -f deploy/compose.yml exec drawbridge /drawbridge users add ann@example.com "Ann"
```

On first sign-in the provider account is bound to the user for good (by the provider's
immutable subject, not the e-mail). `drawbridge users unlink` resets that, e.g. after the
account was recreated at the provider.

## 5. Register upstream MCP servers

In **Servers**, add each remote MCP server (Streamable HTTP) with a short name, such as
`notion`. Its tools appear to users as `notion__<tool>`. Choose how the gateway signs in:

| Sign-in | Use for |
| - | - |
| None / fixed headers | Internal servers; secret headers are stored encrypted. |
| OAuth client credentials | One service account shared by everyone. |
| Per-user OAuth | Each user connects their own account (e.g. Notion). Without a client ID the gateway registers itself dynamically. |
| Per-user headers | Each user enters a personal API key. |

Servers can also come from a read-only JSON file; see [Configuration](configuration.md).

## 6. Grant access

Everything is denied until a policy allows it. The usual pattern:

1. **Tool sets** group tools, e.g. `wiki-read` = `wiki/get_*`, `wiki/search`.
2. **Groups** group people, e.g. `marketing`.
3. The **Access matrix** ticks a tool set for a group.

For anything finer, write **Policies** directly; see [Access control](access-control.md).
Changes take effect immediately, also for clients already connected.

## 7. Connect clients

Each user opens `https://<gateway>/connections`, which shows their personal setup:

```sh
# Claude Code
claude mcp add --transport http drawbridge https://<gateway>/mcp
```

```json
// Claude Desktop (through mcp-remote)
{ "mcpServers": { "drawbridge": { "command": "npx", "args": ["-y", "mcp-remote", "https://<gateway>/mcp"] } } }
```

The client opens the browser once for single sign-on and consent. For per-user servers,
the first tool the user sees is `<server>__drawbridge_connect`; calling it returns the
link to connect their account. `/connections` also lists their connections and lets
them disconnect.
