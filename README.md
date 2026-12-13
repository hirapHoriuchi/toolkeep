# Toolkeep

An MCP gateway with IAM-style access control. People add **one URL** to their MCP
client, sign in **once** with your company's single sign-on (or a password and a second
factor), and see only the MCP servers, tools and Agent Skills they are allowed to use. Engineers manage everything
else: upstream servers, groups, tool sets and policies.

```
Claude Code / Claude Desktop / any MCP client
        │  one URL, one OAuth sign-in (your SSO, or password + second factor)
        ▼
   ┌───────────────────────────── Toolkeep ─────────────────────────────┐
   │ OAuth 2.1 server · per-user tool lists · policies · audit log      │
   └──────┬───────────────────────┬────────────────────────┬────────────┘
          ▼                       ▼                        ▼
   shared server            per-user OAuth server     per-user API key server
   (fixed headers or        (each user connects       (each user enters
    client credentials)      their own account)        their own key)
```

## Why

- **One connection.** Users never copy API keys or tokens. The gateway is an OAuth
  authorization server that MCP clients discover on their own; sign-in goes through
  Google, Microsoft Entra ID or any OpenID Connect provider, or, for organisations
  without one, an invited password with a required second factor. Where OAuth sign-in
  is not an option, an administrator issues the user a personal access token: the client
  then needs only the gateway's URL and the token, which always expires and can be revoked.
- **Fine-grained, explainable access.** Groups (who) × tool sets (what) × policies
  (Allow / Deny, Deny wins) decide every tool and skill. A matrix view grants tool sets
  to groups with one click; reverse lookups answer "what can Ann use?" and "who can call
  this tool?". Permission changes reach connected clients immediately through
  `notifications/tools/list_changed`.
- **Per-user upstream credentials.** For servers such as Notion that need each person's
  own account, users connect once when they first need it (the tool answers with a
  link) and can disconnect themselves. Personal API keys work the same way.
- **Users never see the admin console.** Only people with administrative policies do.
- **Audit log.** Sign-ins, tool calls (never their arguments), connections and every
  administrative change, kept in the database for a year and then archived to files.
- **Agent Skills** over the MCP Skills extension, granted by the same policies.
- **Built for hundreds of concurrent sessions.** At 1,000 sessions and 1,000 calls
  per second, with every call audited, the gateway adds 0.7 ms at the median and
  1.6 ms at p99 in our load test.

## Quick start

You need Docker with Compose. Images are published for `linux/amd64` and `linux/arm64`.

```sh
cp deploy/.env.example deploy/.env
# set TOOLKEEP_PUBLIC_URL, TOOLKEEP_ENCRYPTION_KEY (openssl rand -base64 32),
# POSTGRES_PASSWORD and the SMTP settings
docker compose -f deploy/compose.yml up -d
docker compose -f deploy/compose.yml logs toolkeep | grep "setup required"
```

Open `https://<your gateway>/setup`, enter the one-time token from the log, and create
the root account. Then follow [Getting started](docs/getting-started.md) to add single
sign-on, users, upstream servers and access rules.

Users connect with:

```sh
claude mcp add --transport http toolkeep https://<your gateway>/mcp
```

Claude Desktop connects through [mcp-remote](https://www.npmjs.com/package/mcp-remote);
the gateway's `/connections` page shows the exact configuration.

## Documentation

- [Getting started](docs/getting-started.md): first run, SSO, users, servers, access, clients
- [Configuration](docs/configuration.md): environment variables, the upstream servers file, skills
- [Access control](docs/access-control.md): groups, tool sets, policies, administrators
- [Architecture](docs/architecture.md): how requests, sign-in and credentials flow
- [Operations](docs/operations.md): TLS, backups and the encryption key, audit archives, upgrades, recovery
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Development

Everything builds and runs in containers; nothing but Docker is needed on the host.

```sh
DC="docker compose -f deploy/compose.yml -f deploy/compose.dev.yml --env-file deploy/dev.env"
$DC up -d --build --wait   # gateway from source, fake upstreams, fake IdP, mail catcher
sh deploy/dev-seed.sh      # dummy root, users, identity provider and access rules
$DC run --rm test          # unit and integration tests (PostgreSQL, Valkey)
$DC run --rm e2e           # end-to-end tests against the running stack
$DC run --rm load          # load test
```

All development credentials are dummies and every test service connects to nothing
outside the stack.

## License

[Apache-2.0](LICENSE). The licenses of the third-party code compiled and bundled into
the binary and image are in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES), which the image
also carries under `/usr/share/doc/toolkeep/`.
