# Toolkeep

An MCP gateway with IAM-style access control, written in Go. Users add one URL to their
MCP client and sign in once with SSO; the gateway serves each of them only the tools and
Agent Skills their policies allow. This is a security product: it is an authorization
boundary between people and upstream credentials.

It is a Go web service, not a game. Engine-specific guidance (Godot, Unity, Unreal,
frame budgets, object pools) does not apply here.

## Layout

- `cmd/toolkeep/`: the single binary. `serve.go` wires every package together.
- `internal/`
  - `oauthserver`: OAuth 2.1 authorization server for MCP clients; verifies bearer tokens for `/mcp`
  - `mcpproxy`: `/mcp`, one MCP server per identity holding exactly the tools it may use
  - `access`: policy engine (groups × tool sets × Allow/Deny policies, in-memory snapshot)
  - `webauth`: browser sign-in (setup, root password + second factor, OIDC SSO), sessions
  - `connections`: `/connections`, users' own upstream accounts and API keys
  - `tokens`: personal access tokens that administrators issue, for clients that connect with only the MCP URL and a token
  - `upstream`, `servers`: upstream connection pool, server registry (file + admin UI)
  - `admin`, `adminui`: JSON API under `/api/admin/` and the embedded React console
  - `audit`, `skills`, `store` (PostgreSQL), `cache` (Valkey pub/sub), `secret`, `notify`, `ui` (server-rendered pages, en/ja)
- `migrations/`: numbered goose migrations, embedded in the binary.
- `web/`: the admin console (React, TypeScript, Vite), built into `internal/adminui/dist`.
- `test/`: e2e tests, load test, fake OIDC provider and fake upstream servers.
- `docs/`: user documentation. Keep it in step with behaviour changes.

## Build and test

Only Docker with Compose is needed; there is no Go or Node toolchain on the host. On
Windows, run Docker from WSL.

```sh
DC="docker compose -f deploy/compose.yml -f deploy/compose.dev.yml --env-file deploy/dev.env"
$DC run --rm test                       # go vet + go test -race ./... (PostgreSQL, Valkey)
$DC up -d --build --wait && sh deploy/dev-seed.sh
$DC run --rm e2e                        # end-to-end against the running stack
$DC down -v
```

For a single package, run Go in the test service:
`$DC run --rm test go test -race ./internal/store/`. Run `gofmt -l .` there before
committing. Tests that need a database or cache skip themselves when
`TOOLKEEP_TEST_DATABASE_URL` / `TOOLKEEP_TEST_CACHE_URL` are unset; `testdb.New`
gives each test its own migrated database.

## Conventions

- Commits follow Conventional Commits with a scope: `feat(store): ...`,
  `fix(auth): ...`, `docs: ...`. Keep commits small and focused.
- Comments explain why, in full sentences; match the existing style.
- Never commit real credentials, personal data or internal host names. Use
  `example.com`, `*.test` and `dummy-*` values.
- Schema changes go in a new numbered migration; never edit an applied one.
- After changing `go.mod` or `web/package-lock.json`, run `sh deploy/third-party-notices.sh`
  and commit `THIRD_PARTY_NOTICES`; it refuses copyleft licenses.
- Every user-visible string in `internal/ui/messages.go` and `web/src/i18n.ts` exists in
  both English and Japanese.
- Tokens and secrets: store only `secret.Hash` of random tokens, seal credentials with
  `secret.Box` and additional data that binds them to their row, and compare in constant
  time.
- Security-relevant actions (sign-in, grants, connections, admin changes) are recorded
  with `audit.Recorder`; never record tool arguments or secrets.
- Server-side configuration comes from `TOOLKEEP_*` environment variables
  (`internal/config`); document new ones in `docs/configuration.md` and
  `deploy/.env.example`.
- Security-sensitive pull requests (sign-in, tokens, policies, credentials) say in the
  description what was considered.
