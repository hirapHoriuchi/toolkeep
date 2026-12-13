# Contributing

Thank you for helping. Bug reports, documentation fixes and pull requests are welcome.

## Development environment

Only Docker with Compose is needed; the toolchains run in containers.

```sh
DC="docker compose -f deploy/compose.yml -f deploy/compose.dev.yml --env-file deploy/dev.env"
$DC up -d --build --wait && sh deploy/dev-seed.sh
$DC run --rm test     # go vet, gofmt check and all package tests
$DC run --rm e2e      # end-to-end tests against the running stack
```

The admin console lives in `web/` (React, TypeScript, Vite) and is embedded into the
binary at build time.

## Guidelines

- Keep pull requests focused, with tests for behaviour changes. Small, separate commits
  are easier to review.
- Run `gofmt`; keep the existing style of comments and naming.
- Never commit real credentials, personal data or internal host names. Tests and
  development files use dummy values (`example.com`, `*.test`, `dummy-*`).
- Database changes go in a new numbered migration under `migrations/`.
- After changing dependencies (`go.mod` or `web/package-lock.json`), run
  `sh deploy/third-party-notices.sh` and commit `THIRD_PARTY_NOTICES`; CI checks that it
  is current. The script refuses copyleft licenses, which need discussion first.
- Security-sensitive changes (sign-in, tokens, policies, credentials) deserve a note in
  the pull request on what was considered.

By contributing you agree that your contributions are licensed under the
[Apache-2.0 license](LICENSE).
