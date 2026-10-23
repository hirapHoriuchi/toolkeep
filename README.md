# Drawbridge

An MCP gateway with IAM-style access control. Users connect one URL from their MCP client, sign in once with your company SSO, and see only the MCP servers, tools and skills they are allowed to use.

> **Status:** early development (milestone M0). Not ready for production.

## Quick start

Requires Docker with Compose. Nothing else needs to be installed on the host.

```sh
cp deploy/.env.example deploy/.env   # then set POSTGRES_PASSWORD
docker compose -f deploy/compose.yml up -d
curl http://localhost:8080/readyz
```

## Development

Everything builds and runs in containers:

```sh
# run the gateway from source
docker compose -f deploy/compose.yml -f deploy/compose.dev.yml --env-file deploy/dev.env up --build

# run the tests (with PostgreSQL and Valkey)
docker compose -f deploy/compose.yml -f deploy/compose.dev.yml --env-file deploy/dev.env run --rm test
```

Images are published for `linux/amd64` and `linux/arm64`.

## Documentation

- [Requirements](docs/requirements/README.md) (Japanese)
- [Implementation plan](docs/plan/implementation-plan.md) (Japanese)

## License

[Apache-2.0](LICENSE)
