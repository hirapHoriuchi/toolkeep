#!/bin/sh
# Seeds the running development stack with dummy data: the root account, a test user
# (user@example.com) and the fake identity provider. Safe to run more than once.
set -eu
cd "$(dirname "$0")/.."
set -a
. deploy/dev.env
set +a
DC="docker compose -f deploy/compose.yml -f deploy/compose.dev.yml --env-file deploy/dev.env"

$DC exec -T -e DEV_ROOT_PASSWORD drawbridge /drawbridge root create -email root@example.com -password-env DEV_ROOT_PASSWORD 2>/dev/null \
  || echo "root already exists"
$DC exec -T drawbridge /drawbridge users add user@example.com "Test User" 2>/dev/null \
  || echo "user@example.com already exists"
if ! $DC exec -T drawbridge /drawbridge providers list | grep -q "Test IdP"; then
  $DC exec -T -e FAKE_OIDC_CLIENT_SECRET drawbridge /drawbridge providers add \
    -kind oidc -name "Test IdP" -issuer http://fakeoidc:9100 -allow-http-issuer \
    -client-id "$FAKE_OIDC_CLIENT_ID" -client-secret-env FAKE_OIDC_CLIENT_SECRET
fi
