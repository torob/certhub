#!/usr/bin/env bash
# Full-product e2e regression test. It runs the real certhub-server and
# certhub-cli binaries against PostgreSQL, Pebble (the Let's Encrypt test CA),
# challtestsrv (test DNS), and mocked Cloudflare and ArvanCloud APIs.
# See test/e2e/regression. Requires Docker. Set CERTHUB_KEEP_E2E_ARTIFACTS=1
# to keep the logs in certhub-full-e2e-artifacts/ after a successful run.
#
# Set CERTHUB_E2E_UI=1 to also run the browser test of the web UI
# (test/e2e/ui/ui_regression.mjs). It builds the server with the production
# web assets (make build-server) and needs an installed Playwright:
# CERTHUB_E2E_PLAYWRIGHT_DIR (default $HOME/.tools/playwright/1.61.1/node_modules)
# and PLAYWRIGHT_BROWSERS_PATH (default $HOME/.tools/playwright-browsers).
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

export CODEX_TOOLS="${CODEX_TOOLS:-$HOME/.tools}"
export PATH="$CODEX_TOOLS/go/1.27.4/bin:$CODEX_TOOLS/bin:$PATH"
export GOCACHE="${GOCACHE:-$HOME/.cache/go-build}"
export GOPATH="${GOPATH:-$HOME/go}"
export GOMODCACHE="${GOMODCACHE:-$HOME/go/pkg/mod}"
export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}"

go_bin="${GO_BIN:-$CODEX_TOOLS/go/1.27.4/bin/go}"
if [ ! -x "$go_bin" ]; then
  go_bin="go"
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required for the e2e regression test" >&2
  exit 1
fi

image="${CERTHUB_POSTGRES_IMAGE:-postgres:16.15}"
container="certhub-e2e-postgres-$$"
password="certhub"
bin_dir="$(mktemp -d)"
artifacts_dir="$repo_root/certhub-full-e2e-artifacts"
status=1

cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$bin_dir"
  if [ "$status" -eq 0 ] && [ "${CERTHUB_KEEP_E2E_ARTIFACTS:-}" != "1" ]; then
    rm -rf "$artifacts_dir"
  fi
}
trap cleanup EXIT

echo "Building certhub-server and certhub-cli..."
"$go_bin" build -trimpath -o "$bin_dir/certhub-server" ./cmd/certhub-server
"$go_bin" build -trimpath -o "$bin_dir/certhub-cli" ./cmd/certhub-cli
if [ "${CERTHUB_E2E_UI:-}" = "1" ]; then
  echo "Building certhub-server with the production web assets..."
  make build-server >/dev/null
  cp dist/bin/certhub-server "$bin_dir/certhub-server"
  export CERTHUB_E2E_PLAYWRIGHT_DIR="${CERTHUB_E2E_PLAYWRIGHT_DIR:-$CODEX_TOOLS/playwright/1.61.1/node_modules}"
  export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$CODEX_TOOLS/playwright-browsers}"
  export PATH="$CODEX_TOOLS/node/24.22.2/bin:$PATH"
fi

docker run -d \
  --name "$container" \
  -e POSTGRES_USER=certhub \
  -e POSTGRES_PASSWORD="$password" \
  -e POSTGRES_DB=certhub \
  -p 127.0.0.1::5432 \
  "$image" >/dev/null

port="$(docker inspect -f '{{(index (index .NetworkSettings.Ports "5432/tcp") 0).HostPort}}' "$container")"

for _ in $(seq 1 60); do
  if docker exec "$container" pg_isready -U certhub -d certhub >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
if ! docker exec "$container" pg_isready -U certhub -d certhub >/dev/null 2>&1; then
  echo "PostgreSQL did not become ready" >&2
  exit 1
fi

export CERTHUB_TEST_DATABASE_URL="postgres://certhub:${password}@127.0.0.1:${port}/certhub?sslmode=disable"
export CERTHUB_E2E_REGRESSION=1
export CERTHUB_E2E_BIN_DIR="$bin_dir"
export CERTHUB_E2E_ARTIFACTS_DIR="$artifacts_dir"

if "$go_bin" test ./test/e2e/regression -run '^TestE2ERegression$' -count=1 -v -timeout 30m; then
  status=0
  echo "E2E regression test passed."
else
  echo "E2E regression test failed. Logs: $artifacts_dir" >&2
  exit 1
fi
