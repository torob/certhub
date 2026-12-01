#!/usr/bin/env bash
# Upgrade test: a database with real data from the released server is
# upgraded to the server of this tree, checked, and rolled back to the
# release. See test/e2e/regression/upgrade_test.go. Requires Docker.
#
# The release binaries come from the published images. The defaults are the
# images that production pins (iac-stack and torob-ops pin the same digests
# through the ghcr.torob.ir mirror):
#   CERTHUB_UPGRADE_SERVER_IMAGE  server of the release to upgrade from
#   CERTHUB_UPGRADE_CLI_IMAGE     certhub-cli of that release
#   CERTHUB_UPGRADE_OLD_CLI_IMAGES more certhub-cli images still in use,
#                                 space separated
# Set CERTHUB_E2E_PROD_SERVER_CONFIG to the production server.yaml to also
# load it with the config loader of this tree.
# Set CERTHUB_KEEP_E2E_ARTIFACTS=1 to keep the logs after a successful run.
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
  echo "docker is required for the upgrade test" >&2
  exit 1
fi

server_image="${CERTHUB_UPGRADE_SERVER_IMAGE:-ghcr.io/torob/certhub-server:v0.12.0@sha256:b92235b110a076217137d1a2ef48ea08e4ea97365a712587e740bb5bfd0254b6}"
cli_image="${CERTHUB_UPGRADE_CLI_IMAGE:-ghcr.io/torob/certhub-cli:0.12.0@sha256:076e7190925b82d4d0668597589b9f73feba2bad82500ef79f3d1ea8943b2612}"
old_cli_images="${CERTHUB_UPGRADE_OLD_CLI_IMAGES:-ghcr.io/torob/certhub-cli:0.11.1}"

image="${CERTHUB_POSTGRES_IMAGE:-postgres:16.15}"
container="certhub-e2e-upgrade-postgres-$$"
password="certhub"
work_dir="$(mktemp -d)"
artifacts_dir="$repo_root/certhub-full-e2e-artifacts"
status=1

cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$work_dir"
  if [ "$status" -eq 0 ] && [ "${CERTHUB_KEEP_E2E_ARTIFACTS:-}" != "1" ]; then
    rm -rf "$artifacts_dir"
  fi
}
trap cleanup EXIT

# extract_binary IMAGE PATH_IN_IMAGE DEST copies one binary out of an image.
extract_binary() {
  docker pull -q "$1" >/dev/null
  local id
  id="$(docker create "$1")"
  docker cp "$id:$2" "$3" >/dev/null
  docker rm "$id" >/dev/null
}

echo "Building certhub-server and certhub-cli of this tree..."
mkdir -p "$work_dir/new" "$work_dir/release"
"$go_bin" build -trimpath -o "$work_dir/new/certhub-server" ./cmd/certhub-server
"$go_bin" build -trimpath -o "$work_dir/new/certhub-cli" ./cmd/certhub-cli

echo "Extracting the release binaries from $server_image and $cli_image..."
extract_binary "$server_image" /usr/local/bin/certhub-server "$work_dir/release/certhub-server"
extract_binary "$cli_image" /usr/local/bin/certhub-cli "$work_dir/release/certhub-cli"
old_clis=""
for old in $old_cli_images; do
  name="$(basename "${old%%@*}" | tr ':' '-')"
  extract_binary "$old" /usr/local/bin/certhub-cli "$work_dir/$name"
  old_clis="$old_clis $name=$work_dir/$name"
done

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
export CERTHUB_E2E_UPGRADE=1
export CERTHUB_E2E_BIN_DIR="$work_dir/new"
export CERTHUB_E2E_OLD_BIN_DIR="$work_dir/release"
export CERTHUB_E2E_OLD_CLIS="$old_clis"
export CERTHUB_E2E_ARTIFACTS_DIR="$artifacts_dir"

if "$go_bin" test ./test/e2e/regression -run '^(TestE2EUpgradeFromRelease|TestProductionServerConfigLoads)$' -count=1 -v -timeout 40m; then
  status=0
  echo "E2E upgrade test passed."
else
  echo "E2E upgrade test failed. Logs: $artifacts_dir" >&2
  exit 1
fi
