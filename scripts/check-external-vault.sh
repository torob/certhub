#!/usr/bin/env bash
# Runs the Certhub Vault PKI client against a real Vault dev server
# (test/integration/external_vault_test.go). Requires Docker.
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
  echo "docker is required for the external Vault validation" >&2
  exit 1
fi

image="${CERTHUB_VAULT_IMAGE:-hashicorp/vault:2.2.2}"
container="certhub-external-vault-$$"
token="certhub-external-vault-root"

cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker run -d \
  --name "$container" \
  --cap-add IPC_LOCK \
  -e VAULT_DEV_ROOT_TOKEN_ID="$token" \
  -e VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200 \
  -p 127.0.0.1::8200 \
  "$image" >/dev/null

port="$(docker inspect -f '{{(index (index .NetworkSettings.Ports "8200/tcp") 0).HostPort}}' "$container")"

export CERTHUB_EXTERNAL_VAULT=1
export CERTHUB_EXTERNAL_VAULT_ADDR="http://127.0.0.1:${port}"
export CERTHUB_EXTERNAL_VAULT_TOKEN="$token"

"$go_bin" test ./test/integration -run '^TestExternalVaultPKISignVerifyAndRevoke$' -count=1 -v

echo "External Vault PKI validation passed."
