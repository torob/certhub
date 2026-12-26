#!/usr/bin/env bash
set -euo pipefail

# Render-only checks for the certhub-server Helm chart. The server listens on
# the port in the embedded server config (http.bind_addr). The container port,
# the probes and the Service target must follow that port, and service.port
# must change only the Service port. A packaged chart must deploy the server
# release that it is packaged for, and the default server config must keep the
# security settings on.

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
chart="${1:-$repo_root/deploy/helm/certhub-server}"
helm_bin="${HELM_BIN:-helm}"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

if ! command -v "$helm_bin" >/dev/null 2>&1; then
  echo "helm is required for server chart checks" >&2
  exit 1
fi

render() {
  local name="$1"
  shift
  "$helm_bin" template test-server "$chart" --namespace certhub "$@" >"$tmp_dir/$name.yaml"
  "$helm_bin" template test-server "$chart" --namespace certhub "$@" \
    --show-only templates/deployment.yaml >"$tmp_dir/$name-deployment.yaml"
  "$helm_bin" template test-server "$chart" --namespace certhub "$@" \
    --show-only templates/service.yaml >"$tmp_dir/$name-service.yaml"
  "$helm_bin" template test-server "$chart" --namespace certhub "$@" \
    --show-only templates/configmap.yaml >"$tmp_dir/$name-configmap.yaml"
}

field() {
  local file="$1"
  local key="$2"
  awk -v key="$key:" '$1 == key { print $2 }' "$file"
}

bind_port() {
  local file="$1"
  local addr
  addr="$(awk '$1 == "bind_addr:" { print $2 }' "$file" | tr -d "\"'")"
  printf '%s\n' "${addr##*:}"
}

# expect_ports CASE SERVICE_PORT LISTEN_PORT
expect_ports() {
  local name="$1"
  local want_service_port="$2"
  local want_listen_port="$3"
  local deployment="$tmp_dir/$name-deployment.yaml"
  local service="$tmp_dir/$name-service.yaml"
  local configmap="$tmp_dir/$name-configmap.yaml"
  local listen_port container_port service_port target_port probe_ports

  listen_port="$(bind_port "$configmap")"
  container_port="$(field "$deployment" containerPort)"
  service_port="$(field "$service" port)"
  target_port="$(field "$service" targetPort)"
  probe_ports="$(awk '$1 == "port:" { print $2 }' "$deployment" | sort -u | tr '\n' ' ')"

  if [ "$listen_port" != "$want_listen_port" ]; then
    echo "$name: server config listens on port '$listen_port', want '$want_listen_port'" >&2
    exit 1
  fi
  if [ "$container_port" != "$listen_port" ]; then
    echo "$name: containerPort '$container_port' does not match server bind_addr port '$listen_port'" >&2
    exit 1
  fi
  if ! grep -E '^ *- name: http$' "$deployment" >/dev/null; then
    echo "$name: container port is not named http" >&2
    exit 1
  fi
  if [ "$probe_ports" != "http " ]; then
    echo "$name: probes must use the named port http, got '$probe_ports'" >&2
    exit 1
  fi
  if [ "$service_port" != "$want_service_port" ]; then
    echo "$name: Service port '$service_port', want '$want_service_port'" >&2
    exit 1
  fi
  if [ "$target_port" != "http" ]; then
    echo "$name: Service targetPort '$target_port', want 'http'" >&2
    exit 1
  fi
}

# expect_image NAME CHART IMAGE [HELM ARG...]
expect_image() {
  local name="$1"
  local image_chart="$2"
  local want="$3"
  shift 3
  local got
  "$helm_bin" template test-server "$image_chart" --namespace certhub "$@" \
    --show-only templates/deployment.yaml >"$tmp_dir/$name.yaml"
  got="$(field "$tmp_dir/$name.yaml" image | tr -d '"')"
  if [ "$got" != "$want" ]; then
    echo "$name: server image '$got', want '$want'" >&2
    exit 1
  fi
}

# notes NAME [HELM ARG...] writes the text that helm install shows.
notes() {
  local name="$1"
  shift
  KUBECONFIG=/dev/null "$helm_bin" install test-server "$chart" --namespace certhub --dry-run=client "$@" |
    sed -n '/^NOTES:$/,$p' >"$tmp_dir/$name.txt"
}

expect_template_failure() {
  local name="$1"
  local message="$2"
  shift 2
  if "$helm_bin" template test-server "$chart" --namespace certhub "$@" \
    >"$tmp_dir/$name.stdout" 2>"$tmp_dir/$name.stderr"; then
    echo "server chart unexpectedly accepted invalid case: $name" >&2
    exit 1
  fi
  if ! grep -F -- "$message" "$tmp_dir/$name.stderr" >/dev/null; then
    echo "server chart invalid case $name failed without expected message: $message" >&2
    cat "$tmp_dir/$name.stderr" >&2
    exit 1
  fi
}

# config_with NAME KEY OLD NEW writes a values file with the chart's default
# config block, changed only in one key.
config_with() {
  local name="$1"
  local key="$2"
  local old="$3"
  local new="$4"
  sed "s|^\\( *\\)$key: $old\$|\\1$key: $new|" "$chart/values.yaml" |
    awk '/^config:/ { on = 1; print; next } on && /^[^ ]/ { exit } on { print }' >"$tmp_dir/config-$name.yaml"
  if ! grep -F "$key: $new" "$tmp_dir/config-$name.yaml" >/dev/null; then
    echo "could not build config override with $key: $new" >&2
    exit 1
  fi
}

# config_with_bind_addr ADDR NAME changes only http.bind_addr.
config_with_bind_addr() {
  config_with "$2" bind_addr '":8080"' "\"$1\""
}

"$helm_bin" lint --strict "$chart" >/dev/null

render default
expect_ports default 8080 8080

for setting in "require_https: true" "2fa_required: true"; do
  if ! grep -E "^ +$setting\$" "$tmp_dir/default-configmap.yaml" >/dev/null; then
    echo "default server config does not have $setting" >&2
    exit 1
  fi
done

repository="$(field "$chart/values.yaml" repository)"
app_version="$(field "$chart/Chart.yaml" appVersion | tr -d '"')"
expect_image default-image "$chart" "$repository:$app_version"
expect_image tag-override "$chart" "$repository:1.2.3" --set image.tag=1.2.3
"$helm_bin" package "$chart" --version 9.8.7 --app-version 9.8.7 --destination "$tmp_dir" >/dev/null
expect_image packaged-image "$tmp_dir/certhub-server-9.8.7.tgz" "$repository:9.8.7"

render service-port-80 --set service.port=80
expect_ports service-port-80 80 8080

config_with_bind_addr ":9090" listen-9090
render listen-9090 --values "$tmp_dir/config-listen-9090.yaml"
expect_ports listen-9090 8080 9090

config_with_bind_addr "0.0.0.0:9443" listen-host
render listen-host --values "$tmp_dir/config-listen-host.yaml" --set service.port=443
expect_ports listen-host 443 9443

config_with_bind_addr ":http" named-port
expect_template_failure named-port "http.bind_addr" --values "$tmp_dir/config-named-port.yaml"

config_with_bind_addr ":0" zero-port
expect_template_failure zero-port "http.bind_addr" --values "$tmp_dir/config-zero-port.yaml"

# The notes warn about a config that refuses all requests or that accepts
# plain HTTP.
notes default-notes
if ! grep -F "WARNING: http.trusted_proxy_cidrs is empty. The server refuses" "$tmp_dir/default-notes.txt" >/dev/null; then
  echo "notes do not warn about an empty http.trusted_proxy_cidrs" >&2
  exit 1
fi
config_with trusted-proxy trusted_proxy_cidrs '\[\]' '["10.42.0.0/16"]'
notes trusted-proxy-notes --values "$tmp_dir/config-trusted-proxy.yaml"
if ! grep -F "http.trusted_proxy_cidrs" "$tmp_dir/trusted-proxy-notes.txt" >/dev/null ||
  grep -F "WARNING: http." "$tmp_dir/trusted-proxy-notes.txt" >/dev/null; then
  echo "notes are wrong for a config with trusted proxies" >&2
  exit 1
fi
config_with plain-http require_https true false
notes plain-http-notes --values "$tmp_dir/config-plain-http.yaml"
if ! grep -F "WARNING: http.require_https is false" "$tmp_dir/plain-http-notes.txt" >/dev/null; then
  echo "notes do not warn about http.require_https: false" >&2
  exit 1
fi

echo "Server Helm chart checks passed."
