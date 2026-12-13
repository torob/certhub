#!/usr/bin/env bash
set -euo pipefail

version="${HELM_VERSION:-4.3.3}"
tools_dir="${CODEX_TOOLS:-$HOME/.tools}"
install_dir="$tools_dir/helm/$version"
helm_bin="$install_dir/linux-amd64/helm"
case "$version" in
  4.3.3)
    expected_sha256="6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656"
    ;;
  *)
    echo "unsupported Helm version for checksum-pinned install: $version" >&2
    exit 1
    ;;
esac

if [ ! -x "$helm_bin" ]; then
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT
  mkdir -p "$install_dir"
  curl -fsSL "https://get.helm.sh/helm-v${version}-linux-amd64.tar.gz" -o "$tmp_dir/helm.tar.gz"
  printf '%s  %s\n' "$expected_sha256" "$tmp_dir/helm.tar.gz" | sha256sum -c >/dev/null
  tar -xzf "$tmp_dir/helm.tar.gz" -C "$install_dir"
fi

"$helm_bin" version --short
