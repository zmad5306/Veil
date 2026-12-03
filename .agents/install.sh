#!/usr/bin/env bash
set -euo pipefail

# Idempotent, non-interactive environment setup for Veil
# (Rust + Tauri zero-knowledge cross-platform document management system)

# 1. Ensure non-interactive bash shells execute ~/.bashrc PATH exports
if [ -f "$HOME/.bashrc" ]; then
  sed -i '/case \$- in/,/esac/d' "$HOME/.bashrc" 2>/dev/null || true
fi

persist_path_export() {
  local dir="$1"
  if [ -d "$dir" ]; then
    local line="export PATH=\"${dir}:\$PATH\""
    if [ -f "$HOME/.bashrc" ]; then
      grep -qxF "$line" "$HOME/.bashrc" || echo "$line" >> "$HOME/.bashrc"
    fi
    case ":$PATH:" in
      *":$dir:"*) ;;
      *) export PATH="${dir}:$PATH" ;;
    esac
  fi
}

persist_path_export "/opt/cargo/bin"
persist_path_export "$HOME/.cargo/bin"
persist_path_export "/opt/nvm/current/bin"

# 2. Verify required pre-installed base toolchains
missing_core=()
for cmd in rustc cargo valgrind pkg-config node npm; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    missing_core+=("$cmd")
  fi
done

if [ "${#missing_core[@]}" -gt 0 ]; then
  echo "ERROR: Required base tools are missing from PATH: ${missing_core[*]}" >&2
  exit 1
fi

# 3. Install Linux system packages for Tauri v2, crypto/DB, and Linux sandboxing
APT_PKGS=(
  build-essential
  pkg-config
  libssl-dev
  libsqlite3-dev
  valgrind
  xvfb
  libwebkit2gtk-4.1-dev
  libxdo-dev
  libayatana-appindicator3-dev
  librsvg2-dev
  patchelf
  libseccomp-dev
)

if command -v dpkg-query >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  missing_apt=()
  for pkg in "${APT_PKGS[@]}"; do
    if ! dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -qx "install ok installed"; then
      missing_apt+=("$pkg")
    fi
  done

  if [ "${#missing_apt[@]}" -gt 0 ]; then
    apt_host="$(grep -RhoE 'https?://[^/[:space:]]+' /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null \
      | sed 's|https\?://||' | grep -E 'ubuntu\.com|debian\.org' | head -n 1 || true)"
    apt_host="${apt_host:-archive.ubuntu.com}"

    if getent hosts "$apt_host" >/dev/null 2>&1; then
      echo "Installing missing system packages: ${missing_apt[*]}"
      sudo DEBIAN_FRONTEND=noninteractive apt-get update \
        -o Acquire::Retries=1 -o Acquire::http::Timeout=10 || true
      sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        "${missing_apt[@]}"
    else
      echo "WARN: Outbound network access to ${apt_host} is unavailable; skipping apt install of: ${missing_apt[*]}"
      echo "      Allowlist ${apt_host} (or enable network access) and re-run 'bash .agents/install.sh' to install them."
    fi
  fi
fi

# 4. Install @tauri-apps/cli when npm registry is reachable
if ! command -v tauri >/dev/null 2>&1; then
  if getent hosts registry.npmjs.org >/dev/null 2>&1; then
    echo "Installing @tauri-apps/cli..."
    npm install -g --no-fund --no-audit @tauri-apps/cli
  else
    echo "WARN: registry.npmjs.org is unreachable; skipping @tauri-apps/cli install."
  fi
fi

# 5. Pre-fetch project dependencies once manifests exist in the repository
if [ -f "Cargo.toml" ]; then
  if getent hosts index.crates.io >/dev/null 2>&1; then
    cargo fetch
  else
    echo "WARN: index.crates.io is unreachable; skipping 'cargo fetch'."
  fi
fi

if [ -f "package.json" ]; then
  if getent hosts registry.npmjs.org >/dev/null 2>&1; then
    if [ -f "pnpm-lock.yaml" ] && command -v pnpm >/dev/null 2>&1; then
      pnpm install --frozen-lockfile
    elif [ -f "package-lock.json" ]; then
      npm ci --no-fund --no-audit
    else
      npm install --no-fund --no-audit
    fi
  else
    echo "WARN: registry.npmjs.org is unreachable; skipping Node dependency install."
  fi
fi

# 6. Print verified environment summary
echo "=== Veil Environment Summary ==="
echo "rustc:     $(rustc --version)"
echo "cargo:     $(cargo --version)"
echo "valgrind:  $(valgrind --version)"
echo "node:      $(node --version)"
echo "pnpm:      $(pnpm --version 2>/dev/null || echo 'not installed')"
echo "tauri-cli: $(tauri --version 2>/dev/null || echo 'pending (offline)')"
for lib in openssl sqlite3 webkit2gtk-4.1 libseccomp; do
  printf "pkg %-14s %s\n" "${lib}:" "$(pkg-config --modversion "$lib" 2>/dev/null || echo 'pending (offline)')"
done
