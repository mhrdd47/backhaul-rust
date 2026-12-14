#!/usr/bin/env bash
# Backhaul (Rust) one-line installer for Linux servers.
#
#   curl -fsSL https://raw.githubusercontent.com/mhrdd47/backhaul-rust/main/install.sh | bash
#
# It first tries to download a prebuilt binary from GitHub Releases.
# If no release binary is available yet, it downloads the source,
# installs Rust via rustup if cargo is missing, builds with
# `cargo build --release`, and installs the binary.
set -euo pipefail

REPO="mhrdd47/backhaul-rust"
RELEASE_BASE="https://github.com/${REPO}/releases/latest/download"
SOURCE_TARBALL="https://github.com/${REPO}/archive/refs/heads/main.tar.gz"
RAW_BASE="https://raw.githubusercontent.com/${REPO}/main"
CONFIG_FILES="config-server.toml config-client.toml config-server-udpmux.toml config-client-udpmux.toml"

say() { printf '\n==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "this installer supports Linux only"

case "$(uname -m)" in
  x86_64|amd64)  ASSET="backhaul-linux-amd64" ;;
  aarch64|arm64) ASSET="backhaul-linux-arm64" ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac

# Install location: /usr/local/bin when writable (root), else ~/.local/bin.
if [ -w /usr/local/bin ] || [ "$(id -u)" = "0" ]; then
  INSTALL_DIR="/usr/local/bin"
else
  INSTALL_DIR="${HOME}/.local/bin"
fi
mkdir -p "$INSTALL_DIR"
DEST="${INSTALL_DIR}/backhaul"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

download() { # download URL DEST
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    die "curl or wget is required"
  fi
}

install_binary() { # install_binary SRC
  install -m 0755 "$1" "$DEST" 2>/dev/null || {
    cp "$1" "$DEST"
    chmod 0755 "$DEST"
  }
}

# Download example configs into the current directory (never overwrite).
fetch_configs() {
  for f in $CONFIG_FILES; do
    if [ -f "./${f}" ]; then
      say "Keeping existing ./${f}"
    elif download "${RAW_BASE}/${f}" "./${f}" 2>/dev/null; then
      say "Downloaded example config ./${f}"
    else
      warn "could not download ${f}; get it from https://github.com/${REPO}"
    fi
  done
}

# Verify SHA-256 against the release checksums.txt when present.
verify_checksum() { # verify_checksum FILE ASSET_NAME
  if download "${RELEASE_BASE}/checksums.txt" "${TMP}/checksums.txt" 2>/dev/null \
     && [ -s "${TMP}/checksums.txt" ]; then
    expected="$(awk -v a="$2" '$2 == a || $2 == "*" a {print $1}' "${TMP}/checksums.txt" | head -n 1)"
    if [ -z "$expected" ]; then
      warn "checksums.txt has no entry for $2; skipping checksum verification"
      return 0
    fi
    if command -v sha256sum >/dev/null 2>&1; then
      actual="$(sha256sum "$1" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
      actual="$(shasum -a 256 "$1" | awk '{print $1}')"
    else
      warn "no sha256sum/shasum available; skipping checksum verification"
      return 0
    fi
    if [ "$actual" != "$expected" ]; then
      die "checksum mismatch for $2 (expected ${expected}, got ${actual}); aborting"
    fi
    say "Checksum verified (sha256) for $2"
  else
    warn "no checksums.txt in the latest release; skipping checksum verification"
  fi
}

# 1) Try the prebuilt release binary.
say "Trying prebuilt binary: ${RELEASE_BASE}/${ASSET}"
if download "${RELEASE_BASE}/${ASSET}" "${TMP}/backhaul" 2>/dev/null \
   && [ -s "${TMP}/backhaul" ]; then
  verify_checksum "${TMP}/backhaul" "${ASSET}"
  install_binary "${TMP}/backhaul"
  say "Installed prebuilt binary to ${DEST}"
  fetch_configs
else
  warn "no prebuilt release binary for ${ASSET}; building from source"

  # 2) Fall back to building from source.
  say "Downloading source: ${SOURCE_TARBALL}"
  download "$SOURCE_TARBALL" "${TMP}/source.tar.gz"
  tar -xzf "${TMP}/source.tar.gz" -C "$TMP"
  SRC_DIR="$(find "$TMP" -maxdepth 1 -type d -name 'backhaul-rust-*' | head -n 1)"
  [ -n "$SRC_DIR" ] || die "could not find extracted source directory"

  if ! command -v cargo >/dev/null 2>&1; then
    if [ -f "${HOME}/.cargo/env" ]; then
      # shellcheck disable=SC1091
      . "${HOME}/.cargo/env"
    fi
  fi
  if ! command -v cargo >/dev/null 2>&1; then
    say "Installing Rust toolchain via rustup"
    download "https://sh.rustup.rs" "${TMP}/rustup.sh"
    sh "${TMP}/rustup.sh" -y --profile minimal
    # shellcheck disable=SC1091
    . "${HOME}/.cargo/env"
  fi

  say "Building (cargo build --release)"
  (cd "$SRC_DIR" && cargo build --release)
  install_binary "${SRC_DIR}/target/release/backhaul"
  say "Installed built binary to ${DEST}"

  # Keep example configs next to the user for reference.
  for f in $CONFIG_FILES; do
    if [ -f "${SRC_DIR}/${f}" ] && [ ! -f "./${f}" ]; then
      cp "${SRC_DIR}/${f}" "./${f}" || true
    fi
  done
  fetch_configs
fi

# 3) Verify and print next steps.
if "$DEST" -v >/dev/null 2>&1; then
  say "Installed: $("$DEST" -v)"
else
  warn "binary installed to ${DEST} but '-v' check failed"
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) warn "${INSTALL_DIR} is not in your PATH; add it or call ${DEST} directly" ;;
esac

cat <<EOF

Next steps:
  Just run:
       backhaul
  That opens the interactive Finglish menu - create and manage
  tunnels with Q&A prompts (systemd service and firewall are set
  up automatically). Run it on both servers: create the server
  tunnel on the Iran/entry side, copy its backhaul:// link, then
  create the client tunnel on the Kharej/service side and paste
  the link.

  Manual config (optional, example configs were downloaded):
  1. Generate a strong token and paste it into both configs:
       backhaul -gen-token
  2. Server: edit config-server.toml (bind_addr, transport, token, ports), then:
       backhaul -c config-server.toml
     Export a client link (enter your public IP/domain):
       backhaul -c config-server.toml -export-link -public-addr example.com:3080
  3. Client: run directly from the link, no manual config:
       backhaul -link "backhaul://..."
  4. Optional: test which protocol works best (~15s per protocol):
       server: backhaul -c config-server.toml -test-server
       client: backhaul -test -link "backhaul://..."

Docs: https://github.com/${REPO}
EOF
