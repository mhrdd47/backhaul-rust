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
# Role-specific sample configs: Iran side gets only server configs,
# Kharej side only client configs. Role from BACKHAUL_ROLE
# (iran/kharej/server/client), else asked on the terminal, else
# sample configs are skipped (the menu creates what it needs).
ROLE=""
case "$(printf '%s' "${BACKHAUL_ROLE:-}" | tr '[:upper:]' '[:lower:]')" in
  iran|server) ROLE="iran" ;;
  kharej|client) ROLE="kharej" ;;
esac
if [ -z "$ROLE" ] && [ -r /dev/tty ] && [ -w /dev/tty ]; then
  printf '\nIs this server Iran or Kharej?\n  1) Iran (server / entry side)\n  2) Kharej (client / service side)\n' > /dev/tty
  printf 'Enter 1 or 2: ' > /dev/tty
  read -r _role_ans < /dev/tty || _role_ans=""
  case "$_role_ans" in
    1|iran|Iran|server) ROLE="iran" ;;
    2|kharej|Kharej|client) ROLE="kharej" ;;
  esac
fi
case "$ROLE" in
  iran)   CONFIG_FILES="config-server.toml config-server-udpmux.toml" ;;
  kharej) CONFIG_FILES="config-client.toml config-client-udpmux.toml" ;;
  *)      CONFIG_FILES="" ;;
esac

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

# Remember the chosen role so the menu shows it as the previous choice.
save_role() {
  [ -n "$ROLE" ] || return 0
  if [ "$(id -u)" = "0" ]; then _role_dir="/etc/backhaul"; else _role_dir="${HOME}/.config/backhaul"; fi
  mkdir -p "$_role_dir" 2>/dev/null || return 0
  chmod 700 "$_role_dir" 2>/dev/null || true
  printf '%s\n' "$ROLE" > "${_role_dir}/role.txt" 2>/dev/null || true
  chmod 600 "${_role_dir}/role.txt" 2>/dev/null || true
}

# Download this role's example configs only (never overwrite, never
# download the other side's config files).
fetch_configs() {
  if [ -z "$CONFIG_FILES" ]; then
    warn "role not chosen; skipping sample configs (run 'backhaul' and pick Iran or Kharej, or re-run with BACKHAUL_ROLE=iran|kharej)"
    return 0
  fi
  say "Role: ${ROLE} - downloading only ${ROLE} sample configs"
  for f in $CONFIG_FILES; do
    if [ -f "./${f}" ]; then
      chmod 600 "./${f}" 2>/dev/null || true
      say "Keeping existing ./${f}"
    elif download "${RAW_BASE}/${f}" "./${f}" 2>/dev/null; then
      chmod 600 "./${f}" 2>/dev/null || true
      say "Downloaded example config ./${f}"
    else
      warn "could not download ${f}; get it from https://github.com/${REPO}"
    fi
  done
}

# Verify SHA-256 against the release checksums.txt. Fail closed:
# a missing/empty checksums.txt, no entry for this asset, no
# SHA-256 tool, or a mismatch aborts the install (die). The
# source-build fallback below is only for "no prebuilt binary at
# all" and is never reached on a checksum failure, because die
# exits the script.
verify_checksum() { # verify_checksum FILE ASSET_NAME
  if ! download "${RELEASE_BASE}/checksums.txt" "${TMP}/checksums.txt" 2>/dev/null \
     || [ ! -s "${TMP}/checksums.txt" ]; then
    die "checksums.txt is missing or empty in the latest release; refusing to install an unverified binary"
  fi
  expected="$(awk -v a="$2" '$2 == a || $2 == "*" a {print $1}' "${TMP}/checksums.txt" | head -n 1)"
  if [ -z "$expected" ]; then
    die "checksums.txt has no entry for $2; refusing to install an unverified binary"
  fi
  case "$expected" in
    *[!0-9a-fA-F]*)
      die "checksums.txt entry for $2 is not a valid SHA-256; refusing to install" ;;
  esac
  if [ "${#expected}" -ne 64 ]; then
    die "checksums.txt entry for $2 is not a valid SHA-256; refusing to install"
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$1" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$1" | awk '{print $1}')"
  else
    die "no sha256sum/shasum available; refusing to install an unverified binary"
  fi
  if [ -z "$actual" ]; then
    die "could not compute SHA-256 of $2; refusing to install"
  fi
  # Case-insensitive compare (checksums.txt is normally lowercase).
  expected_lc="$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')"
  actual_lc="$(printf '%s' "$actual" | tr '[:upper:]' '[:lower:]')"
  if [ "$actual_lc" != "$expected_lc" ]; then
    die "checksum mismatch for $2 (expected ${expected}, got ${actual}); aborting"
  fi
  say "Checksum verified (sha256) for $2"
}

# 1) Try the prebuilt release binary.
say "Trying prebuilt binary: ${RELEASE_BASE}/${ASSET}"
if download "${RELEASE_BASE}/${ASSET}" "${TMP}/backhaul" 2>/dev/null \
   && [ -s "${TMP}/backhaul" ]; then
  verify_checksum "${TMP}/backhaul" "${ASSET}"
  install_binary "${TMP}/backhaul"
  say "Installed prebuilt binary to ${DEST}"
  fetch_configs
  save_role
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
      cp "${SRC_DIR}/${f}" "./${f}" && chmod 600 "./${f}" 2>/dev/null || true
    fi
  done
  fetch_configs
  save_role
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
  It first asks whether this server is Iran or Kharej (showing your
  previous choice; press Enter to keep it), then opens that side's
  menu. Create the server tunnel on the Iran/entry side, copy its
  backhaul:// link, then create the client tunnel on the
  Kharej/service side and paste the link. Systemd service and
  firewall ports are set up automatically. Forwarded ports can be
  entered comma-separated, e.g. 444,443,8080 or 8443=443,53/udp.

  Manual config (optional; only this role's sample configs were
  downloaded):
  1. Generate a strong token and paste it into both configs:
       backhaul -gen-token
  2. Iran/server: edit config-server.toml (bind_addr, transport,
     token, ports), then:
       backhaul -c config-server.toml
     Export a client link (enter your public IP/domain):
       backhaul -c config-server.toml -export-link -public-addr example.com:3080
  3. Kharej/client: run directly from the link, no manual config:
       backhaul -link "backhaul://..."

Docs: https://github.com/${REPO}
EOF
