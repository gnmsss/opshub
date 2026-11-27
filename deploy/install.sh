#!/usr/bin/env bash
# OpsHub agent installer.
#
# Usage (copy the exact command from the OpsHub web UI → 添加服务器):
#   curl -fsSL https://ops.example.com/install.sh | sudo bash -s -- --server https://ops.example.com --token <TOKEN>
set -euo pipefail

SERVER=""
TOKEN=""
EXPECTED_SHA256=""
BIN=/usr/local/bin/opshub-agent
CONFIG=/etc/opshub/agent.json
UNIT=/etc/systemd/system/opshub-agent.service

while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --token)  TOKEN="$2";  shift 2 ;;
    --sha256) EXPECTED_SHA256="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 1 ;;
  esac
done

info() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[ -n "$SERVER" ] || die "--server is required"
[ "$(id -u)" -eq 0 ] || die "please run as root (use sudo)"
SERVER="${SERVER%/}"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in
  x86_64|amd64)  arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  armv7l|armv6l) arch=arm ;;
  i386|i686)     arch=386 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac
[ "$os" = "linux" ] || die "unsupported OS: $os (only linux is supported)"

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -qO "$2" "$1"; }
else
  die "curl or wget is required"
fi

compute_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  else
    die "sha256sum or shasum is required to verify opshub-agent integrity"
  fi
}

ARTIFACT="opshub-agent-$os-$arch"
info "Downloading $ARTIFACT from $SERVER"
tmp="$(mktemp)"
tmp_sha="$(mktemp)"
trap 'rm -f "$tmp" "$tmp_sha"' EXIT
fetch "$SERVER/download/$ARTIFACT" "$tmp" || die "download failed"

if [ -z "$EXPECTED_SHA256" ]; then
  info "Downloading SHA-256 checksum for $ARTIFACT"
  fetch "$SERVER/download/$ARTIFACT.sha256" "$tmp_sha" || die "checksum download failed"
  EXPECTED_SHA256="$(awk '{print tolower($1); exit}' "$tmp_sha")"
else
  EXPECTED_SHA256="$(printf '%s' "$EXPECTED_SHA256" | tr '[:upper:]' '[:lower:]')"
fi

case "$EXPECTED_SHA256" in
  *[!0-9a-f]*|"") die "invalid expected SHA-256 checksum format" ;;
esac
[ "${#EXPECTED_SHA256}" -eq 64 ] || die "invalid expected SHA-256 checksum length"

ACTUAL_SHA256="$(compute_sha256 "$tmp")"
if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
  die "SHA-256 checksum mismatch for $ARTIFACT (expected $EXPECTED_SHA256, got $ACTUAL_SHA256)"
fi
info "Verified SHA-256 checksum ($ACTUAL_SHA256)"

install -m 0755 "$tmp" "$BIN"

if [ -f "$CONFIG" ]; then
  info "Agent already registered ($CONFIG exists), skipping registration"
else
  [ -n "$TOKEN" ] || die "--token is required for first-time registration"
  info "Registering with $SERVER"
  "$BIN" register --server "$SERVER" --token "$TOKEN" --config "$CONFIG"
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  info "Installing systemd service"
  cat > "$UNIT" <<EOF
[Unit]
Description=OpsHub Agent
After=network-online.target
Wants=network-online.target

[Service]
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=$BIN run --config $CONFIG
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable opshub-agent >/dev/null 2>&1
  systemctl restart opshub-agent
  info "Done. The server should appear online in OpsHub within a few seconds."
  info "Logs: journalctl -u opshub-agent -f"
else
  info "systemd not found. Start the agent manually:"
  echo "  nohup $BIN run --config $CONFIG >/var/log/opshub-agent.log 2>&1 &"
fi
