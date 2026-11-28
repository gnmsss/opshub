#!/usr/bin/env bash
# OpsHub Community Edition (CE) Server Bootstrap Installer.
#
# Recommended usage (after release is published on GitHub):
#   curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash -s -- --domain ops.example.com
#   curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash -s -- --version v2.1.0 --listen :8080
#
# Supported platforms:
#   Linux amd64 / arm64 with systemd (Ubuntu 20.04/22.04/24.04, Debian 11/12, Rocky Linux 8/9).
#   Requires OpenSSL 1.1.1+/3.x (or python3-cryptography) for PureEd25519 verification; no Go toolchain required.
set -euo pipefail

main() {
  umask 077

  # ---------------------------------------------------------------------------
  # Hardcoded Production CE Release Ed25519 Public Key
  # 64-Hex: 70fd48be43c11d3938f30e66ba21abdad0ac72eeeaf76d5e514398255272bba8
  # SHA-256 fingerprint: 56c8ab7a67382b2813f4ade428e2bfbfd9f95fb3f659eb0f59c91d8315c67310
  # ---------------------------------------------------------------------------
  local CE_RELEASE_PUBKEY_HEX="70fd48be43c11d3938f30e66ba21abdad0ac72eeeaf76d5e514398255272bba8"
  local CE_RELEASE_PUBKEY_SHA256="56c8ab7a67382b2813f4ade428e2bfbfd9f95fb3f659eb0f59c91d8315c67310"
  local CE_RELEASE_PUBKEY_PEM
  CE_RELEASE_PUBKEY_PEM="$(cat <<'EOF'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcP1IvkPBHTk48w5muiGr2tCscu7q921eUUOYJVJyu6g=
-----END PUBLIC KEY-----
EOF
)"
  local EXPECTED_EDITION="ce"
  local DEFAULT_RELEASE_BASE="https://github.com/gnmsss/opshub/releases"

  # User-configurable options
  local VERSION="${OPSHUB_VERSION:-}"
  local ALLOW_PRERELEASE=0
  local MIRROR="${OPSHUB_GITHUB_MIRROR:-}"
  local DOMAIN=""
  local LISTEN=""
  local DATA="${OPSHUB_DATA_DIR_DEFAULT:-/var/lib/opshub}"
  local DATA_EXPLICIT=0
  local AUTO_INIT=0

  # System installation paths (standard defaults)
  local BIN="${OPSHUB_BIN:-/usr/local/bin/opshub-server}"
  local UNIT="${OPSHUB_UNIT:-/etc/systemd/system/opshub-server.service}"
  local ENV_DIR="${OPSHUB_ENV_DIR:-/etc/opshub}"
  local ENV_FILE="${OPSHUB_ENV_FILE:-$ENV_DIR/opshub-server.env}"
  local SYSTEMD_CHECK_DIR="${OPSHUB_SYSTEMD_CHECK_DIR:-/run/systemd/system}"

  info() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
  warn() { printf '\033[1;33mwarn:\033[0m %s\n' "$*" >&2; }
  die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

  usage() {
    cat <<'EOF'
OpsHub Community Edition (CE) Server Bootstrap Installer

Usage:
  install.sh [OPTIONS]

Bootstrap options:
  --version <vX.Y.Z>    Install a specific release version (default: latest stable)
  --allow-prerelease    Allow installing pre-release versions (e.g. vX.Y.Z-rc.1)
  --mirror <https://..> HTTPS mirror base replacing https://github.com/
  -h, --help            Show this help message

Server installer options (forwarded to install-server.sh):
  --domain <domain>     Enable automatic HTTPS (ports 80+443) for <domain>
  --listen <addr>       Listen address for HTTP (default: :8080 when neither --domain nor --listen is given)
  --data <dir>          Data directory (default: /var/lib/opshub)
  --auto-init           Unattended initialization (skip Web /setup wizard)

Environment variables:
  OPSHUB_VERSION        Same as --version
  OPSHUB_GITHUB_MIRROR  Same as --mirror
  OPSHUB_TLS_CERT       Optional TLS certificate path forwarded to install-server.sh
  OPSHUB_TLS_KEY        Optional TLS key path forwarded to install-server.sh
EOF
  }

  while [ $# -gt 0 ]; do
    case "$1" in
      --version)
        [ $# -ge 2 ] || die "--version requires a value"
        VERSION="$2"; shift 2 ;;
      --version=*)
        VERSION="${1#*=}"; shift 1 ;;
      --allow-prerelease)
        ALLOW_PRERELEASE=1; shift 1 ;;
      --mirror)
        [ $# -ge 2 ] || die "--mirror requires a value"
        MIRROR="$2"; shift 2 ;;
      --mirror=*)
        MIRROR="${1#*=}"; shift 1 ;;
      --domain)
        [ $# -ge 2 ] || die "--domain requires a value"
        DOMAIN="$2"; shift 2 ;;
      --domain=*)
        DOMAIN="${1#*=}"; shift 1 ;;
      --listen)
        [ $# -ge 2 ] || die "--listen requires a value"
        LISTEN="$2"; shift 2 ;;
      --listen=*)
        LISTEN="${1#*=}"; shift 1 ;;
      --data)
        [ $# -ge 2 ] || die "--data requires a value"
        DATA="$2"; DATA_EXPLICIT=1; shift 2 ;;
      --data=*)
        DATA="${1#*=}"; DATA_EXPLICIT=1; shift 1 ;;
      --auto-init)
        AUTO_INIT=1; shift 1 ;;
      -h|--help)
        usage; exit 0 ;;
      *)
        die "unknown argument: $1 (run with --help for usage)" ;;
    esac
  done

  # ---------------------------------------------------------------------------
  # 1. Input validation & Platform pre-flight
  # ---------------------------------------------------------------------------
  validate_https_url() {
    local url="$1" label="$2"
    case "$url" in
      https://*) ;;
      *) die "$label must use https:// (got: $url)" ;;
    esac
    case "$url" in
      *$'\n'*|*$'\r'*|*' '*|*$'\t'*)
        die "$label contains illegal whitespace or control characters" ;;
    esac
    if printf '%s' "$url" | LC_ALL=C grep -q '[[:space:][:cntrl:]]'; then
      die "$label contains illegal whitespace or control characters"
    fi
  }

  validate_ce_version() {
    local ver="$1" label="$2"
    case "$ver" in
      ""|*$'\n'*|*$'\r'*|*' '*|*$'\t'*)
        die "$label must be a single-line semver tag without whitespace or control characters" ;;
    esac
    if printf '%s' "$ver" | LC_ALL=C grep -q '[[:space:][:cntrl:]]'; then
      die "$label must be a single-line semver tag without whitespace or control characters"
    fi
    local re='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$'
    if ! LC_ALL=C bash -c '[[ "$1" =~ $2 ]]' _ "$ver" "$re"; then
      die "$label must be a valid semver tag such as v2.1.0 (got: $ver)"
    fi
    if [ "$ALLOW_PRERELEASE" -ne 1 ]; then
      case "$ver" in
        *-*)
          die "$label '$ver' is a pre-release version; pass --allow-prerelease explicitly for testing/debugging"
          ;;
      esac
    fi
  }

  if [ -n "$VERSION" ]; then
    validate_ce_version "$VERSION" "--version"
  fi
  if [ -n "$MIRROR" ]; then
    validate_https_url "$MIRROR" "--mirror"
  fi

  local OS_RAW OS ARCH_RAW ARCH
  OS_RAW="$(uname -s)"
  OS="$(printf '%s' "$OS_RAW" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
  if [ "$OS" != "linux" ]; then
    die "unsupported operating system: $OS_RAW. OpsHub Server only supports Linux (amd64/arm64) with systemd (Ubuntu 20.04/22.04/24.04, Debian 11/12, Rocky Linux 8/9)."
  fi

  ARCH_RAW="$(uname -m)"
  case "$ARCH_RAW" in
    x86_64|amd64)  ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *)
      die "unsupported CPU architecture: $ARCH_RAW. OpsHub Server only supports Linux amd64 and arm64."
      ;;
  esac

  check_systemd() {
    command -v systemctl >/dev/null 2>&1 || return 1
    if [ -d "$SYSTEMD_CHECK_DIR" ]; then
      return 0
    fi
    local pid1_comm
    pid1_comm="$(ps -p 1 -o comm= 2>/dev/null | LC_ALL=C tr -d '[:space:]' || true)"
    [ "$pid1_comm" = "systemd" ] && return 0
    return 1
  }

  if ! check_systemd; then
    die "systemd is required to install and manage opshub-server (supported: Ubuntu 20.04/22.04/24.04, Debian 11/12, Rocky Linux 8/9)."
  fi

  local DOWNLOADER=""
  if command -v curl >/dev/null 2>&1; then
    DOWNLOADER="curl"
  elif command -v wget >/dev/null 2>&1; then
    DOWNLOADER="wget"
  else
    die "curl or wget is required to download release artifacts"
  fi

  command -v tar >/dev/null 2>&1 || die "tar is required"
  command -v awk >/dev/null 2>&1 || die "awk is required"
  command -v mktemp >/dev/null 2>&1 || die "mktemp is required"
  if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    die "sha256sum or shasum is required to verify artifact integrity"
  fi

  # ---------------------------------------------------------------------------
  # 2. Secure temporary workspace with guaranteed trap cleanup (canonical path)
  # ---------------------------------------------------------------------------
  # NOTE: Must NOT be `local` so EXIT trap sees it after main() returns.
  _OPSHUB_TMP_DIR=""
  cleanup() {
    if [ -n "${_OPSHUB_TMP_DIR:-}" ] && [ -d "$_OPSHUB_TMP_DIR" ]; then
      rm -rf "$_OPSHUB_TMP_DIR"
    fi
  }
  trap cleanup EXIT INT TERM HUP

  _OPSHUB_TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/opshub-ce-install.XXXXXX")"
  chmod 0700 "$_OPSHUB_TMP_DIR"
  _OPSHUB_TMP_DIR="$(cd "$_OPSHUB_TMP_DIR" && pwd -P)"
  local TMP_DIR="$_OPSHUB_TMP_DIR"

  # ---------------------------------------------------------------------------
  # 3. PureEd25519 capability probe & signature helpers (no go/xxd/jq required)
  # ---------------------------------------------------------------------------
  hex_to_bin() {
    local hex="$1" out="$2" oct
    oct="$(printf '%s' "$hex" | LC_ALL=C awk '{
      s = tolower($0)
      for (i = 1; i <= length(s); i += 2) {
        h1 = index("0123456789abcdef", substr(s, i, 1)) - 1
        h2 = index("0123456789abcdef", substr(s, i + 1, 1)) - 1
        if (h1 < 0 || h2 < 0) exit 1
        printf "\\%03o", h1 * 16 + h2
      }
    }')" || return 1
    # Every byte is encoded solely as \NNN octal escapes (zero % characters).
    # shellcheck disable=SC2059
    printf "$oct" > "$out"
  }

  base64_decode_to_file() {
    local b64="$1" out="$2"
    if printf '%s' "$b64" | base64 -d > "$out" 2>/dev/null; then
      return 0
    fi
    if printf '%s' "$b64" | base64 -D > "$out" 2>/dev/null; then
      return 0
    fi
    return 1
  }

  file_size_bytes() {
    wc -c < "$1" | LC_ALL=C tr -d '[:space:]'
  }

  compute_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "$1" | LC_ALL=C awk '{print tolower($1)}'
    else
      shasum -a 256 "$1" | LC_ALL=C awk '{print tolower($1)}'
    fi
  }

  decode_ed25519_sig() {
    local sig_in="$1" raw_out="$2"
    local raw_len
    raw_len="$(file_size_bytes "$sig_in")"
    if [ "$raw_len" -eq 64 ]; then
      cp "$sig_in" "$raw_out"
    else
      local cleaned
      cleaned="$(LC_ALL=C tr -d ' \t\r\n' < "$sig_in")"
      [ -n "$cleaned" ] || return 1
      if [ "${#cleaned}" -eq 128 ] && printf '%s' "$cleaned" | LC_ALL=C grep -Eq '^[0-9a-fA-F]{128}$'; then
        hex_to_bin "$cleaned" "$raw_out" || return 1
      else
        # Normalize URL-safe Base64 and optional missing padding.
        local norm rem
        norm="$(printf '%s' "$cleaned" | LC_ALL=C tr -- '-_' '+/')"
        rem=$(( ${#norm} % 4 ))
        if [ "$rem" -eq 2 ]; then
          norm="${norm}=="
        elif [ "$rem" -eq 3 ]; then
          norm="${norm}="
        elif [ "$rem" -eq 1 ]; then
          return 1
        fi
        printf '%s' "$norm" | LC_ALL=C grep -Eq '^[A-Za-z0-9+/]+={0,2}$' || return 1
        base64_decode_to_file "$norm" "$raw_out" || return 1
      fi
    fi

    local decoded_len
    decoded_len="$(file_size_bytes "$raw_out")"
    [ "$decoded_len" -eq 64 ] || return 1
    return 0
  }

  local VERIFIER_KIND=""
  local VERIFIER_BIN=""

  probe_ed25519_verifier() {
    # RFC 8032 Section 7.1 Test Vector 2 (1-byte msg 0x72 = "r"):
    # Proves real PureEd25519 -rawin verification (both positive accept & negative reject)
    # without guessing version strings (safely rejects LibreSSL / legacy OpenSSL 1.0).
    local tv_pub="$TMP_DIR/probe_tv2.pub.pem"
    local tv_sig="$TMP_DIR/probe_tv2.sig"
    local tv_ok="$TMP_DIR/probe_tv2.ok"
    local tv_bad="$TMP_DIR/probe_tv2.bad"

    cat > "$tv_pub" <<'EOF'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAPUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=
-----END PUBLIC KEY-----
EOF
    hex_to_bin "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00" "$tv_sig"
    printf 'r' > "$tv_ok"
    printf 's' > "$tv_bad"

    if command -v openssl >/dev/null 2>&1; then
      local ossl
      ossl="$(command -v openssl)"
      if "$ossl" pkeyutl -verify -pubin -inkey "$tv_pub" -rawin -in "$tv_ok" -sigfile "$tv_sig" >/dev/null 2>&1 \
         && ! "$ossl" pkeyutl -verify -pubin -inkey "$tv_pub" -rawin -in "$tv_bad" -sigfile "$tv_sig" >/dev/null 2>&1; then
        VERIFIER_KIND="openssl"
        VERIFIER_BIN="$ossl"
        rm -f "$tv_pub" "$tv_sig" "$tv_ok" "$tv_bad"
        return 0
      fi
    fi

    if command -v python3 >/dev/null 2>&1; then
      local py3
      py3="$(command -v python3)"
      if "$py3" - "$tv_pub" "$tv_ok" "$tv_bad" "$tv_sig" <<'PYEOF' >/dev/null 2>&1
import sys
from cryptography.hazmat.primitives.serialization import load_pem_public_key
pub = load_pem_public_key(open(sys.argv[1], "rb").read())
sig = open(sys.argv[4], "rb").read()
pub.verify(sig, open(sys.argv[2], "rb").read())
try:
    pub.verify(sig, open(sys.argv[3], "rb").read())
    sys.exit(1)
except Exception:
    pass
PYEOF
      then
        VERIFIER_KIND="python3"
        VERIFIER_BIN="$py3"
        rm -f "$tv_pub" "$tv_sig" "$tv_ok" "$tv_bad"
        return 0
      fi
    fi

    rm -f "$tv_pub" "$tv_sig" "$tv_ok" "$tv_bad"
    return 1
  }

  verify_ed25519_file() {
    local pub_pem="$1" data_file="$2" sig_raw64="$3"
    if [ "$VERIFIER_KIND" = "openssl" ]; then
      "$VERIFIER_BIN" pkeyutl -verify -pubin -inkey "$pub_pem" -rawin -in "$data_file" -sigfile "$sig_raw64" >/dev/null 2>&1
      return $?
    elif [ "$VERIFIER_KIND" = "python3" ]; then
      "$VERIFIER_BIN" - "$pub_pem" "$data_file" "$sig_raw64" <<'PYEOF' >/dev/null 2>&1
import sys
from cryptography.hazmat.primitives.serialization import load_pem_public_key
pub = load_pem_public_key(open(sys.argv[1], "rb").read())
pub.verify(open(sys.argv[3], "rb").read(), open(sys.argv[2], "rb").read())
PYEOF
      return $?
    fi
    return 1
  }

  if ! probe_ed25519_verifier; then
    die "no PureEd25519 signature verification tool is available (requires OpenSSL 1.1.1+/3.x with Ed25519 -rawin support, or python3-cryptography). Install openssl (e.g. 'sudo apt-get install -y openssl' or 'sudo dnf install -y openssl') and retry."
  fi
  info "PureEd25519 verifier ready ($VERIFIER_KIND)"

  local PUBKEY_PEM_FILE="$TMP_DIR/release-pubkey.pem"
  printf '%s\n' "$CE_RELEASE_PUBKEY_PEM" > "$PUBKEY_PEM_FILE"
  chmod 0600 "$PUBKEY_PEM_FILE"

  # ---------------------------------------------------------------------------
  # 4. HTTPS downloader with mirror rewriting
  # ---------------------------------------------------------------------------
  apply_mirror() {
    local url="$1"
    if [ -n "$MIRROR" ]; then
      case "$url" in
        https://github.com/*)
          printf '%s/%s' "${MIRROR%/}" "${url#https://github.com/}"
          return 0
          ;;
      esac
    fi
    printf '%s' "$url"
  }

  download_https() {
    local url="$1" dest="$2"
    validate_https_url "$url" "download URL"
    if [ "$DOWNLOADER" = "curl" ]; then
      local curl_args=(-fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --retry-delay 1 --connect-timeout 15 --speed-time 30 --speed-limit 1024 --max-time 600)
      curl "${curl_args[@]}" -o "$dest" -- "$url"
    else
      local wget_args=(--https-only --secure-protocol=TLSv1_2 --tries=3 --timeout=30 -qO "$dest")
      wget "${wget_args[@]}" -- "$url"
    fi
  }

  local RELEASE_BASE="${DEFAULT_RELEASE_BASE%/}"

  local MANIFEST_URL SIG_URL
  if [ -n "$VERSION" ]; then
    MANIFEST_URL="$(apply_mirror "${RELEASE_BASE}/download/${VERSION}/manifest.json")"
    SIG_URL="$(apply_mirror "${RELEASE_BASE}/download/${VERSION}/manifest.json.sig")"
  else
    MANIFEST_URL="$(apply_mirror "${RELEASE_BASE}/latest/download/manifest.json")"
    SIG_URL="$(apply_mirror "${RELEASE_BASE}/latest/download/manifest.json.sig")"
  fi

  local MANIFEST_FILE="$TMP_DIR/manifest.json"
  local SIG_FILE="$TMP_DIR/manifest.json.sig"
  local SIG_RAW="$TMP_DIR/manifest.sig.raw64"

  info "Downloading signed release manifest ($MANIFEST_URL)"
  download_https "$MANIFEST_URL" "$MANIFEST_FILE" || die "failed to download manifest.json from $MANIFEST_URL"
  download_https "$SIG_URL" "$SIG_FILE" || die "failed to download manifest.json.sig from $SIG_URL"

  [ -s "$MANIFEST_FILE" ] || die "downloaded manifest.json is empty"
  decode_ed25519_sig "$SIG_FILE" "$SIG_RAW" || die "invalid manifest.json.sig format (expected 128-hex, Base64, or 64-byte raw Ed25519 signature)"

  if ! verify_ed25519_file "$PUBKEY_PEM_FILE" "$MANIFEST_FILE" "$SIG_RAW"; then
    die "Ed25519 signature verification FAILED for manifest.json (expected CE key fingerprint: $CE_RELEASE_PUBKEY_SHA256). Refusing to install."
  fi
  info "Verified PureEd25519 signature on manifest.json (key: ${CE_RELEASE_PUBKEY_HEX:0:12}...)"

  # ---------------------------------------------------------------------------
  # 5. Parse verified manifest.json (python3 stdlib json or pure POSIX awk fallback)
  # ---------------------------------------------------------------------------
  parse_manifest() {
    local mfile="$1" target_os="$2" target_arch="$3"
    if command -v python3 >/dev/null 2>&1; then
      python3 - "$mfile" "$target_os" "$target_arch" <<'PYEOF'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        data = json.load(f)
except Exception:
    sys.exit(1)
if not isinstance(data, dict):
    sys.exit(1)
edition = str(data.get("edition", "")).strip()
version = str(data.get("version", "")).strip()
arts = data.get("artifacts")
if not isinstance(arts, dict):
    sys.exit(2)
key = f"{sys.argv[2].lower()}/{sys.argv[3].lower()}"
art = arts.get(key)
if not isinstance(art, dict):
    for v in arts.values():
        if isinstance(v, dict) and str(v.get("os", "")).lower() == sys.argv[2].lower() and str(v.get("arch", "")).lower() == sys.argv[3].lower():
            art = v
            break
if not isinstance(art, dict):
    sys.exit(3)
url = str(art.get("url", "")).strip()
sha = str(art.get("sha256", "")).strip()
size = art.get("size", "")
if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
    sys.exit(4)
for val in (edition, version, url, sha):
    if "\n" in val or "\r" in val:
        sys.exit(5)
print(f"EDITION={edition}")
print(f"VERSION={version}")
print(f"URL={url}")
print(f"SHA256={sha}")
print(f"SIZE={size}")
PYEOF
      return $?
    fi

    # Pure POSIX awk JSON parser (handles compact or multi-line JSON and \u00XX ASCII escapes without jq/python3)
    LC_ALL=C awk -v target_key="${target_os}/${target_arch}" '
    function hexval(h,   idx) {
      idx = index("0123456789abcdef", tolower(h))
      return (idx > 0) ? (idx - 1) : -1
    }
    BEGIN {
      content = ""
    }
    {
      content = content $0 "\n"
    }
    END {
      n = length(content)
      pos = 1
      ntok = 0
      while (pos <= n) {
        c = substr(content, pos, 1)
        if (c == " " || c == "\t" || c == "\n" || c == "\r") {
          pos++
          continue
        }
        if (c == "{" || c == "}" || c == "[" || c == "]" || c == ":" || c == ",") {
          ntok++
          tok_type[ntok] = c
          tok_val[ntok] = c
          pos++
          continue
        }
        if (c == "\"") {
          pos++
          s = ""
          while (pos <= n) {
            ch = substr(content, pos, 1)
            if (ch == "\\") {
              pos++
              esc = substr(content, pos, 1)
              if (esc == "\"" || esc == "\\" || esc == "/") s = s esc
              else if (esc == "n") s = s "\n"
              else if (esc == "r") s = s "\r"
              else if (esc == "t") s = s "\t"
              else if (esc == "u" && pos + 4 <= n) {
                u1 = hexval(substr(content, pos + 1, 1))
                u2 = hexval(substr(content, pos + 2, 1))
                u3 = hexval(substr(content, pos + 3, 1))
                u4 = hexval(substr(content, pos + 4, 1))
                if (u1 == 0 && u2 == 0 && u3 >= 0 && u4 >= 0) {
                  code = u3 * 16 + u4
                  if (code >= 32 && code <= 126) s = s sprintf("%c", code)
                  else s = s "\\u" substr(content, pos + 1, 4)
                  pos += 4
                } else {
                  s = s "\\u"
                }
              } else s = s esc
              pos++
            } else if (ch == "\"") {
              pos++
              break
            } else {
              s = s ch
              pos++
            }
          }
          ntok++
          tok_type[ntok] = "STR"
          tok_val[ntok] = s
          continue
        }
        start = pos
        while (pos <= n) {
          ch = substr(content, pos, 1)
          if (index(" \t\n\r{}[]:,", ch) > 0) break
          pos++
        }
        ntok++
        tok_type[ntok] = "LIT"
        tok_val[ntok] = substr(content, start, pos - start)
      }

      if (ntok < 2 || tok_type[1] != "{") exit 1

      depth = 0
      in_artifacts = 0
      art_depth = 0
      in_target = 0
      target_depth = 0
      expect_key = 1
      cur_key = ""

      edition = ""; version = ""; url = ""; sha256 = ""; size = ""

      for (i = 1; i <= ntok; i++) {
        t = tok_type[i]
        v = tok_val[i]
        if (t == "{") {
          depth++
          if (depth == 2 && cur_key == "artifacts") {
            in_artifacts = 1
            art_depth = depth
          } else if (in_artifacts && depth == art_depth + 1 && cur_key == target_key) {
            in_target = 1
            target_depth = depth
          }
          expect_key = 1
          cur_key = ""
        } else if (t == "}") {
          if (in_target && depth == target_depth) in_target = 0
          if (in_artifacts && depth == art_depth) in_artifacts = 0
          depth--
          expect_key = 0
          cur_key = ""
        } else if (t == "[") {
          ad = 1
          while (i < ntok && ad > 0) {
            i++
            if (tok_type[i] == "[") ad++
            else if (tok_type[i] == "]") ad--
          }
          expect_key = 0
        } else if (t == ",") {
          expect_key = 1
          cur_key = ""
        } else if (t == ":") {
          expect_key = 0
        } else if (expect_key && t == "STR") {
          cur_key = v
        } else if (!expect_key) {
          if (depth == 1) {
            if (cur_key == "edition" && t == "STR") edition = v
            else if (cur_key == "version" && t == "STR") version = v
          } else if (in_target && depth == target_depth) {
            if (cur_key == "url" && t == "STR") url = v
            else if (cur_key == "sha256" && t == "STR") sha256 = v
            else if (cur_key == "size" && t == "LIT") size = v
          }
        }
      }

      if (edition == "" || version == "" || url == "" || sha256 == "" || size !~ /^[1-9][0-9]*$/) exit 2
      if (index(edition, "\n") || index(version, "\n") || index(url, "\n") || index(sha256, "\n")) exit 3
      printf "EDITION=%s\nVERSION=%s\nURL=%s\nSHA256=%s\nSIZE=%s\n", edition, version, url, sha256, size
    }' "$mfile"
  }

  local PARSED_MANIFEST
  PARSED_MANIFEST="$(parse_manifest "$MANIFEST_FILE" "$OS" "$ARCH")" || die "failed to parse verified manifest.json or missing artifact for ${OS}/${ARCH}"

  local MANIFEST_EDITION="" MANIFEST_VERSION="" ARTIFACT_URL="" ARTIFACT_SHA256="" ARTIFACT_SIZE=""
  local line
  while IFS= read -r line; do
    case "$line" in
      EDITION=*) MANIFEST_EDITION="${line#EDITION=}" ;;
      VERSION=*) MANIFEST_VERSION="${line#VERSION=}" ;;
      URL=*)     ARTIFACT_URL="${line#URL=}" ;;
      SHA256=*)  ARTIFACT_SHA256="${line#SHA256=}" ;;
      SIZE=*)    ARTIFACT_SIZE="${line#SIZE=}" ;;
    esac
  done <<< "$PARSED_MANIFEST"

  local MANIFEST_EDITION_LOWER
  MANIFEST_EDITION_LOWER="$(printf '%s' "$MANIFEST_EDITION" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
  if [ "$MANIFEST_EDITION_LOWER" != "$EXPECTED_EDITION" ]; then
    die "manifest edition '$MANIFEST_EDITION' is not '$EXPECTED_EDITION'; this installer only installs OpsHub Community Edition (ce)"
  fi

  [ -n "$MANIFEST_VERSION" ] || die "manifest.json is missing version"
  validate_ce_version "$MANIFEST_VERSION" "manifest version"

  if [ -n "$VERSION" ] && [ "$MANIFEST_VERSION" != "$VERSION" ]; then
    die "manifest version '$MANIFEST_VERSION' does not match requested --version '$VERSION'"
  fi

  ARTIFACT_SHA256="$(printf '%s' "$ARTIFACT_SHA256" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
  printf '%s' "$ARTIFACT_SHA256" | LC_ALL=C grep -Eq '^[0-9a-f]{64}$' || die "invalid artifact sha256 in manifest.json: $ARTIFACT_SHA256"
  printf '%s' "$ARTIFACT_SIZE" | LC_ALL=C grep -Eq '^[1-9][0-9]*$' || die "invalid artifact size in manifest.json: $ARTIFACT_SIZE"
  validate_https_url "$ARTIFACT_URL" "manifest artifact url"

  info "Target release: OpsHub CE ${MANIFEST_VERSION} (${OS}/${ARCH})"

  # ---------------------------------------------------------------------------
  # 6. Existing installation protection (cross-edition, version-mismatch & EACCES guard)
  # ---------------------------------------------------------------------------
  parse_version_json() {
    local vfile="$1"
    if command -v python3 >/dev/null 2>&1; then
      python3 - "$vfile" <<'PYEOF'
import json, sys
try:
    d = json.load(open(sys.argv[1], "r", encoding="utf-8"))
except Exception:
    sys.exit(1)
if not isinstance(d, dict):
    sys.exit(1)
v = str(d.get("version", "")).strip()
e = str(d.get("edition", "")).strip()
if not v or not e or "\n" in v or "\n" in e:
    sys.exit(2)
print(f"VERSION={v}")
print(f"EDITION={e}")
PYEOF
      return $?
    fi
    LC_ALL=C awk '
    BEGIN { content = "" }
    { content = content $0 "\n" }
    END {
      ver = ""; ed = ""
      if (match(content, /"version"[ \t\r\n]*:[ \t\r\n]*"[^"]+"/)) {
        s = substr(content, RSTART, RLENGTH)
        sub(/^"version"[ \t\r\n]*:[ \t\r\n]*"/, "", s)
        sub(/"$/, "", s)
        ver = s
      }
      if (match(content, /"edition"[ \t\r\n]*:[ \t\r\n]*"[^"]+"/)) {
        s = substr(content, RSTART, RLENGTH)
        sub(/^"edition"[ \t\r\n]*:[ \t\r\n]*"/, "", s)
        sub(/"$/, "", s)
        ed = s
      }
      if (ver == "" || ed == "") exit 1
      printf "VERSION=%s\nEDITION=%s\n", ver, ed
    }' "$vfile"
  }

  normalize_ver() {
    local v="$1"
    v="${v#v}"
    v="${v#V}"
    printf '%s' "$v"
  }

  local EXISTING_FOUND=0
  local EXISTING_INACCESSIBLE=""

  # Guard against EACCES blind spots when non-root inspects 0700 root:root directories.
  if [ -e "$DATA" ] && { [ ! -r "$DATA" ] || [ ! -x "$DATA" ]; }; then
    EXISTING_FOUND=1
    EXISTING_INACCESSIBLE="${EXISTING_INACCESSIBLE}${EXISTING_INACCESSIBLE:+, }$DATA"
  fi
  if [ -e "$ENV_DIR" ] && { [ ! -r "$ENV_DIR" ] || [ ! -x "$ENV_DIR" ]; }; then
    EXISTING_FOUND=1
    EXISTING_INACCESSIBLE="${EXISTING_INACCESSIBLE}${EXISTING_INACCESSIBLE:+, }$ENV_DIR"
  fi
  if [ -e "$BIN" ] || [ -f "$UNIT" ] || [ -f "$ENV_FILE" ] \
     || [ -f "$DATA/config.yaml" ] || [ -f "$DATA/opshub.db" ] \
     || [ -f "$DATA/secret.key" ] || [ -f "$DATA/node.id" ]; then
    EXISTING_FOUND=1
  fi

  if [ -n "$EXISTING_INACCESSIBLE" ] && [ "$(id -u)" -ne 0 ]; then
    die "protected existing OpsHub directory ($EXISTING_INACCESSIBLE) cannot be inspected as a non-root user (EACCES). Re-run with root privileges (e.g. 'curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash') so existing installation checks can verify version and edition safely."
  fi

  if [ "$EXISTING_FOUND" -eq 1 ]; then
    if [ ! -x "$BIN" ]; then
      die "existing OpsHub server state detected (unit/env/data present), but executable $BIN is missing; refusing to blindly overwrite an unidentifiable instance"
    fi
    local PROBE_FILE="$TMP_DIR/installed-version.json"
    if ! "$BIN" version --json > "$PROBE_FILE" 2>/dev/null; then
      die "existing OpsHub installation detected at $BIN, but '$BIN version --json' failed (e.g. legacy v2.0.0). Refusing to overwrite an unknown version via bootstrap installer; please upgrade through the OpsHub Web UI (设置 → 版本、更新与授权) or follow the documented migration guide."
    fi
    local PARSED_INSTALLED
    if ! PARSED_INSTALLED="$(parse_version_json "$PROBE_FILE")"; then
      die "existing OpsHub installation at $BIN returned unparseable 'version --json' output; refusing to overwrite."
    fi
    local INSTALLED_VERSION="" INSTALLED_EDITION=""
    while IFS= read -r line; do
      case "$line" in
        VERSION=*) INSTALLED_VERSION="${line#VERSION=}" ;;
        EDITION=*) INSTALLED_EDITION="${line#EDITION=}" ;;
      esac
    done <<< "$PARSED_INSTALLED"

    local INSTALLED_EDITION_LOWER
    INSTALLED_EDITION_LOWER="$(printf '%s' "$INSTALLED_EDITION" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
    if [ "$INSTALLED_EDITION_LOWER" != "$EXPECTED_EDITION" ]; then
      die "existing installation has edition '$INSTALLED_EDITION' (expected '$EXPECTED_EDITION'); refusing cross-edition overwrite"
    fi

    if [ "$(normalize_ver "$INSTALLED_VERSION")" != "$(normalize_ver "$MANIFEST_VERSION")" ]; then
      die "禁止通过一键安装脚本直接覆盖运行中的不同版本（已安装: ${INSTALLED_VERSION}, 目标: ${MANIFEST_VERSION}）。直接覆盖会绕过维护窗口、一致性数据库备份与 45s 自动回滚机制；请登录 OpsHub Web 控制面「设置 → 版本、更新与授权」执行受保护的在线/离线升级。"
    fi

    info "Existing OpsHub ${INSTALLED_EDITION} ${INSTALLED_VERSION} detected; proceeding with idempotent same-version reinstall (preserving database, config, secrets, and environment)"
  fi

  # ---------------------------------------------------------------------------
  # 7. Download release archive & verify exact size + SHA-256 against manifest
  # ---------------------------------------------------------------------------
  local DOWNLOAD_URL
  DOWNLOAD_URL="$(apply_mirror "$ARTIFACT_URL")"
  local ARCHIVE_FILE="$TMP_DIR/opshub-release.tar.gz"

  info "Downloading release archive ($DOWNLOAD_URL)"
  download_https "$DOWNLOAD_URL" "$ARCHIVE_FILE" || die "failed to download release archive from $DOWNLOAD_URL"

  local ACTUAL_SIZE ACTUAL_SHA256
  ACTUAL_SIZE="$(file_size_bytes "$ARCHIVE_FILE")"
  if [ "$ACTUAL_SIZE" != "$ARTIFACT_SIZE" ]; then
    die "archive size mismatch (expected $ARTIFACT_SIZE bytes, got $ACTUAL_SIZE bytes)"
  fi

  ACTUAL_SHA256="$(compute_sha256 "$ARCHIVE_FILE")"
  if [ "$ACTUAL_SHA256" != "$ARTIFACT_SHA256" ]; then
    die "archive SHA-256 mismatch (expected $ARTIFACT_SHA256, got $ACTUAL_SHA256)"
  fi
  info "Verified archive size (${ACTUAL_SIZE} bytes) and SHA-256 (${ACTUAL_SHA256:0:16}...)"

  # ---------------------------------------------------------------------------
  # 8. Pre-extraction tar security audit (anti-tar-slip, no links/devices, allowlist)
  # ---------------------------------------------------------------------------
  local TAR_VERBOSE="$TMP_DIR/tar-verbose.txt"
  local TAR_NAMES="$TMP_DIR/tar-names.txt"
  local TAR_PATHS="$TMP_DIR/tar-paths.txt"
  local NOTICE_FILES="$TMP_DIR/notice-files.txt"
  tar -tvzf "$ARCHIVE_FILE" > "$TAR_VERBOSE" || die "failed to inspect release archive entries"
  tar -tzf "$ARCHIVE_FILE" > "$TAR_NAMES" || die "failed to list release archive paths"
  [ -s "$TAR_NAMES" ] || die "release archive is empty"
  [ "$(wc -l < "$TAR_NAMES")" -eq "$(wc -l < "$TAR_VERBOSE")" ] || die "inconsistent release archive listings"
  : > "$TAR_PATHS"
  : > "$NOTICE_FILES"

  local TOP_DIR=""
  local TOP_DIR_SET=0
  local FOUND_SERVER=0
  local FOUND_INSTALLER=0
  local NOTICE_SEGMENT='[A-Za-z0-9][A-Za-z0-9._+@-]*'
  local NOTICE_TREE="third_party/notices/(go-modules|go-toolchain|npm)(/$NOTICE_SEGMENT)*"

  local raw_path vline entry_type
  while IFS= read -r raw_path; do
    IFS= read -r vline <&3 || die "inconsistent release archive listings"
    entry_type="${vline:0:1}"
    case "$entry_type" in
      -|d) ;;
      *) die "unsafe tar entry type rejected (symlinks, hardlinks, and special files are forbidden): $vline" ;;
    esac
    [ -n "$raw_path" ] || die "empty release archive path"
    case "$raw_path" in
      /*) die "unsafe absolute path in archive: $raw_path" ;;
    esac
    case "/$raw_path/" in
      */../*) die "unsafe path traversal ('..') in archive: $raw_path" ;;
    esac

    local p="$raw_path"
    while [ "${p#./}" != "$p" ]; do
      p="${p#./}"
    done
    p="${p%/}"
    if [ -z "$p" ]; then
      [ "$entry_type" = d ] || die "invalid archive root entry: $raw_path"
      printf '.\n' >> "$TAR_PATHS"
      continue
    fi

    # Reject AppleDouble metadata (._*) and .DS_Store in any segment
    case "/$p" in
      */._*|*/.DS_Store) die "unexpected metadata file in archive: $raw_path" ;;
    esac
    if ! printf '%s' "$p" | LC_ALL=C grep -Eq "^$NOTICE_SEGMENT(/$NOTICE_SEGMENT)*$"; then
      die "unsafe release archive path: $raw_path"
    fi
    printf '%s\n' "$p" >> "$TAR_PATHS"

    local first_seg="${p%%/*}"
    local rel=""
    if [ "$TOP_DIR_SET" -eq 0 ]; then
      case "$first_seg" in
        opshub-server|opshub-server.sha256|install-server.sh|install.sh|SHA256SUMS|agents|LICENSE|NOTICE|third_party)
          TOP_DIR=""
          TOP_DIR_SET=1
          ;;
        *)
          if ! printf '%s' "$first_seg" | LC_ALL=C grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]*$'; then
            die "unexpected top-level directory in archive: $raw_path"
          fi
          TOP_DIR="$first_seg"
          TOP_DIR_SET=1
          ;;
      esac
    fi

    if [ -n "$TOP_DIR" ]; then
      if [ "$p" = "$TOP_DIR" ]; then
        [ "$entry_type" = d ] || die "archive top-level directory is not a directory: $raw_path"
        continue
      elif [ "${p#"$TOP_DIR"/}" != "$p" ]; then
        rel="${p#"$TOP_DIR"/}"
      else
        die "unexpected archive entry outside top-level directory '$TOP_DIR': $raw_path"
      fi
    else
      rel="$p"
    fi

    case "$entry_type:$rel" in
      -:opshub-server)
        FOUND_SERVER=1 ;;
      -:install-server.sh)
        FOUND_INSTALLER=1 ;;
      -:opshub-server.sha256|-:install.sh|-:SHA256SUMS|d:agents|d:third_party|d:third_party/notices)
        ;;
      -:agents/*)
        local agent_base="${rel#agents/}"
        if ! printf '%s' "$agent_base" | LC_ALL=C grep -Eq '^opshub-agent-linux-[a-z0-9]+(\.sha256)?$'; then
          die "unexpected file under agents/ in archive: $raw_path"
        fi
        ;;
      -:LICENSE|-:NOTICE|-:third_party/notices/inventory.json)
        printf '%s\n' "$rel" >> "$NOTICE_FILES"
        ;;
      d:third_party/notices/*)
        printf '%s' "$rel" | LC_ALL=C grep -Eq "^$NOTICE_TREE$" \
          || die "unexpected directory under third_party/notices/: $raw_path"
        ;;
      -:third_party/notices/*)
        printf '%s' "$rel" | LC_ALL=C grep -Eq "^$NOTICE_TREE/$NOTICE_SEGMENT/(LICENSE(-[A-Z0-9-]+(\.md)?)?|PATENTS)$" \
          || die "unexpected file under third_party/notices/: $raw_path"
        printf '%s\n' "$rel" >> "$NOTICE_FILES"
        ;;
      *)
        die "unexpected file outside release allowlist in archive: $raw_path"
        ;;
    esac
  done < "$TAR_NAMES" 3< "$TAR_VERBOSE"

  local DUPLICATE_PATH
  DUPLICATE_PATH="$(LC_ALL=C awk 'seen[$0]++ { print; exit }' "$TAR_PATHS")"
  [ -z "$DUPLICATE_PATH" ] || die "duplicate release archive entry: $DUPLICATE_PATH"

  [ "$FOUND_SERVER" -eq 1 ] || die "release archive is missing opshub-server"
  [ "$FOUND_INSTALLER" -eq 1 ] || die "release archive is missing install-server.sh"

  local EXTRACT_DIR="$TMP_DIR/extract"
  mkdir -p "$EXTRACT_DIR"
  chmod 0700 "$EXTRACT_DIR"

  local TAR_EXTRACT_FLAGS=()
  local TAR_HELP_OUT
  TAR_HELP_OUT="$(tar --help 2>&1 || true)"
  if printf '%s' "$TAR_HELP_OUT" | grep -q -- '--no-same-owner'; then
    TAR_EXTRACT_FLAGS+=(--no-same-owner)
  fi
  if printf '%s' "$TAR_HELP_OUT" | grep -q -- '--no-same-permissions'; then
    TAR_EXTRACT_FLAGS+=(--no-same-permissions)
  fi
  tar "${TAR_EXTRACT_FLAGS[@]+"${TAR_EXTRACT_FLAGS[@]}"}" -xzf "$ARCHIVE_FILE" -C "$EXTRACT_DIR" || die "failed to extract release archive"

  local PKG_DIR="$EXTRACT_DIR"
  if [ -n "$TOP_DIR" ]; then
    PKG_DIR="$EXTRACT_DIR/$TOP_DIR"
  fi

  [ -f "$PKG_DIR/opshub-server" ] && [ ! -L "$PKG_DIR/opshub-server" ] || die "extracted opshub-server is missing or not a regular file"
  [ -f "$PKG_DIR/install-server.sh" ] && [ ! -L "$PKG_DIR/install-server.sh" ] || die "extracted install-server.sh is missing or not a regular file"

  # ---------------------------------------------------------------------------
  # 9. Verify inner checksums (SHA256SUMS, opshub-server.sha256, agents/*.sha256)
  # ---------------------------------------------------------------------------
  verify_checksum_manifest() {
    local base_dir="$1" sum_file="$2"
    local count=0
    local expected_hash rel_file
    while IFS= read -r sum_line || [ -n "$sum_line" ]; do
      [ -n "$sum_line" ] || continue
      expected_hash="$(printf '%s' "$sum_line" | LC_ALL=C awk '{print tolower($1)}')"
      rel_file="$(printf '%s' "$sum_line" | LC_ALL=C sed -E 's/^[0-9a-fA-F]{64}[[:space:]]+\*?//')"
      printf '%s' "$expected_hash" | LC_ALL=C grep -Eq '^[0-9a-f]{64}$' || die "malformed checksum line in $sum_file"
      [ -n "$rel_file" ] || die "missing filename in $sum_file"
      case "$rel_file" in
        /*|../*|*/../*|*/..|..) die "unsafe path in $sum_file: $rel_file" ;;
      esac
      [ -f "$base_dir/$rel_file" ] && [ ! -L "$base_dir/$rel_file" ] || die "checksum target missing in package: $rel_file"
      count=$((count + 1))
    done < "$sum_file"
    [ "$count" -gt 0 ] || die "empty checksum manifest: $sum_file"

    if command -v sha256sum >/dev/null 2>&1; then
      (cd "$base_dir" && sha256sum -c "$sum_file" >/dev/null) || die "inner checksum verification failed ($sum_file)"
    else
      (cd "$base_dir" && shasum -a 256 -c "$sum_file" >/dev/null) || die "inner checksum verification failed ($sum_file)"
    fi
  }

  if [ -f "$PKG_DIR/SHA256SUMS" ]; then
    verify_checksum_manifest "$PKG_DIR" "$PKG_DIR/SHA256SUMS"
    LC_ALL=C grep -Eq '^[0-9a-fA-F]{64}[[:space:]]+\*?(\./)?opshub-server$' "$PKG_DIR/SHA256SUMS" \
      || die "SHA256SUMS does not cover opshub-server"
    LC_ALL=C grep -Eq '^[0-9a-fA-F]{64}[[:space:]]+\*?(\./)?install-server\.sh$' "$PKG_DIR/SHA256SUMS" \
      || die "SHA256SUMS does not cover install-server.sh"
    info "Verified inner SHA256SUMS manifest"
  fi
  if [ -s "$NOTICE_FILES" ]; then
    [ -f "$PKG_DIR/SHA256SUMS" ] || die "release notices require SHA256SUMS"
    LC_ALL=C awk '
      FNR == NR {
        name = $2
        sub(/^\*/, "", name)
        sub(/^\.\//, "", name)
        covered[name] = 1
        next
      }
      !($0 in covered) { missing = 1 }
      END { exit missing }
    ' "$PKG_DIR/SHA256SUMS" "$NOTICE_FILES" || die "SHA256SUMS does not cover all release notices"
  fi
  if [ -f "$PKG_DIR/opshub-server.sha256" ]; then
    verify_checksum_manifest "$PKG_DIR" "$PKG_DIR/opshub-server.sha256"
  fi
  if [ -d "$PKG_DIR/agents" ]; then
    local agent_sum
    for agent_sum in "$PKG_DIR"/agents/*.sha256; do
      [ -f "$agent_sum" ] || continue
      verify_checksum_manifest "$PKG_DIR/agents" "$agent_sum"
    done
  fi

  # ---------------------------------------------------------------------------
  # 10. Prepare install-server.sh arguments & escalate privileges safely
  # ---------------------------------------------------------------------------
  local INSTALL_ARGS=()
  if [ -z "$DOMAIN" ] && [ -z "$LISTEN" ]; then
    LISTEN=":8080"
    info "No --domain or --listen specified; defaulting to --listen :8080 (Web /setup mode)"
  fi
  [ -n "$DOMAIN" ] && INSTALL_ARGS+=(--domain "$DOMAIN")
  [ -n "$LISTEN" ] && INSTALL_ARGS+=(--listen "$LISTEN")
  if [ "$DATA_EXPLICIT" -eq 1 ] || [ "$DATA" != "/var/lib/opshub" ]; then
    INSTALL_ARGS+=(--data "$DATA")
  fi
  [ "$AUTO_INIT" -eq 1 ] && INSTALL_ARGS+=(--auto-init)

  chmod +x "$PKG_DIR/install-server.sh" "$PKG_DIR/opshub-server"

  info "Running install-server.sh"
  if [ "$(id -u)" -eq 0 ]; then
    bash "$PKG_DIR/install-server.sh" "${INSTALL_ARGS[@]}"
  else
    command -v sudo >/dev/null 2>&1 || die "root privileges are required; re-run as root or with sudo (e.g. curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash)"

    local ENV_PASSTHROUGH=()
    [ -n "${OPSHUB_BIN:-}" ] && ENV_PASSTHROUGH+=("OPSHUB_BIN=$OPSHUB_BIN")
    [ -n "${OPSHUB_UNIT:-}" ] && ENV_PASSTHROUGH+=("OPSHUB_UNIT=$OPSHUB_UNIT")
    [ -n "${OPSHUB_ENV_DIR:-}" ] && ENV_PASSTHROUGH+=("OPSHUB_ENV_DIR=$OPSHUB_ENV_DIR")
    [ -n "${OPSHUB_ENV_FILE:-}" ] && ENV_PASSTHROUGH+=("OPSHUB_ENV_FILE=$OPSHUB_ENV_FILE")
    [ -n "${OPSHUB_READY_TIMEOUT:-}" ] && ENV_PASSTHROUGH+=("OPSHUB_READY_TIMEOUT=$OPSHUB_READY_TIMEOUT")
    [ -n "${OPSHUB_DISPLAY_HOST:-}" ] && ENV_PASSTHROUGH+=("OPSHUB_DISPLAY_HOST=$OPSHUB_DISPLAY_HOST")
    [ -n "${OPSHUB_TLS_CERT:-}" ] && ENV_PASSTHROUGH+=("OPSHUB_TLS_CERT=$OPSHUB_TLS_CERT")
    [ -n "${OPSHUB_TLS_KEY:-}" ] && ENV_PASSTHROUGH+=("OPSHUB_TLS_KEY=$OPSHUB_TLS_KEY")

    local RUN_CMD=(bash "$PKG_DIR/install-server.sh" "${INSTALL_ARGS[@]}")
    if [ "${#ENV_PASSTHROUGH[@]}" -gt 0 ]; then
      RUN_CMD=(env "${ENV_PASSTHROUGH[@]}" "${RUN_CMD[@]}")
    fi

    if sudo -n true 2>/dev/null; then
      sudo -n "${RUN_CMD[@]}"
    elif [ -r /dev/tty ] && [ -w /dev/tty ] && (exec </dev/tty) 2>/dev/null; then
      info "Authenticating with sudo via /dev/tty"
      sudo -v </dev/tty || die "sudo authentication failed"
      sudo "${RUN_CMD[@]}" </dev/tty
    else
      die "root privileges are required, passwordless sudo is unavailable, and /dev/tty is not accessible in this non-interactive session. Re-run with sudo, e.g.: curl -fsSL https://raw.githubusercontent.com/gnmsss/opshub/main/install.sh | sudo bash"
    fi
  fi
}

main "$@"
