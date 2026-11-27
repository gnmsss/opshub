#!/usr/bin/env bash
# Installs or upgrades opshub-server from an extracted release package as a systemd service.
#
#   sudo ./install-server.sh --domain ops.example.com             # automatic HTTPS (ports 80+443) + Web /setup
#   sudo ./install-server.sh --listen :8080                       # plain HTTP + Web /setup
#   sudo ./install-server.sh --listen :8080 --auto-init           # unattended auto-init (CI/automation)
set -euo pipefail

DOMAIN=""
LISTEN=""
DATA=/var/lib/opshub
AUTO_INIT=0
BIN="${OPSHUB_BIN:-/usr/local/bin/opshub-server}"
UNIT="${OPSHUB_UNIT:-/etc/systemd/system/opshub-server.service}"
ENV_DIR="${OPSHUB_ENV_DIR:-/etc/opshub}"
ENV_FILE="${OPSHUB_ENV_FILE:-$ENV_DIR/opshub-server.env}"

while [ $# -gt 0 ]; do
  case "$1" in
    --domain)    DOMAIN="$2"; shift 2 ;;
    --listen)    LISTEN="$2"; shift 2 ;;
    --data)      DATA="$2";   shift 2 ;;
    --auto-init) AUTO_INIT=1; shift 1 ;;
    *) echo "unknown argument: $1" >&2; exit 1 ;;
  esac
done

info() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarn:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "please run as root (use sudo)"
[ -n "$DOMAIN" ] || [ -n "$LISTEN" ] || die "specify --domain ops.example.com (HTTPS) or --listen :8080 (HTTP)"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
cd "$(dirname "$0")"
[ -f opshub-server ] || die "run this script from the extracted release directory"

ARGS="--data $DATA"
[ -n "$DOMAIN" ] && ARGS="$ARGS --domain $DOMAIN"
[ -n "$LISTEN" ] && ARGS="$ARGS --listen $LISTEN"
[ "$AUTO_INIT" = 1 ] && ARGS="$ARGS --auto-init"

ensure_env_file() {
  install -d -m 0700 "$ENV_DIR"
  chmod 0700 "$ENV_DIR"
  if [ ! -f "$ENV_FILE" ]; then
    cat > "$ENV_FILE" <<'EOF'
# OpsHub Server persistent environment overrides.
# This file is preserved across upgrades and reinstalls.
# Example external PostgreSQL settings:
# OPSHUB_DB_DRIVER=postgres
# OPSHUB_DB_DSN=postgres://user:password@127.0.0.1:5432/opshub?sslmode=require
EOF
    chmod 0600 "$ENV_FILE"
  else
    chmod 0600 "$ENV_FILE"
    info "Preserving existing environment file: $ENV_FILE"
  fi
}

EXTRA_ENV_FILES=()
EXTRA_EXEC_ARGS=()

# Split a systemd Environment= value into individual KEY=VAL assignments,
# supporting both single unquoted assignments (KEY=VAL) and systemd multi-assignment
# lines such as: Environment="A=1" "B=hello world" C=3.
migrate_env_assignments() {
  local raw="$1"
  local i=0 len=${#raw} ch quote="" token="" in_tok=0
  local tokens=()
  while [ "$i" -lt "$len" ]; do
    ch="${raw:$i:1}"
    if [ -n "$quote" ]; then
      if [ "$ch" = "\\" ] && [ $((i + 1)) -lt "$len" ]; then
        i=$((i + 1))
        token+="${raw:$i:1}"
      elif [ "$ch" = "$quote" ]; then
        quote=""
      else
        token+="$ch"
      fi
      in_tok=1
    else
      case "$ch" in
        '"'|"'")
          quote="$ch"
          in_tok=1
          ;;
        ' '|$'\t')
          if [ "$in_tok" = 1 ]; then
            tokens+=("$token")
            token=""
            in_tok=0
          fi
          ;;
        *)
          token+="$ch"
          in_tok=1
          ;;
      esac
    fi
    i=$((i + 1))
  done
  if [ "$in_tok" = 1 ]; then
    tokens+=("$token")
  fi

  local item key val
  for item in "${tokens[@]+"${tokens[@]}"}"; do
    case "$item" in
      *=*)
        key="${item%%=*}"
        val="${item#*=}"
        if [ -n "$key" ] && ! grep -Eq "^[[:space:]]*(export[[:space:]]+)?${key}=" "$ENV_FILE"; then
          printf '%s=%s\n' "$key" "$val" >> "$ENV_FILE"
          MIGRATED_ENV=1
        fi
        ;;
    esac
  done
}

# Preserve custom CLI flags from an existing unit's ExecStart= line (such as
# --trusted-proxies, --ha-node-id, --peer-listen, --tls-cert, --tls-key) while
# letting the installer manage --data, --domain, --listen, and --auto-init.
preserve_existing_exec_args() {
  [ -f "$UNIT" ] || return 0
  local line raw
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ExecStart=*)
        raw="${line#ExecStart=}"
        local tokens=()
        local i=0 len=${#raw} ch quote="" tok="" in_tok=0
        while [ "$i" -lt "$len" ]; do
          ch="${raw:$i:1}"
          if [ -n "$quote" ]; then
            if [ "$ch" = "\\" ] && [ $((i + 1)) -lt "$len" ]; then
              i=$((i + 1))
              tok+="${raw:$i:1}"
            elif [ "$ch" = "$quote" ]; then
              quote=""
            else
              tok+="$ch"
            fi
            in_tok=1
          else
            case "$ch" in
              '"'|"'") quote="$ch"; in_tok=1 ;;
              ' '|$'\t')
                if [ "$in_tok" = 1 ]; then
                  tokens+=("$tok"); tok=""; in_tok=0
                fi
                ;;
              *) tok+="$ch"; in_tok=1 ;;
            esac
          fi
          i=$((i + 1))
        done
        if [ "$in_tok" = 1 ]; then
          tokens+=("$tok")
        fi

        local idx=1
        local total=${#tokens[@]}
        if [ "$idx" -lt "$total" ] && [ "${tokens[$idx]}" = "serve" ]; then
          idx=$((idx + 1))
        fi
        while [ "$idx" -lt "$total" ]; do
          local arg="${tokens[$idx]}"
          case "$arg" in
            --data|--domain|--listen)
              idx=$((idx + 2))
              ;;
            --data=*|--domain=*|--listen=*|--auto-init|--auto-init=*)
              idx=$((idx + 1))
              ;;
            *)
              EXTRA_EXEC_ARGS+=("$arg")
              idx=$((idx + 1))
              ;;
          esac
        done
        break
        ;;
    esac
  done < "$UNIT"
}

# Preserve any custom Environment= or EnvironmentFile= directives previously hand-edited
# into /etc/systemd/system/opshub-server.service so upgrades never wipe DB/TLS/secret vars.
preserve_existing_unit_env() {
  [ -f "$UNIT" ] || return 0
  local line raw
  MIGRATED_ENV=0
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      Environment=*)
        raw="${line#Environment=}"
        migrate_env_assignments "$raw"
        ;;
      EnvironmentFile=*)
        raw="${line#EnvironmentFile=}"
        local clean_path="${raw#-}"
        if [ "$clean_path" != "$ENV_FILE" ] && [ -n "$clean_path" ]; then
          EXTRA_ENV_FILES+=("$raw")
        fi
        ;;
    esac
  done < "$UNIT"

  if [ "$MIGRATED_ENV" = 1 ]; then
    chmod 0600 "$ENV_FILE"
    info "Migrated custom Environment= settings from existing unit into $ENV_FILE"
  fi
}

info "Installing binaries"
install -d -m 0755 "$(dirname "$BIN")"
install -m 0755 opshub-server "$BIN"
install -d -m 0700 "$DATA" "$DATA/agents"
chmod 0700 "$DATA"
for f in agents/*; do
  [ -f "$f" ] || continue
  case "$f" in
    *.sha256) install -m 0644 "$f" "$DATA/agents/" ;;
    *)        install -m 0755 "$f" "$DATA/agents/" ;;
  esac
done

ensure_env_file
preserve_existing_unit_env
preserve_existing_exec_args

EXEC_LINE="$BIN $ARGS"
for extra_arg in "${EXTRA_EXEC_ARGS[@]+"${EXTRA_EXEC_ARGS[@]}"}"; do
  case "$extra_arg" in
    *[[:space:]]*) EXEC_LINE="$EXEC_LINE \"$extra_arg\"" ;;
    *)             EXEC_LINE="$EXEC_LINE $extra_arg" ;;
  esac
done

info "Installing systemd service"
install -d -m 0755 "$(dirname "$UNIT")"
{
  cat <<EOF
[Unit]
Description=OpsHub Server
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=-$ENV_FILE
EOF
  for extra_ef in "${EXTRA_ENV_FILES[@]+"${EXTRA_ENV_FILES[@]}"}"; do
    printf 'EnvironmentFile=%s\n' "$extra_ef"
  done
  cat <<EOF
ExecStart=$EXEC_LINE
Restart=always
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
} > "$UNIT"

systemctl daemon-reload
systemctl enable opshub-server >/dev/null 2>&1
systemctl restart opshub-server

PROBE_MODE=""
PROBE_PORT=""
DOMAIN_HTTPS_PORT="443"
PROBE_SCHEME=""
PROBE_HOSTS=()
BOOTSTRAP_JSON=""

resolve_probe_targets() {
  if [ -n "$DOMAIN" ]; then
    PROBE_MODE="domain"
    PROBE_HOSTS=("127.0.0.1")
    PROBE_PORT="80"
    DOMAIN_HTTPS_PORT="443"
    if [ -n "$LISTEN" ]; then
      case "$LISTEN" in
        *:*) DOMAIN_HTTPS_PORT="${LISTEN##*:}" ;;
      esac
    fi
    return 0
  fi

  PROBE_MODE="bootstrap"
  local addr="$LISTEN"
  local host=""
  local port=""
  case "$addr" in
    \[*\]:*)
      host="${addr%%]:*}"
      host="${host#\[}"
      port="${addr##*:}"
      ;;
    *:*)
      host="${addr%:*}"
      port="${addr##*:}"
      ;;
    *)
      die "invalid --listen address: $addr"
      ;;
  esac
  [ -n "$port" ] || die "invalid --listen port in: $addr"
  PROBE_PORT="$port"
  case "$host" in
    ""|"0.0.0.0"|"*")
      PROBE_HOSTS=("127.0.0.1")
      ;;
    "::")
      PROBE_HOSTS=("127.0.0.1" "[::1]")
      ;;
    *:*)
      PROBE_HOSTS=("[$host]")
      ;;
    *)
      PROBE_HOSTS=("$host")
      ;;
  esac
}

probe_server_ready() {
  systemctl is-active --quiet opshub-server || return 1

  if [ "$PROBE_MODE" = "domain" ]; then
    if command -v curl >/dev/null 2>&1; then
      local code body
      # Prefer SNI-aware loopback HTTPS probe via --resolve so autocert HostWhitelist accepts the handshake.
      if body="$(curl -fsSk --noproxy '*' --max-time 2 --resolve "${DOMAIN}:${DOMAIN_HTTPS_PORT}:127.0.0.1" "https://${DOMAIN}:${DOMAIN_HTTPS_PORT}/api/public/bootstrap" 2>/dev/null)" && [ -n "$body" ]; then
        PROBE_SCHEME="https"
        BOOTSTRAP_JSON="$body"
        return 0
      fi
      code="$(curl -sS --noproxy '*' --max-time 2 -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PROBE_PORT}/" 2>/dev/null || true)"
      case "$code" in
        [1-5][0-9][0-9])
          return 0
          ;;
      esac
      return 1
    elif command -v wget >/dev/null 2>&1; then
      local hdr body
      hdr="$(wget -S --no-proxy --max-redirect=0 -T 2 -O /dev/null "http://127.0.0.1:${PROBE_PORT}/" 2>&1 || true)"
      case "$hdr" in
        *"HTTP/"*)
          body="$(wget -q --no-proxy --no-check-certificate -T 2 -O - "https://127.0.0.1:${DOMAIN_HTTPS_PORT}/api/public/bootstrap" 2>/dev/null || true)"
          if [ -n "$body" ]; then
            BOOTSTRAP_JSON="$body"
          fi
          return 0
          ;;
      esac
      return 1
    fi
    (exec 3<>"/dev/tcp/127.0.0.1/${PROBE_PORT}") >/dev/null 2>&1 && return 0
    return 1
  fi

  local h body
  for h in "${PROBE_HOSTS[@]}"; do
    if command -v curl >/dev/null 2>&1; then
      if body="$(curl -fsS --noproxy '*' --max-time 2 "http://${h}:${PROBE_PORT}/api/public/bootstrap" 2>/dev/null)"; then
        PROBE_SCHEME="http"
        BOOTSTRAP_JSON="$body"
        return 0
      fi
      if body="$(curl -fsSk --noproxy '*' --max-time 2 "https://${h}:${PROBE_PORT}/api/public/bootstrap" 2>/dev/null)"; then
        PROBE_SCHEME="https"
        BOOTSTRAP_JSON="$body"
        return 0
      fi
    elif command -v wget >/dev/null 2>&1; then
      if body="$(wget -q --no-proxy -T 2 -O - "http://${h}:${PROBE_PORT}/api/public/bootstrap" 2>/dev/null)"; then
        PROBE_SCHEME="http"
        BOOTSTRAP_JSON="$body"
        return 0
      fi
      if body="$(wget -q --no-proxy --no-check-certificate -T 2 -O - "https://${h}:${PROBE_PORT}/api/public/bootstrap" 2>/dev/null)"; then
        PROBE_SCHEME="https"
        BOOTSTRAP_JSON="$body"
        return 0
      fi
    else
      local tcp_host="${h#\[}"
      tcp_host="${tcp_host%\]}"
      if (exec 3<>"/dev/tcp/${tcp_host}/${PROBE_PORT}") >/dev/null 2>&1; then
        return 0
      fi
    fi
  done
  return 1
}

print_service_diagnostics() {
  echo "--- opshub-server systemd state ---" >&2
  systemctl show opshub-server -p ActiveState -p SubState -p ExecMainStatus -p NRestarts --no-pager 2>/dev/null >&2 || true
  echo "--- recent opshub-server logs ---" >&2
  journalctl -u opshub-server -n 40 --no-pager 2>/dev/null >&2 || true
}

wait_for_server_ready() {
  resolve_probe_targets
  local timeout="${OPSHUB_READY_TIMEOUT:-60}"
  case "$timeout" in
    ''|*[!0-9]*) timeout=60 ;;
  esac
  [ "$timeout" -gt 0 ] || timeout=60
  local attempts=$((timeout * 2))

  info "Waiting for opshub-server to finish initialization and start listening"
  local i state
  for i in $(seq 1 "$attempts"); do
    if probe_server_ready; then
      return 0
    fi
    state="$(systemctl show -p ActiveState --value opshub-server 2>/dev/null || true)"
    if [ "$state" = "failed" ]; then
      print_service_diagnostics
      die "opshub-server entered failed state during startup"
    fi
    sleep 0.5
  done

  print_service_diagnostics
  die "opshub-server did not become ready within ${timeout}s"
}

tighten_db_permissions() {
  chmod 0700 "$DATA" 2>/dev/null || true
  local dbfile
  for dbfile in "$DATA/opshub.db" "$DATA/opshub.db-wal" "$DATA/opshub.db-shm" "$DATA/opshub.db.migrate.lock" "$DATA/config.yaml" "$DATA/secret.key" "$DATA/setup.token"; do
    if [ -f "$dbfile" ]; then
      chmod 0600 "$dbfile"
    fi
  done
}

resolve_listen_scheme() {
  if [ -n "${OPSHUB_TLS_CERT:-}" ] && [ -n "${OPSHUB_TLS_KEY:-}" ]; then
    echo "https"
    return 0
  fi
  if [ "${PROBE_SCHEME:-}" = "https" ]; then
    echo "https"
    return 0
  fi
  local unit_env
  unit_env="$(systemctl show -p Environment --value opshub-server 2>/dev/null || true)"
  case "$unit_env" in
    *OPSHUB_TLS_CERT=*OPSHUB_TLS_KEY=*|*OPSHUB_TLS_KEY=*OPSHUB_TLS_CERT=*)
      echo "https"
      return 0
      ;;
  esac
  echo "http"
}

is_setup_required() {
  if printf '%s' "${BOOTSTRAP_JSON:-}" | grep -Eq '"setup_required"[[:space:]]*:[[:space:]]*true'; then
    return 0
  fi
  if printf '%s' "${BOOTSTRAP_JSON:-}" | grep -Eq '"setup_required"[[:space:]]*:[[:space:]]*false'; then
    return 1
  fi
  # Fallback only if bootstrap JSON could not be fetched (e.g. domain mode before TLS cert issuance):
  # check whether setup.token exists and config.yaml does not.
  if [ -f "$DATA/setup.token" ] && [ ! -f "$DATA/config.yaml" ]; then
    return 0
  fi
  return 1
}

format_url_host() {
  local h="$1"
  case "$h" in
    \[*\]) echo "$h" ;;
    *:*)   echo "[$h]" ;;
    *)     echo "$h" ;;
  esac
}

resolve_display_host() {
  if [ -n "${OPSHUB_DISPLAY_HOST:-}" ]; then
    format_url_host "$OPSHUB_DISPLAY_HOST"
    return 0
  fi
  local addr="$LISTEN" host=""
  case "$addr" in
    \[*\]:*)
      host="${addr%%]:*}"
      host="${host#\[}"
      ;;
    *:*)
      host="${addr%:*}"
      ;;
  esac
  case "$host" in
    ""|"0.0.0.0"|"*"|"::")
      local detected=""
      if command -v ip >/dev/null 2>&1; then
        detected="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)"
      fi
      if [ -z "$detected" ] && command -v hostname >/dev/null 2>&1; then
        detected="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
      fi
      if [ -n "$detected" ]; then
        format_url_host "$detected"
      else
        echo "<this-server-ip>"
      fi
      ;;
    *)
      format_url_host "$host"
      ;;
  esac
}

wait_for_server_ready
tighten_db_permissions

if [ -n "$DOMAIN" ]; then
  BASE_URL="https://$DOMAIN"
else
  URL_SCHEME="$(resolve_listen_scheme)"
  DISPLAY_HOST="$(resolve_display_host)"
  BASE_URL="${URL_SCHEME}://${DISPLAY_HOST}:${PROBE_PORT}"
fi

if is_setup_required; then
  SETUP_TOKEN=""
  if [ -f "$DATA/setup.token" ]; then
    SETUP_TOKEN="$(tr -d '\r\n' < "$DATA/setup.token" 2>/dev/null || true)"
  fi
  info "OpsHub started in Setup Mode (first-time initialization)."
  echo ""
  echo "=================================================="
  echo "  OpsHub First-Time Setup"
  echo "  Setup URL:   ${BASE_URL}/setup"
  if [ -n "$SETUP_TOKEN" ]; then
    echo "  Setup Token: ${SETUP_TOKEN}"
  else
    echo "  Setup Token: (read from $DATA/setup.token)"
  fi
  echo "=================================================="
  echo ""
else
  if [ "$AUTO_INIT" = 1 ]; then
    info "Done (--auto-init). Open ${BASE_URL}"
    info "If an initial admin password was auto-generated, inspect: journalctl -u opshub-server | grep -A 6 'OpsHub admin credentials'"
  else
    info "Done. Open ${BASE_URL} (existing installation preserved)"
  fi
fi
info "Logs: journalctl -u opshub-server -f"
