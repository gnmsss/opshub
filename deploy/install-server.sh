#!/usr/bin/env bash
# Installs opshub-server from an extracted release package as a systemd service.
#
#   sudo ./install-server.sh --domain ops.example.com   # automatic HTTPS (ports 80+443)
#   sudo ./install-server.sh --listen :8080             # plain HTTP (behind your own proxy / for testing)
set -euo pipefail

DOMAIN=""
LISTEN=""
DATA=/var/lib/opshub
BIN=/usr/local/bin/opshub-server
UNIT=/etc/systemd/system/opshub-server.service

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --listen) LISTEN="$2"; shift 2 ;;
    --data)   DATA="$2";   shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 1 ;;
  esac
done

info() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "please run as root (use sudo)"
[ -n "$DOMAIN" ] || [ -n "$LISTEN" ] || die "specify --domain ops.example.com (HTTPS) or --listen :8080 (HTTP)"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
cd "$(dirname "$0")"
[ -f opshub-server ] || die "run this script from the extracted release directory"

ARGS="--data $DATA"
[ -n "$DOMAIN" ] && ARGS="$ARGS --domain $DOMAIN"
[ -n "$LISTEN" ] && ARGS="$ARGS --listen $LISTEN"

FIRST_INSTALL=1
[ -f "$DATA/opshub.db" ] && FIRST_INSTALL=0

info "Installing binaries"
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

info "Installing systemd service"
cat > "$UNIT" <<EOF
[Unit]
Description=OpsHub Server
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$BIN $ARGS
Restart=always
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable opshub-server >/dev/null 2>&1
systemctl restart opshub-server

PROBE_MODE=""
PROBE_PORT=""
PROBE_SCHEME=""
PROBE_HOSTS=()

resolve_probe_targets() {
  if [ -n "$DOMAIN" ]; then
    PROBE_MODE="domain"
    PROBE_HOSTS=("127.0.0.1")
    PROBE_PORT="80"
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
      local code
      code="$(curl -sS --noproxy '*' --max-time 2 -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PROBE_PORT}/" 2>/dev/null || true)"
      case "$code" in
        [1-5][0-9][0-9]) return 0 ;;
      esac
      return 1
    elif command -v wget >/dev/null 2>&1; then
      local hdr
      hdr="$(wget -S --no-proxy --max-redirect=0 -T 2 -O /dev/null "http://127.0.0.1:${PROBE_PORT}/" 2>&1 || true)"
      case "$hdr" in
        *"HTTP/"*) return 0 ;;
      esac
      return 1
    fi
    (exec 3<>"/dev/tcp/127.0.0.1/${PROBE_PORT}") >/dev/null 2>&1 && return 0
    return 1
  fi

  local h
  for h in "${PROBE_HOSTS[@]}"; do
    if command -v curl >/dev/null 2>&1; then
      if curl -fsS --noproxy '*' --max-time 2 "http://${h}:${PROBE_PORT}/api/public/bootstrap" >/dev/null 2>&1; then
        PROBE_SCHEME="http"
        return 0
      fi
      if curl -fsSk --noproxy '*' --max-time 2 "https://${h}:${PROBE_PORT}/api/public/bootstrap" >/dev/null 2>&1; then
        PROBE_SCHEME="https"
        return 0
      fi
    elif command -v wget >/dev/null 2>&1; then
      if wget -q --no-proxy -T 2 -O /dev/null "http://${h}:${PROBE_PORT}/api/public/bootstrap" >/dev/null 2>&1; then
        PROBE_SCHEME="http"
        return 0
      fi
      if wget -q --no-proxy --no-check-certificate -T 2 -O /dev/null "https://${h}:${PROBE_PORT}/api/public/bootstrap" >/dev/null 2>&1; then
        PROBE_SCHEME="https"
        return 0
      fi
    else
      local tcp_host="${h#\[}"
      tcp_host="${tcp_host%\]}"
      if [ -f "$DATA/opshub.db" ] && (exec 3<>"/dev/tcp/${tcp_host}/${PROBE_PORT}") >/dev/null 2>&1; then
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
  for dbfile in "$DATA/opshub.db" "$DATA/opshub.db-wal" "$DATA/opshub.db-shm" "$DATA/opshub.db.migrate.lock"; do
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

wait_for_server_ready
tighten_db_permissions

if [ "$FIRST_INSTALL" = 1 ]; then
  "$BIN" reset-password --data "$DATA"
  tighten_db_permissions
fi

if [ -n "$DOMAIN" ]; then
  info "Done. Open https://$DOMAIN (make sure DNS points here and ports 80/443 are open)."
else
  URL_SCHEME="$(resolve_listen_scheme)"
  info "Done. Open ${URL_SCHEME}://<this-server-ip>:${PROBE_PORT}"
fi
info "Logs: journalctl -u opshub-server -f"
