package backup

import (
	"opshub/internal/server/database"
)

// mongoDumpCommand builds a shell snippet invoking mongodump --archive.
// Credentials are NEVER placed in process argv: when a password is set, a
// mode-0600 temporary YAML config file (`password: ...`) is written and passed
// via `--config` then immediately deleted.
func mongoDumpCommand(c database.Client) string {
	if c.Inst.Mode == "container" {
		return `(
docker exec -i -e OPSHUB_MONGO_PASS -e OPSHUB_DBUSER -e OPSHUB_MONGO_AUTHDB -e OPSHUB_DB "$OPSHUB_CONTAINER" sh -c '
set -e
umask 077
cfg=""
cleanup() { [ -n "$cfg" ] && rm -f "$cfg"; }
trap cleanup EXIT
args="--archive"
if [ -n "$OPSHUB_DB" ]; then args="$args --db $OPSHUB_DB"; fi
if [ -n "$OPSHUB_DBUSER" ]; then
  args="$args --username $OPSHUB_DBUSER --authenticationDatabase ${OPSHUB_MONGO_AUTHDB:-admin}"
fi
if [ -n "$OPSHUB_MONGO_PASS" ]; then
  cfg=$(mktemp /tmp/opshub-mdb-XXXXXX.yaml)
  printf "password: %s\n" "$OPSHUB_MONGO_PASS" > "$cfg"
  args="$args --config $cfg"
fi
mongodump $args
'
)`
	}
	return `(
set -e
umask 077
cfg=""
cleanup() { [ -n "$cfg" ] && rm -f "$cfg"; }
trap cleanup EXIT
args="--archive --host $OPSHUB_DBHOST --port $OPSHUB_DBPORT"
if [ -n "$OPSHUB_DB" ]; then args="$args --db $OPSHUB_DB"; fi
if [ -n "$OPSHUB_DBUSER" ]; then
  args="$args --username $OPSHUB_DBUSER --authenticationDatabase ${OPSHUB_MONGO_AUTHDB:-admin}"
fi
if [ -n "$OPSHUB_MONGO_PASS" ]; then
  cfg=$(mktemp /tmp/opshub-mdb-XXXXXX.yaml)
  printf "password: %s\n" "$OPSHUB_MONGO_PASS" > "$cfg"
  args="$args --config $cfg"
fi
mongodump $args
)`
}

// mongoRestoreScript builds a shell snippet that validates and decompresses
// "$OPSHUB_FILE" and streams it into mongorestore --archive --drop without ever
// putting the password in process argv.
func mongoRestoreScript(c database.Client) string {
	if c.Inst.Mode == "container" {
		return `set -e
(set -o pipefail) 2>/dev/null && set -o pipefail
rcfile="${OPSHUB_FILE}.gzrc"
trap 'rm -f "$rcfile"' EXIT
gzip -t "$OPSHUB_FILE"
{ gunzip -c "$OPSHUB_FILE"; echo $? > "$rcfile"; } | docker exec -i -e OPSHUB_MONGO_PASS -e OPSHUB_DBUSER -e OPSHUB_MONGO_AUTHDB -e OPSHUB_DB "$OPSHUB_CONTAINER" sh -c '
set -e
umask 077
cfg=""
cleanup() { [ -n "$cfg" ] && rm -f "$cfg"; }
trap cleanup EXIT
args="--archive --drop"
if [ -n "$OPSHUB_DB" ]; then args="$args --nsInclude ${OPSHUB_DB}.*"; fi
if [ -n "$OPSHUB_DBUSER" ]; then
  args="$args --username $OPSHUB_DBUSER --authenticationDatabase ${OPSHUB_MONGO_AUTHDB:-admin}"
fi
if [ -n "$OPSHUB_MONGO_PASS" ]; then
  cfg=$(mktemp /tmp/opshub-mdb-XXXXXX.yaml)
  printf "password: %s\n" "$OPSHUB_MONGO_PASS" > "$cfg"
  args="$args --config $cfg"
fi
mongorestore $args
'
rc=$(cat "$rcfile" 2>/dev/null || echo 1)
[ "$rc" = "0" ] || exit "$rc"
`
	}
	return `set -e
(set -o pipefail) 2>/dev/null && set -o pipefail
umask 077
cfg=""
rcfile="${OPSHUB_FILE}.gzrc"
cleanup() { [ -n "$cfg" ] && rm -f "$cfg"; rm -f "$rcfile"; }
trap cleanup EXIT
gzip -t "$OPSHUB_FILE"
args="--archive --drop --host $OPSHUB_DBHOST --port $OPSHUB_DBPORT"
if [ -n "$OPSHUB_DB" ]; then args="$args --nsInclude ${OPSHUB_DB}.*"; fi
if [ -n "$OPSHUB_DBUSER" ]; then
  args="$args --username $OPSHUB_DBUSER --authenticationDatabase ${OPSHUB_MONGO_AUTHDB:-admin}"
fi
if [ -n "$OPSHUB_MONGO_PASS" ]; then
  cfg=$(mktemp /tmp/opshub-mdb-XXXXXX.yaml)
  printf "password: %s\n" "$OPSHUB_MONGO_PASS" > "$cfg"
  args="$args --config $cfg"
fi
{ gunzip -c "$OPSHUB_FILE"; echo $? > "$rcfile"; } | mongorestore $args
rc=$(cat "$rcfile" 2>/dev/null || echo 1)
[ "$rc" = "0" ] || exit "$rc"
`
}
